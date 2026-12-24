//! P2 multi-view DNS (ECS) scheduler and reconciler for domain CDN dispersion detection.
use super::rebuild::check_bulk_update_response;
use super::{active_matcher, compute_geo_dispersion, infer_domain_with_dispersion, settings};
use crate::elasticsearch::ElasticsearchService;
use crate::maxmind::MaxMindState;
use actix_web::web;
use chrono::Utc;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;
use tracing::{info, warn};
use uuid::Uuid;

const CDN_PROBE_PROFILE: &str = "dns_cdn_probe";
const TASK_STRATEGY: &str = "domain_scope";
const MAX_RESOLVERS_PER_PROBE: usize = 3;
const RECONCILE_BATCH: i64 = 16;

/// Background loop that schedules and reconciles multi-view ECS DNS probe tasks.
pub(crate) async fn run_scheduler(
    pool: Pool,
    es: ElasticsearchService,
    maxmind: web::Data<MaxMindState>,
) {
    loop {
        if !es.enabled() || es.is_restore_mode() {
            tokio::time::sleep(Duration::from_secs(30)).await;
            continue;
        }
        if let Err(error) = reconcile_completed(&pool, &es, maxmind.get_ref()).await {
            warn!(event = "CdnMultiViewReconcileFailed", %error);
        }
        let cfg = settings::read(&pool).await;
        if cfg.multi_view_dns.enabled && !cfg.multi_view_dns.client_subnets.is_empty() {
            if let Err(error) = schedule_round(&pool, &es, &cfg.multi_view_dns).await {
                warn!(event = "CdnMultiViewScheduleFailed", %error);
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(120)).await;
        }
    }
}

fn default_ecs_resolvers() -> Value {
    json!([
        {"id": "ecs_google", "label": "Google DNS (ECS)", "ip": "8.8.8.8", "port": 53, "transport": "udp"},
        {"id": "ecs_cloudflare", "label": "Cloudflare DNS", "ip": "1.1.1.1", "port": 53, "transport": "udp"},
        {"id": "ecs_114", "label": "114 DNS (ECS)", "ip": "114.114.114.114", "port": 53, "transport": "udp"}
    ])
}

async fn resolve_probe_resolvers(pool: &Pool) -> Value {
    let Ok(client) = pool.get().await else {
        return default_ecs_resolvers();
    };
    let Ok(rows) = client
        .query(
            "SELECT id, label, ip::TEXT AS ip, port, transport \
             FROM dns_resolvers WHERE enabled = TRUE \
             ORDER BY is_default DESC, id ASC LIMIT $1",
            &[&(MAX_RESOLVERS_PER_PROBE as i64)],
        )
        .await
    else {
        return default_ecs_resolvers();
    };
    if rows.is_empty() {
        return default_ecs_resolvers();
    }
    let items: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "id": row.get::<_, String>("id"),
                "label": row.get::<_, String>("label"),
                "ip": row.get::<_, String>("ip"),
                "port": row.get::<_, i32>("port"),
                "transport": row.get::<_, String>("transport"),
            })
        })
        .collect();
    Value::Array(items)
}

async fn schedule_round(
    pool: &Pool,
    es: &ElasticsearchService,
    cfg: &settings::MultiViewDnsConfig,
) -> Result<(), String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let active_count: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM scan_task \
             WHERE scan_profile = $1 AND task_status IN ('pending', 'running')",
            &[&CDN_PROBE_PROFILE],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if active_count >= i64::from(cfg.max_active_tasks) {
        return Ok(());
    }
    let available_slots = (i64::from(cfg.max_active_tasks) - active_count).min(8);

    // Ensure at least one online scanner advertises `dns_cdn_probe`.
    let has_scanner: bool = client
        .query_one(
            "SELECT EXISTS ( \
                SELECT 1 FROM scanner_info \
                WHERE status = 'online' \
                  AND COALESCE(scan_capabilities->'profiles', '[]'::JSONB) ? $1 \
             )",
            &[&CDN_PROBE_PROFILE],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if !has_scanner {
        return Ok(());
    }

    // At most 1 multi-view probe per domain scope every 24 hours.
    let scopes = client
        .query(
            "SELECT s.id, s.name, s.owner_id, s.revision, s.config \
             FROM domain_scope s \
             WHERE s.enabled = TRUE AND s.deleted_at IS NULL \
               AND s.config->>'mode' IN ('resolve', 'scan') \
               AND NOT EXISTS ( \
                 SELECT 1 FROM domain_scope_task st \
                 WHERE st.scope_id = s.id AND st.stage = 'cdn_probe' \
                   AND st.created_at > NOW() - INTERVAL '24 hours' \
               ) \
             ORDER BY s.updated_at DESC LIMIT $1",
            &[&available_slots],
        )
        .await
        .map_err(|e| e.to_string())?;

    if scopes.is_empty() {
        return Ok(());
    }

    let resolvers = resolve_probe_resolvers(pool).await;
    let domain_limit = cfg.max_domains_per_task.clamp(1, 2_000) as usize;
    let index = es.domain_asset_index();

    for scope_row in scopes {
        let scope_id: Uuid = scope_row.get("id");
        let scope_name: String = scope_row.get("name");
        let owner_id: i32 = scope_row.get("owner_id");
        let revision: i64 = scope_row.get("revision");
        let scope_config: Value = scope_row.get("config");

        let candidates = select_candidate_domains(es, &index, scope_id, domain_limit).await?;
        if candidates.is_empty() {
            continue;
        }

        let tx = client.transaction().await.map_err(|e| e.to_string())?;
        let allowed: Vec<String> = tx
            .query(
                "SELECT d FROM domain_scope_allowed_names($2, $1::TEXT[]) d",
                &[&candidates, &scope_config],
            )
            .await
            .map_err(|e| e.to_string())?
            .iter()
            .map(|row| row.get(0))
            .collect();
        if allowed.is_empty() {
            tx.commit().await.map_err(|e| e.to_string())?;
            continue;
        }

        let mut plan = crate::scan_control::creation::build_scan_plan(CDN_PROBE_PROFILE)
            .map_err(|e| e.to_owned())?;
        plan["dns_client_subnets"] = json!(cfg.client_subnets);

        let metadata = json!({
            "domain_scope": {
                "scope_id": scope_id,
                "revision": revision,
                "stage": "cdn_probe"
            },
            "cdn_multi_view": {
                "client_subnets": cfg.client_subnets,
                "domains": allowed.len()
            }
        });

        let task_id = Uuid::now_v7().to_string();
        let db_id: i32 = tx
            .query_one(
                "INSERT INTO scan_task ( \
                     user_id, task_id, task_initiator, task_target, dns_targets, task_kind, task_port, \
                     scan_profile, scan_plan, dns_resolvers, task_source, generation_strategy, generation_metadata, remarks \
                 ) VALUES ($1,$2,'system',ARRAY[]::INET[],$3,'dns','53',$4,$5,$6,'automatic',$7,$8,$9) \
                 RETURNING id",
                &[
                    &owner_id,
                    &task_id,
                    &allowed,
                    &CDN_PROBE_PROFILE,
                    &plan,
                    &resolvers,
                    &TASK_STRATEGY,
                    &metadata,
                    &format!("域名发现范围「{scope_name}」多视角 CDN DNS 探测"),
                ],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        tx.execute(
            "INSERT INTO scan_task_execution (execution_id, task_id) VALUES ($1, $2)",
            &[&Uuid::now_v7().to_string(), &db_id],
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.execute(
            "INSERT INTO domain_scope_task (task_id, scope_id, stage, domains) VALUES ($1, $2, 'cdn_probe', $3)",
            &[&db_id, &scope_id, &allowed],
        )
        .await
        .map_err(|e| e.to_string())?;
        tx.commit().await.map_err(|e| e.to_string())?;
        info!(
            event = "CdnMultiViewTaskScheduled",
            scope_id = %scope_id,
            task_id = %task_id,
            domains = allowed.len(),
            subnets = cfg.client_subnets.len()
        );
    }
    Ok(())
}

/// Select candidate domains for multi-view probing:
/// suspected/likely CDN domains, or domains with unresolved/none CDN status that have >= 2 A/AAAA records.
async fn select_candidate_domains(
    es: &ElasticsearchService,
    index: &str,
    scope_id: Uuid,
    limit: usize,
) -> Result<Vec<String>, String> {
    let query = json!({
        "size": limit.min(2000),
        "track_total_hits": false,
        "_source": ["domain", "addresses", "cdn.status"],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"scope_id": scope_id.to_string()}},
                    {"exists": {"field": "addresses"}}
                ],
                "should": [
                    {"terms": {"cdn.status": ["suspected", "likely"]}},
                    {"bool": {
                        "must_not": [{"terms": {"cdn.status": ["confirmed"]}}],
                        "filter": [{"exists": {"field": "addresses"}}]
                    }}
                ],
                "minimum_should_match": 1
            }
        }
    });
    let resp = es.raw_search(index, &query).await?;
    let hits = resp
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    let mut domains = Vec::new();
    for hit in hits {
        let Some(src) = hit.get("_source") else {
            continue;
        };
        let Some(raw_domain) = src.get("domain").and_then(Value::as_str) else {
            continue;
        };
        let status = src.pointer("/cdn/status").and_then(Value::as_str);
        let addr_count = src
            .get("addresses")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        if (matches!(status, Some("suspected" | "likely")) || addr_count >= 2)
            && let Some(clean) = sanitize_probe_domain(raw_domain)
            && seen.insert(clean.clone())
        {
            domains.push(clean);
        }
    }
    Ok(domains)
}

/// Only allow canonical, scanner-valid DNS hostnames (rejects underscores, wildcards,
/// escaped octets, single-label names, and oversized labels).
fn sanitize_probe_domain(raw: &str) -> Option<String> {
    crate::dns::canonical_scan_domain(raw).ok()
}

async fn reconcile_completed(
    pool: &Pool,
    es: &ElasticsearchService,
    maxmind: &MaxMindState,
) -> Result<(), String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let rows = client
        .query(
            "SELECT st.task_id, st.scope_id, st.domains, t.task_id AS public_task_id, t.task_status \
             FROM domain_scope_task st JOIN scan_task t ON t.id = st.task_id \
             WHERE st.reconciled_at IS NULL AND st.stage = 'cdn_probe' \
               AND t.task_status NOT IN ('pending', 'running') \
             ORDER BY st.created_at ASC LIMIT $1",
            &[&RECONCILE_BATCH],
        )
        .await
        .map_err(|e| e.to_string())?;

    let matcher = active_matcher();
    let dns_stream = es.dns_observation_data_stream_name();
    let asset_index = es.domain_asset_index();

    for row in rows {
        let task_db_id: i32 = row.get("task_id");
        let scope_id: Uuid = row.get("scope_id");
        let public_task_id: String = row.get("public_task_id");
        let status: String = row.get("task_status");
        let completed = matches!(status.as_str(), "succeeded" | "partial");

        if completed {
            let obs_map = fetch_probe_observations(es, &dns_stream, &public_task_id).await?;
            if !obs_map.is_empty() {
                let now_ms = Utc::now().timestamp_millis();
                let mut bulk = String::new();
                for (domain, (ips, cnames, subnets)) in &obs_map {
                    let addrs: Vec<IpAddr> = ips.iter().copied().collect();
                    let cname_chain: Vec<String> = cnames.iter().cloned().collect();
                    let disp =
                        compute_geo_dispersion(&addrs, &matcher, Some(maxmind), subnets.len());
                    let (cdn, fronting) = infer_domain_with_dispersion(
                        domain,
                        &cname_chain,
                        &addrs,
                        &BTreeMap::new(),
                        Some(&disp),
                        &matcher,
                        now_ms,
                    );
                    let doc_id = format!("{scope_id}:{domain}");
                    bulk.push_str(
                        &json!({"update": {"_index": asset_index, "_id": doc_id, "retry_on_conflict": 3}})
                            .to_string(),
                    );
                    bulk.push('\n');
                    bulk.push_str(
                        &json!({"doc": {"cdn": cdn, "cdn_fronting": fronting.as_str()}})
                            .to_string(),
                    );
                    bulk.push('\n');
                }
                if let Err(error) = es
                    .raw_bulk(&bulk)
                    .await
                    .and_then(|response| check_bulk_update_response(&response, obs_map.len()))
                {
                    warn!(
                        event = "CdnMultiViewTaskReconcileFailed",
                        scope_id = %scope_id,
                        task_id = %public_task_id,
                        %error
                    );
                    continue;
                }
                info!(
                    event = "CdnMultiViewTaskReconciled",
                    scope_id = %scope_id,
                    task_id = %public_task_id,
                    domains = obs_map.len()
                );
            }
        }

        client
            .execute(
                "UPDATE domain_scope_task SET reconciled_at = NOW() WHERE task_id = $1",
                &[&task_db_id],
            )
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

type DomainProbeAgg = (BTreeSet<IpAddr>, BTreeSet<String>, BTreeSet<String>);

async fn fetch_probe_observations(
    es: &ElasticsearchService,
    dns_stream: &str,
    public_task_id: &str,
) -> Result<BTreeMap<String, DomainProbeAgg>, String> {
    let query = json!({
        "size": 10000,
        "track_total_hits": false,
        "_source": ["dns.question.name", "dns.client_subnet", "dns.answers"],
        "query": {
            "bool": {
                "filter": [
                    {"term": {"scan.task_id": public_task_id}},
                    {"term": {"dns.response_code": "NOERROR"}}
                ]
            }
        }
    });
    let resp = es.raw_search(dns_stream, &query).await?;
    let hits = resp
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut agg: BTreeMap<String, DomainProbeAgg> = BTreeMap::new();
    for hit in hits {
        let Some(dns) = hit.pointer("/_source/dns") else {
            continue;
        };
        let Some(domain) = dns.pointer("/question/name").and_then(Value::as_str) else {
            continue;
        };
        let entry = agg.entry(domain.to_ascii_lowercase()).or_default();
        if let Some(subnet) = dns.get("client_subnet").and_then(Value::as_str) {
            entry.2.insert(subnet.to_owned());
        }
        if let Some(answers) = dns.get("answers").and_then(Value::as_array) {
            for ans in answers {
                let rtype = ans.get("type").and_then(Value::as_str).unwrap_or("");
                let val = ans.get("value").and_then(Value::as_str).unwrap_or("");
                match rtype {
                    "A" | "AAAA" => {
                        if let Ok(ip) = val.parse::<IpAddr>() {
                            entry.0.insert(ip);
                        }
                    }
                    "CNAME" if !val.is_empty() => {
                        entry
                            .1
                            .insert(val.trim_end_matches('.').to_ascii_lowercase());
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(agg)
}

#[cfg(test)]
mod tests {
    use super::sanitize_probe_domain;

    #[test]
    fn sanitize_probe_domain_rejects_empty_and_special_dns_names() {
        assert_eq!(
            sanitize_probe_domain("WWW.Example.COM.").as_deref(),
            Some("www.example.com")
        );
        let overlong_label = format!("{}.example.com", "a".repeat(64));
        for invalid in [
            "",
            "   ",
            "\t\r\n",
            ".",
            "..",
            "_dmarc.example.com",
            "_sip._tcp.example.com",
            "*.example.com",
            "\\032space.example.com",
            "bad space.example.com",
            "bad\0null.example.com",
            "bad\nline.example.com",
            "中文.example.com",
            "bad'quote.example.com",
            "bad\"quote.example.com",
            "bad;semi.example.com",
            "localhost",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            overlong_label.as_str(),
        ] {
            assert!(
                sanitize_probe_domain(invalid).is_none(),
                "expected {invalid:?} to be rejected"
            );
        }
    }
}
