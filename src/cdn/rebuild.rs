//! Candidate-based background rebuild of CDN annotations in Elasticsearch.
use super::active_matcher;
use super::infer::{EndpointInput, extract_http_headers, extract_tls_default_cert};
use super::matcher::{CdnMatcher, RebuildSelector, normalize_domain, reversed_cdn_name};
use super::store::refresh_matcher;
use super::{infer_domain, infer_endpoint};
use crate::elasticsearch::ElasticsearchService;
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use uuid::Uuid;

const SELECTORS_PER_QUERY: usize = 128;
const PAGE_SIZE: usize = 128;
const PAGES_PER_TICK: usize = 8;
const TICK_BUDGET: Duration = Duration::from_secs(1);
const LEASE_SECONDS: i64 = 120;
// Leave time for checkpointing before another worker can claim a slow job.
const JOB_TIMEOUT: Duration = Duration::from_secs(90);
const MAX_REBUILD_ATTEMPTS: i32 = 5;

const INPUTS_FIELD: &str = "cdn_input_keys";
const INPUTS_VERSION: &str = "v1";
const LONG_HEADER: &str = "long_header";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct Cursor {
    offset: usize,
    after: Option<Value>,
}

struct RebuildJob {
    id: i64,
    revision: i64,
    target: String,
    selectors: Vec<RebuildSelector>,
    cursor: Cursor,
    token: Uuid,
    attempts: i32,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
}

pub(crate) async fn run_worker(pool: Pool, es: ElasticsearchService) {
    let mut last_refresh = None;
    loop {
        if last_refresh.is_none_or(|time: Instant| time.elapsed() >= Duration::from_secs(10)) {
            if let Err(error) = refresh_matcher(&pool, false).await {
                warn!(event = "CdnMatcherRefreshFailed", %error);
            }
            last_refresh = Some(Instant::now());
        }
        match process_one_tick(&pool, &es).await {
            Ok(true) => tokio::task::yield_now().await,
            Ok(false) => tokio::time::sleep(Duration::from_secs(10)).await,
            Err(error) => {
                warn!(event = "CdnRebuildTickFailed", %error);
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    }
}

pub(crate) async fn process_one_tick(
    pool: &Pool,
    es: &ElasticsearchService,
) -> Result<bool, String> {
    // Storage startup applies additive mappings before making the indices readable.
    if !es.can_read() {
        return Ok(false);
    }
    let Some(job) = claim_job(pool).await? else {
        return Ok(false);
    };
    let mut cursor = job.cursor.clone();
    let mut visited = 0;
    let mut written = 0;
    let mut estimated_total = None;
    let result = tokio::time::timeout(JOB_TIMEOUT, async {
        if active_matcher().rule_revision < job.revision {
            refresh_matcher(pool, false).await?;
        }
        let matcher = active_matcher();
        rebuild_tick(
            es,
            &job,
            &matcher,
            &mut cursor,
            &mut visited,
            &mut written,
            &mut estimated_total,
        )
        .await
    })
    .await
    .unwrap_or_else(|_| Err("CDN rebuild tick timed out".into()));
    let client = pool.get().await.map_err(|error| error.to_string())?;
    let visited_i64 = i64::try_from(visited).unwrap_or(i64::MAX);
    let written_i64 = i64::try_from(written).unwrap_or(i64::MAX);
    let cursor = json!(cursor);
    match result {
        Ok(done) => {
            client
                .execute(
                    "UPDATE cdn_revision_job
                     SET cursor = $3,
                         done = $4,
                         completed_at = CASE WHEN $4 THEN clock_timestamp() ELSE completed_at END,
                         visited_count = visited_count + $5,
                         written_count = written_count + $6,
                         estimated_total = COALESCE($7, estimated_total),
                         attempts = 0,
                         last_error = NULL,
                         claim_token = NULL,
                         lease_expires_at = NULL,
                         updated_at = clock_timestamp()
                     WHERE id = $1 AND claim_token = $2 AND cancelled_at IS NULL",
                    &[
                        &job.id,
                        &job.token,
                        &cursor,
                        &done,
                        &visited_i64,
                        &written_i64,
                        &estimated_total,
                    ],
                )
                .await
                .map_err(|error| error.to_string())?;
            info!(
                event = "CdnRebuildTickCompleted",
                job_id = job.id,
                target = %job.target,
                visited,
                written,
                done
            );
        }
        Err(error) => {
            let next_attempts = job.attempts.saturating_add(1);
            let failed = next_attempts >= MAX_REBUILD_ATTEMPTS;
            let trimmed: String = error.chars().take(1000).collect();
            client
                .execute(
                    "UPDATE cdn_revision_job
                     SET cursor = $3,
                         done = $4,
                         visited_count = visited_count + $5,
                         written_count = written_count + $6,
                         estimated_total = COALESCE($7, estimated_total),
                         attempts = $8,
                         last_error = $9,
                         failed_at = CASE WHEN $4 THEN clock_timestamp() ELSE NULL END,
                         claim_token = NULL,
                         lease_expires_at = CASE WHEN $4 THEN NULL ELSE clock_timestamp() + INTERVAL '10 seconds' END,
                         updated_at = clock_timestamp()
                     WHERE id = $1 AND claim_token = $2 AND cancelled_at IS NULL",
                    &[
                        &job.id,
                        &job.token,
                        &cursor,
                        &failed,
                        &visited_i64,
                        &written_i64,
                        &estimated_total,
                        &next_attempts,
                        &trimmed,
                    ],
                )
                .await
                .map_err(|err| err.to_string())?;
            warn!(
                event = if failed { "CdnRebuildJobFailed" } else { "CdnRebuildJobRetry" },
                job_id = job.id,
                target = %job.target,
                attempts = next_attempts,
                visited,
                written,
                %error
            );
        }
    }
    Ok(true)
}

async fn claim_job(pool: &Pool) -> Result<Option<RebuildJob>, String> {
    let token = Uuid::new_v4();
    let client = pool.get().await.map_err(|error| error.to_string())?;
    let row = client.query_opt(
        "WITH candidate AS (
           SELECT id FROM cdn_revision_job
           WHERE done = FALSE AND failed_at IS NULL AND cancelled_at IS NULL
             AND (lease_expires_at IS NULL OR lease_expires_at <= NOW())
           ORDER BY COALESCE(last_claimed_at, created_at), id FOR UPDATE SKIP LOCKED LIMIT 1
         ) UPDATE cdn_revision_job j
         SET claim_token = $1, lease_expires_at = NOW() + ($2::BIGINT * INTERVAL '1 second'),
             last_claimed_at = clock_timestamp(), updated_at = clock_timestamp()
         FROM candidate WHERE j.id = candidate.id
         RETURNING j.id, j.revision, j.kind, j.target, j.selectors, j.changed_cidrs, j.changed_suffixes, j.cursor, j.attempts, j.start_at, j.end_at",
        &[&token, &LEASE_SECONDS],
    ).await.map_err(|error| error.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let target: String = row.get("target");
    let selectors = match row.get::<_, Option<Value>>("selectors") {
        Some(value) => serde_json::from_value(value).map_err(|error| error.to_string())?,
        None => legacy_selectors(
            row.get("kind"),
            &target,
            row.get("changed_cidrs"),
            row.get("changed_suffixes"),
        )?,
    };
    // Old array cursors were based on a non-unique sort and tracked only the
    // truncated first chunk. Revisit those pages using the new cursor.
    let cursor = match row
        .get::<_, Option<Value>>("cursor")
        .filter(Value::is_object)
    {
        Some(value) => serde_json::from_value(value).map_err(|error| error.to_string())?,
        None => Cursor::default(),
    };
    Ok(Some(RebuildJob {
        id: row.get("id"),
        revision: row.get("revision"),
        target,
        selectors,
        cursor,
        token,
        attempts: row.get("attempts"),
        start_at: row.get("start_at"),
        end_at: row.get("end_at"),
    }))
}

fn legacy_selectors(
    kind: &str,
    target: &str,
    cidrs: Value,
    suffixes: Value,
) -> Result<Vec<RebuildSelector>, String> {
    if kind == "range" {
        let cidrs: Vec<String> =
            serde_json::from_value(cidrs).map_err(|error| error.to_string())?;
        return Ok(cidrs.into_iter().map(RebuildSelector::Ip).collect());
    }
    let suffixes: Vec<String> =
        serde_json::from_value(suffixes).map_err(|error| error.to_string())?;
    if target == "current_endpoint" {
        return Ok(if suffixes.is_empty() {
            vec![]
        } else {
            vec![RebuildSelector::TlsName]
        });
    }
    Ok(suffixes.into_iter().map(RebuildSelector::Cname).collect())
}

pub(crate) fn endpoint_input_keys(
    headers: &[(String, String)],
    default_cert: Option<&Value>,
) -> Vec<String> {
    let mut keys = vec![INPUTS_VERSION.to_owned()];
    keys.extend(headers.iter().map(|(name, _)| {
        let name = name.trim();
        if name.len() > 500 {
            LONG_HEADER.to_owned()
        } else {
            format!("header:{}", name.to_ascii_lowercase())
        }
    }));
    if let Some(cert) = default_cert {
        if cert.get("san").is_some_and(Value::is_array) {
            keys.push("default_tls_name".to_owned());
        }
        if cert.get("issuer").is_some_and(Value::is_string) {
            keys.push("default_tls_issuer".to_owned());
        }
    }
    keys.sort_unstable();
    keys.dedup();
    keys
}

fn should_query(should: Vec<Value>) -> Value {
    if should.is_empty() {
        return json!({"match_none": {}});
    }
    json!({"bool": {"should": should, "minimum_should_match": 1}})
}

fn wildcard_query(field: &str, value: &str) -> Value {
    json!({"wildcard": {(field): {"value": value, "case_insensitive": true}}})
}

fn missing_field(field: &str, candidate: Value) -> Value {
    json!({"bool": {"filter": [candidate], "must_not": [{"exists": {"field": field}}]}})
}

fn cname_query(value: &str) -> Value {
    let suffix = value.trim_start_matches("*.");
    let escaped = suffix.replace('\\', "\\\\");
    if suffix.contains(['*', '?']) {
        let candidate = format!("*{escaped}*");
        return should_query(vec![
            wildcard_query("domain", &candidate),
            wildcard_query("cname", &candidate),
        ]);
    }
    let reverse = reversed_cdn_name(suffix);
    should_query(vec![
        json!({"prefix": {"domain_reversed": &reverse}}),
        json!({"prefix": {"cdn_cname_reversed": &reverse}}),
        missing_field("domain_reversed", json!({"exists": {"field": "domain"}})),
        missing_field("cdn_cname_reversed", json!({"exists": {"field": "cname"}})),
    ])
}

fn build_time_range_filter(
    domains: bool,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Option<Value> {
    if start_at.is_none() && end_at.is_none() {
        return None;
    }
    let mut bounds = serde_json::Map::new();
    if let Some(start) = start_at {
        bounds.insert("gte".into(), json!(start.to_rfc3339()));
    }
    if let Some(end) = end_at {
        bounds.insert("lt".into(), json!(end.to_rfc3339()));
    }
    let range_spec = Value::Object(bounds);
    if domains {
        Some(json!({
            "bool": {
                "should": [
                    {"range": {"last_seen_at": range_spec.clone()}},
                    {"range": {"last_resolved_at": range_spec}}
                ],
                "minimum_should_match": 1
            }
        }))
    } else {
        Some(json!({"range": {"last_seen": range_spec}}))
    }
}

fn build_filter_query(
    selectors: &[RebuildSelector],
    domains: bool,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Value {
    let time_filter = build_time_range_filter(domains, start_at, end_at);
    let mut should = Vec::new();
    let mut asns = Vec::new();
    let mut needs_indexed_inputs = false;
    let mut has_header_selector = false;
    let ip_field = if domains { "addresses" } else { "ip" };
    for selector in selectors {
        match selector {
            RebuildSelector::All => {
                return match time_filter {
                    Some(tf) => json!({"bool": {"filter": [tf]}}),
                    None => json!({"match_all": {}}),
                };
            }
            RebuildSelector::Ip(cidr) => should.push(json!({"term": {(ip_field): cidr}})),
            RebuildSelector::Cname(value) => should.push(cname_query(value)),
            RebuildSelector::Asn(asn) => asns.push(*asn),
            RebuildSelector::Header(name) => {
                needs_indexed_inputs = true;
                has_header_selector = true;
                if name.contains(['*', '?']) {
                    should.push(wildcard_query(
                        INPUTS_FIELD,
                        &format!("header:{}", name.replace('\\', "\\\\")),
                    ));
                } else {
                    should.push(json!({"term": {(INPUTS_FIELD): format!("header:{name}")}}));
                }
            }
            RebuildSelector::TlsName => {
                needs_indexed_inputs = true;
                should.push(json!({"exists": {"field": "tls_names"}}));
                should.push(json!({"term": {"_ignored": "tls_names"}}));
                should.push(json!({"term": {(INPUTS_FIELD): "default_tls_name"}}));
            }
            RebuildSelector::TlsIssuer => {
                needs_indexed_inputs = true;
                should.push(json!({"exists": {"field": "tls_issuer"}}));
                should.push(json!({"term": {(INPUTS_FIELD): "default_tls_issuer"}}));
            }
            RebuildSelector::Web => should.push(json!({
                "nested": {"path": "web.technologies", "ignore_unmapped": true,
                    "query": {"terms": {"web.technologies.category": ["cdn", "waf"]}}}
            })),
        }
    }
    if !asns.is_empty() {
        should.push(json!({"terms": {"asn_number": asns}}));
        should.push(missing_field(
            "asn_number",
            json!({"exists": {"field": "asn"}}),
        ));
    }
    if needs_indexed_inputs {
        // Older documents have no indexed raw header or no-SNI TLS evidence.
        // The first relevant pass indexes these keys, including known-empty inputs.
        should.push(json!({"bool": {"must_not": [{"term": {(INPUTS_FIELD): INPUTS_VERSION}}]}}));
    }
    if has_header_selector {
        should.push(json!({"term": {(INPUTS_FIELD): LONG_HEADER}}));
    }
    let mut filters = vec![should_query(should)];
    if let Some(tf) = time_filter {
        filters.push(tf);
    }
    json!({"bool": {"filter": filters}})
}

async fn rebuild_tick(
    es: &ElasticsearchService,
    job: &RebuildJob,
    matcher: &CdnMatcher,
    cursor: &mut Cursor,
    visited: &mut usize,
    written: &mut usize,
    estimated_total: &mut Option<i64>,
) -> Result<bool, String> {
    let domains = match job.target.as_str() {
        "current_endpoint" => false,
        "domain_asset" => true,
        target => return Err(format!("unknown rebuild target: {target}")),
    };
    if cursor.offset >= job.selectors.len() {
        return Ok(true);
    }
    if domains {
        es.ensure_domain_asset_index().await?;
    }
    let index = if domains {
        es.domain_asset_index()
    } else {
        es.current_endpoint_index_name()
    };
    let selector_end = (cursor.offset + SELECTORS_PER_QUERY).min(job.selectors.len());
    let selectors = &job.selectors[cursor.offset..selector_end];
    let query = build_filter_query(selectors, domains, job.start_at, job.end_at);
    let now = Utc::now().timestamp_millis();
    let started = Instant::now();
    let single_chunk = job.selectors.len() <= SELECTORS_PER_QUERY;
    for _ in 0..PAGES_PER_TICK {
        let track_total = single_chunk && cursor.after.is_none() && estimated_total.is_none();
        let mut body = json!({
            "size": PAGE_SIZE,
            "track_total_hits": track_total,
            "seq_no_primary_term": true,
            "query": query,
            "_source": if domains {
                json!(["domain", "cname", "addresses", "cdn", "cdn_fronting", "cdn_cname_reversed"])
            } else {
                json!(["ip", "asn", "asn_number", "tls_names", "tls_issuer", "data", "web", "cdn", INPUTS_FIELD])
            },
            "sort": if domains {
                json!([{"domain": "asc"}, {"scope_id": "asc"}])
            } else {
                json!([{"ip": "asc"}, {"port": "asc"}, {"endpoint_key": "asc"}, {"scope_type": "asc"}, {"scope_id": "asc"}])
            }
        });
        if let Some(after) = &cursor.after {
            body["search_after"] = after.clone();
        }
        let response = es.cdn_rebuild_search(&index, &body).await?;
        if track_total
            && let Some(total) = response
                .pointer("/hits/total/value")
                .and_then(Value::as_u64)
                .and_then(|v| i64::try_from(v).ok())
        {
            *estimated_total = Some(total);
        }
        let hits = response
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .ok_or_else(|| "CDN rebuild search response missing hits".to_owned())?;
        let next = hits
            .last()
            .map(|hit| {
                hit.get("sort")
                    .filter(|sort| sort.is_array())
                    .ok_or_else(|| "CDN rebuild search response missing sort".to_owned())
            })
            .transpose()?;
        if next.is_some() && next == cursor.after.as_ref() {
            return Err("CDN rebuild cursor did not advance".into());
        }
        let mut bulk = String::new();
        let mut count = 0;
        for hit in hits {
            let source = hit
                .get("_source")
                .ok_or_else(|| "CDN rebuild hit missing source".to_owned())?;
            let doc = if domains {
                domain_update(source, matcher, now)
            } else {
                endpoint_update(source, matcher, now)
            };
            if doc.as_object().is_some_and(|doc| doc.is_empty()) {
                continue;
            }
            let id = hit
                .get("_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "CDN rebuild hit missing id".to_owned())?;
            let seq_no = hit
                .get("_seq_no")
                .and_then(Value::as_u64)
                .ok_or_else(|| "CDN rebuild hit missing sequence number".to_owned())?;
            let primary_term = hit
                .get("_primary_term")
                .and_then(Value::as_u64)
                .ok_or_else(|| "CDN rebuild hit missing primary term".to_owned())?;
            bulk.push_str(&json!({"update": {"_index": index, "_id": id, "if_seq_no": seq_no, "if_primary_term": primary_term}}).to_string());
            bulk.push('\n');
            bulk.push_str(&json!({"doc": doc}).to_string());
            bulk.push('\n');
            count += 1;
        }
        if count > 0 {
            check_bulk_update_response(&es.raw_bulk(&bulk).await?, count)?;
        }
        *visited += hits.len();
        *written += count;
        if hits.len() < PAGE_SIZE {
            cursor.offset = selector_end;
            cursor.after = None;
            return Ok(cursor.offset == job.selectors.len());
        }
        cursor.after = next.cloned();
        if started.elapsed() >= TICK_BUDGET {
            break;
        }
    }
    Ok(false)
}

fn endpoint_update(source: &Value, matcher: &CdnMatcher, now: i64) -> Value {
    let tls_names = source
        .get("tls_names")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let data = source.get("data");
    let headers = extract_http_headers(data);
    let cert = extract_tls_default_cert(data);
    let web = source
        .get("web")
        .filter(|value| !value.is_null())
        .and_then(|value| serde_json::from_value(value.clone()).ok());
    let asn = source.get("asn").and_then(Value::as_str);
    let cdn = infer_endpoint(
        &EndpointInput {
            ip: source
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|ip| ip.parse().ok()),
            asn,
            tls_names: &tls_names,
            tls_issuer: source.get("tls_issuer").and_then(Value::as_str),
            tls_default_cert: cert,
            http_headers: &headers,
            web: web.as_ref(),
            ip_reverse_hint: None,
            evaluated_at: now,
        },
        matcher,
    );
    let mut doc = json!({});
    let has_keys = source
        .get(INPUTS_FIELD)
        .and_then(Value::as_array)
        .is_some_and(|keys| keys.iter().any(|key| key.as_str() == Some(INPUTS_VERSION)));
    if !has_keys {
        doc[INPUTS_FIELD] = json!(endpoint_input_keys(&headers, cert));
    }
    if let Some(number) = asn.and_then(super::matcher::parse_asn_number)
        && source.get("asn_number").and_then(Value::as_u64) != Some(u64::from(number))
    {
        doc["asn_number"] = json!(number);
    }
    set_cdn_if_changed(&mut doc, source, json!(cdn));
    doc
}

fn domain_update(source: &Value, matcher: &CdnMatcher, now: i64) -> Value {
    let domain = source
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let cname_chain = source
        .get("cname")
        .and_then(Value::as_str)
        .map(|name| vec![name.to_owned()])
        .unwrap_or_default();
    let addresses = source
        .get("addresses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|ip| ip.parse::<IpAddr>().ok())
        .collect::<Vec<_>>();
    let (cdn, fronting) = infer_domain(
        domain,
        &cname_chain,
        &addresses,
        &BTreeMap::new(),
        matcher,
        now,
    );
    let mut doc = json!({});
    if let Some(cname) = cname_chain
        .first()
        .filter(|name| !normalize_domain(name).is_empty())
    {
        let key = reversed_cdn_name(cname);
        if source.get("cdn_cname_reversed").and_then(Value::as_str) != Some(key.as_str()) {
            doc["cdn_cname_reversed"] = json!(key);
        }
    }
    if source.get("cdn_fronting").and_then(Value::as_str) != Some(fronting.as_str()) {
        doc["cdn_fronting"] = json!(fronting.as_str());
    }
    set_cdn_if_changed(&mut doc, source, json!(cdn));
    doc
}

fn set_cdn_if_changed(doc: &mut Value, source: &Value, cdn: Value) {
    let changed = source
        .get("cdn")
        .and_then(Value::as_object)
        .is_none_or(|old| {
            cdn.as_object().is_none_or(|new| {
                new.iter().any(|(key, value)| {
                    !matches!(
                        key.as_str(),
                        "evaluated_at" | "range_revision" | "rule_revision"
                    ) && old.get(key) != Some(value)
                })
            })
        });
    if changed {
        doc["cdn"] = cdn;
    }
}

pub(super) fn check_bulk_update_response(response: &Value, expected: usize) -> Result<(), String> {
    let items = response
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "CDN bulk update response missing items".to_owned())?;
    let mut failures = Vec::new();
    for item in items {
        let Some(update) = item.get("update") else {
            if failures.len() < 3 {
                failures.push("missing update result".to_owned());
            }
            continue;
        };
        let status = update.get("status").and_then(Value::as_u64);
        let deleted = status == Some(404)
            && update.pointer("/error/type").and_then(Value::as_str)
                == Some("document_missing_exception");
        if deleted || status.is_some_and(|s| (200..300).contains(&s)) {
            continue;
        }
        if failures.len() < 3 {
            let err_type = update
                .pointer("/error/type")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let reason = update
                .pointer("/error/reason")
                .and_then(Value::as_str)
                .unwrap_or("");
            failures.push(format!(
                "status={} type={} reason={}",
                status.map_or_else(|| "none".to_owned(), |s| s.to_string()),
                err_type,
                reason
            ));
        }
    }
    if !failures.is_empty() || items.len() != expected {
        return Err(format!(
            "CDN bulk update failed (expected={}, items={}): {}",
            expected,
            items.len(),
            failures.join("; ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdn::{model::RuleDef, store};

    #[test]
    fn fixed_suffix_uses_indexed_prefix_and_candidates_for_legacy_records() {
        let query = build_filter_query(
            &[RebuildSelector::Cname("*.edge.example".into())],
            true,
            None,
            None,
        );
        let serialized = query.to_string();
        assert!(serialized.contains(r#""cdn_cname_reversed":"example.edge.""#));
        assert!(serialized.contains(r#""domain_reversed":"example.edge.""#));
        assert!(serialized.contains(r#""exists":{"field":"cname"}"#));
        assert!(!serialized.contains("wildcard"));
    }

    #[test]
    fn endpoint_backfill_indexes_legacy_inputs_and_skips_unchanged_annotations() {
        let matcher = CdnMatcher::builtin();
        let mut source = json!({
            "ip": "192.0.2.4",
            "data": {"result": {"response": {"headers": {"X-CDN": "edge"}}}},
        });
        let first = endpoint_update(&source, &matcher, 100);
        assert_eq!(first[INPUTS_FIELD], json!(["header:x-cdn", "v1"]));
        source[INPUTS_FIELD] = first[INPUTS_FIELD].clone();
        source["cdn"] = first["cdn"].clone();
        assert_eq!(endpoint_update(&source, &matcher, 200), json!({}));
    }

    #[actix_web::test]
    #[ignore = "requires disposable CDN_TEST_DATABASE_URL and CDN_TEST_ES_URL"]
    async fn real_rebuild_covers_all_selector_chunks_and_domain_scopes() {
        use actix_web::{App, HttpMessage, http::StatusCode, test as actix_test, web};
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .try_init();
        let mut pg: tokio_postgres::Config = std::env::var("CDN_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let name = format!("cdn_test_{}", Uuid::new_v4().simple());
        pg.options(format!("-c search_path={name}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(pg, tokio_postgres::NoTls))
            .max_size(4)
            .build()
            .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {name}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        for _ in 0..2 {
            client
                .batch_execute(include_str!(
                    "../../source/database/migrate_cdn_identification.sql"
                ))
                .await
                .unwrap();
        }
        client.execute("INSERT INTO cdn_provider (id, name, kind) VALUES ('edge-test', 'Edge test', 'cdn')", &[]).await.unwrap();
        drop(client);
        store::refresh_matcher(&pool, true).await.unwrap();

        let url = std::env::var("CDN_TEST_ES_URL").unwrap();
        let observation_prefix = format!("{name}-observations");
        let execution_endpoints = format!("{name}-execution");
        let dns_stream = format!("{name}-dns-observations");
        let es = ElasticsearchService::new(crate::config::ElasticsearchConfig {
            observation_index_prefix: observation_prefix.clone(),
            execution_endpoint_index: execution_endpoints.clone(),
            current_endpoint_index: format!("{name}-endpoints"),
            dns_observation_data_stream: dns_stream.clone(),
            dns_record_index: name.clone(),
            url: url.clone(),
            ..Default::default()
        })
        .unwrap();
        es.ensure_domain_asset_index().await.unwrap();
        let domains = es.domain_asset_index();
        let endpoints = es.current_endpoint_index_name();
        let http = reqwest::Client::new();
        let legacy_mapping = json!({
            "settings": {"analysis": {"normalizer": {
                "lowercase_normalizer": {"type": "custom", "filter": ["lowercase"]}
            }}},
            "mappings": {"dynamic": "strict", "properties": {
                "ip": {"type": "ip"}, "port": {"type": "integer"}, "endpoint_key": {"type": "keyword"},
                "scope_type": {"type": "keyword"}, "scope_id": {"type": "integer"},
                "asn": {"type": "keyword"}, "data": {"type": "object", "enabled": false}
            }}
        });
        for index in [&endpoints, &execution_endpoints] {
            http.put(format!("{url}/{index}"))
                .json(&legacy_mapping)
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }

        let last_ip = "10.90.4.0";
        let mut bulk = String::new();
        for scope in 0..130 {
            bulk.push_str(&format!("{}\n{}\n", json!({"index": {"_index": domains, "_id": scope}}), json!({
                "domain": "same.example", "scope_id": format!("{scope:03}"), "addresses": [last_ip],
                "cname": "target.suffix.example"
            })));
        }
        bulk.push_str(&format!("{}\n{}\n", json!({"index": {"_index": endpoints, "_id": "match"}}), json!({
            "ip": "192.0.2.4", "port": 443, "endpoint_key": "key", "scope_type": "global", "scope_id": 0,
            "asn": "AS001234", "data": {"result": {"response": {"headers": {"X-Edge-Proof": "edge"}}}}
        })));
        let response = es.raw_bulk(&bulk).await.unwrap();
        assert_eq!(response["errors"], false, "{response}");
        let refresh = || {
            http.post(format!("{url}/{domains},{endpoints}/_refresh"))
                .send()
        };
        refresh().await.unwrap().error_for_status().unwrap();

        let rules = [RuleDef {
            id: "dataset-edge".into(),
            provider: "edge-test".into(),
            kind: super::super::model::CdnKind::Cdn,
            signal: super::super::model::CdnSignal::IpRange,
            strength: super::super::model::EvidenceStrength::Strong,
            dedicated: true,
            values: (0..=512)
                .map(|i| format!("10.90.{}.{}/32", i * 2 / 256, i * 2 % 256))
                .collect(),
            source: "fixture".into(),
            note: String::new(),
            override_rule_id: None,
            enabled: true,
        }];
        let (active, activated) = store::stage_dataset(&pool, "fixture", &rules, true, 0.5, None)
            .await
            .unwrap();
        assert!(activated);
        let (same, activated) = store::stage_dataset(&pool, "fixture", &rules, true, 0.5, None)
            .await
            .unwrap();
        assert_eq!(same.id, active.id);
        assert!(!activated);
        let revision = active_matcher().rule_revision;
        let batch = serde_json::from_value(json!({
            "provider_id": "edge-test", "signal": "asn", "strength": "strong",
            "values": ["AS1234", "invalid", "AS2345", "AS1234"],
        }))
        .unwrap();
        let result = store::create_rule_batch(&pool, batch, 1).await.unwrap();
        assert_eq!((result.created.len(), result.failed.len()), (2, 1));
        assert_eq!(active_matcher().rule_revision, revision + 1);
        let header = serde_json::from_value(json!({
            "provider_id": "edge-test", "signal": "header", "strength": "strong", "value": "x-edge-proof: edge",
        })).unwrap();
        store::create_rule(&pool, &header, 1).await.unwrap();

        let legacy_write = format!(
            "{}\n{}\n",
            json!({"update": {"_index": endpoints, "_id": "match"}}),
            json!({"doc": {"cdn": {"is_cdn": false}}})
        );
        let failure = es.raw_bulk(&legacy_write).await.unwrap();
        assert_eq!(
            failure["items"][0]["update"]["error"]["type"],
            "strict_dynamic_mapping_exception"
        );
        assert!(!process_one_tick(&pool, &es).await.unwrap());
        es.validate_scan_cutover(&pool).await.unwrap();
        for index in [&endpoints, &execution_endpoints] {
            let mapping: Value = http
                .get(format!("{url}/{index}/_mapping"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .json()
                .await
                .unwrap();
            let properties = &mapping[index]["mappings"]["properties"];
            assert_eq!(properties["cdn"]["properties"]["is_cdn"]["type"], "boolean");
            assert_eq!(properties["cdn_input_keys"]["type"], "keyword");
            assert_eq!(properties["asn_number"]["type"], "long");
        }

        let client = pool.get().await.unwrap();
        let pending_jobs =
            || client.query_one("SELECT COUNT(*) FROM cdn_revision_job WHERE NOT done", &[]);
        let start = Instant::now();
        while pending_jobs().await.unwrap().get::<_, i64>(0) > 0 {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "rebuild queue did not drain"
            );
            if !process_one_tick(&pool, &es).await.unwrap() {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
        refresh().await.unwrap().error_for_status().unwrap();
        let resp = es
            .raw_search(
                &domains,
                &json!({"track_total_hits": true, "size": 0,
                    "query": {"term": {"cdn.provider": "edge-test"}}
                }),
            )
            .await
            .unwrap();
        assert_eq!(resp.pointer("/hits/total/value"), Some(&json!(130)));
        let resp = es
            .raw_search(
                &endpoints,
                &json!({"query":{"term":{"cdn_input_keys":"header:x-edge-proof"}}}),
            )
            .await
            .unwrap();
        let source = &resp["hits"]["hits"][0]["_source"];
        assert_eq!(source["asn_number"], 1234);
        assert!(
            source["cdn"]["signals"]
                .as_array()
                .unwrap()
                .contains(&json!("header"))
        );
        assert!(
            source["cdn"]["signals"]
                .as_array()
                .unwrap()
                .contains(&json!("asn"))
        );

        let app = actix_test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(es.clone()))
                .configure(super::super::routes::configure),
        )
        .await;
        let request = |role| {
            let request = actix_test::TestRequest::post()
                .uri("/api/cdn/rebuild")
                .to_request();
            request.extensions_mut().insert(crate::admin::UserBaseI {
                id: 1,
                username: "cdn-fixture".into(),
                role,
                email: None,
                limit_login: false,
                enable_2fa: false,
            });
            request
        };
        let denied = actix_test::call_service(&app, request(2)).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(pending_jobs().await.unwrap().get::<_, i64>(0), 0);
        let (first, second) = tokio::join!(
            actix_test::call_service(&app, request(1)),
            actix_test::call_service(&app, request(1))
        );
        let mut statuses = [first.status(), second.status()];
        statuses.sort_unstable();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::ACCEPTED]);
        let audit_count: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM audit_event WHERE action = 'cdn.rebuild'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(audit_count, 1);
        let rows = client
            .query(
                "SELECT target, selectors FROM cdn_revision_job WHERE NOT done ORDER BY target",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        for (row, target) in rows.iter().zip(["current_endpoint", "domain_asset"]) {
            assert_eq!(row.get::<_, &str>("target"), target);
            assert_eq!(
                row.get::<_, Value>("selectors"),
                json!([RebuildSelector::All])
            );
        }
        for _ in 0..2 {
            assert!(process_one_tick(&pool, &es).await.unwrap());
        }
        assert_eq!(pending_jobs().await.unwrap().get::<_, i64>(0), 0);
        for path in [
            format!("{domains},{endpoints},{execution_endpoints},{name}"),
            format!("_data_stream/{dns_stream}"),
            format!("_index_template/{observation_prefix}-template"),
            format!("_index_template/{dns_stream}-template"),
        ] {
            http.delete(format!("{url}/{path}"))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
        }
        client
            .batch_execute(&format!("DROP SCHEMA {name} CASCADE"))
            .await
            .unwrap();
    }

    #[test]
    fn bulk_update_response_accepts_2xx_and_deleted_docs_and_rejects_blocks() {
        let ok = json!({
            "errors": false,
            "items": [
                {"update": {"status": 200}},
                {"update": {"status": 404, "error": {"type": "document_missing_exception"}}}
            ]
        });
        assert!(check_bulk_update_response(&ok, 2).is_ok());

        let blocked = json!({
            "errors": true,
            "items": [
                {"update": {"status": 200}},
                {
                    "update": {
                        "status": 429,
                        "error": {
                            "type": "cluster_block_exception",
                            "reason": "disk usage exceeded flood-stage watermark"
                        }
                    }
                }
            ]
        });
        let err = check_bulk_update_response(&blocked, 2).unwrap_err();
        assert!(err.contains("429"));
        assert!(err.contains("cluster_block_exception"));
        assert!(check_bulk_update_response(&ok, 3).is_err());
        assert!(check_bulk_update_response(
            &json!({"items": [{"update": {"status": 404, "error": {"type": "index_not_found_exception"}}}]}),
            1,
        ).is_err());
    }

    #[test]
    fn filter_query_applies_time_range_for_endpoints_and_domains() {
        let start = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let end = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let all_no_range = build_filter_query(&[RebuildSelector::All], false, None, None);
        assert_eq!(all_no_range, json!({"match_all": {}}));

        let endpoint_query =
            build_filter_query(&[RebuildSelector::All], false, Some(start), Some(end));
        assert_eq!(
            endpoint_query,
            json!({
                "bool": {
                    "filter": [{
                        "range": {
                            "last_seen": {
                                "gte": start.to_rfc3339(),
                                "lt": end.to_rfc3339()
                            }
                        }
                    }]
                }
            })
        );

        let domain_query =
            build_filter_query(&[RebuildSelector::All], true, Some(start), Some(end));
        assert_eq!(
            domain_query,
            json!({
                "bool": {
                    "filter": [{
                        "bool": {
                            "should": [
                                {"range": {"last_seen_at": {"gte": start.to_rfc3339(), "lt": end.to_rfc3339()}}},
                                {"range": {"last_resolved_at": {"gte": start.to_rfc3339(), "lt": end.to_rfc3339()}}}
                            ],
                            "minimum_should_match": 1
                        }
                    }]
                }
            })
        );
    }
}
