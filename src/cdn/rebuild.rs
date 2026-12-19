//! Lease-based incremental CDN recomputation worker for `current_endpoint` and `domain_asset`.
use super::{
    EndpointInput, active_matcher, extract_http_headers, extract_tls_default_cert, infer_domain,
    infer_endpoint,
};
use crate::elasticsearch::ElasticsearchService;
use chrono::Utc;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use tracing::{info, warn};
use uuid::Uuid;

const PAGE_SIZE: usize = 64;
const CIDR_CHUNK: usize = 512;
const DOC_BUDGET_PER_TICK: usize = 5_000;
const LEASE_SECONDS: i64 = 120;

struct RebuildJob {
    id: i64,
    kind: String,
    target: String,
    changed_cidrs: Vec<String>,
    changed_suffixes: Vec<String>,
    cursor: Option<Value>,
    token: Uuid,
}

pub(crate) async fn run_worker(pool: Pool, es: ElasticsearchService) {
    loop {
        if !es.enabled() {
            tokio::time::sleep(Duration::from_secs(15)).await;
            continue;
        }
        match process_one_tick(&pool, &es).await {
            Ok(true) => tokio::time::sleep(Duration::from_millis(200)).await,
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
    let Some(job) = claim_job(pool).await? else {
        return Ok(false);
    };
    let result = match job.target.as_str() {
        "current_endpoint" => rebuild_endpoints(es, &job).await,
        "domain_asset" => rebuild_domain_assets(es, &job).await,
        other => Err(format!("unknown rebuild target: {other}")),
    };
    let client = pool.get().await.map_err(|e| e.to_string())?;
    match result {
        Ok((cursor, done, processed)) => {
            client
                .execute(
                    "UPDATE cdn_revision_job SET cursor = $3, done = $4, \
                     claim_token = NULL, lease_expires_at = NULL \
                     WHERE id = $1 AND claim_token = $2",
                    &[&job.id, &job.token, &cursor, &done],
                )
                .await
                .map_err(|e| e.to_string())?;
            info!(
                event = "CdnRebuildTickCompleted",
                job_id = job.id,
                target = %job.target,
                processed,
                done
            );
            Ok(true)
        }
        Err(error) => {
            client
                .execute(
                    "UPDATE cdn_revision_job SET claim_token = NULL, lease_expires_at = NULL \
                     WHERE id = $1 AND claim_token = $2",
                    &[&job.id, &job.token],
                )
                .await
                .map_err(|e| e.to_string())?;
            Err(error)
        }
    }
}

async fn claim_job(pool: &Pool) -> Result<Option<RebuildJob>, String> {
    let token = Uuid::new_v4();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let row = client
        .query_opt(
            "WITH candidate AS ( \
               SELECT id FROM cdn_revision_job \
               WHERE done = FALSE AND (lease_expires_at IS NULL OR lease_expires_at <= NOW()) \
               ORDER BY id ASC FOR UPDATE SKIP LOCKED LIMIT 1 \
             ) \
             UPDATE cdn_revision_job j \
             SET claim_token = $1, lease_expires_at = NOW() + ($2::BIGINT * INTERVAL '1 second') \
             FROM candidate WHERE j.id = candidate.id \
             RETURNING j.id, j.kind, j.target, j.changed_cidrs, j.changed_suffixes, j.cursor",
            &[&token, &LEASE_SECONDS],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    let cidrs_val: Value = row.get("changed_cidrs");
    let suffixes_val: Value = row.get("changed_suffixes");
    Ok(Some(RebuildJob {
        id: row.get("id"),
        kind: row.get("kind"),
        target: row.get("target"),
        changed_cidrs: serde_json::from_value(cidrs_val).unwrap_or_default(),
        changed_suffixes: serde_json::from_value(suffixes_val).unwrap_or_default(),
        cursor: row.get("cursor"),
        token,
    }))
}

fn build_filter_query(job: &RebuildJob, ip_field: &str, name_field: &str) -> Value {
    let mut should = Vec::new();
    if job.kind == "range" {
        for cidr in job.changed_cidrs.iter().take(CIDR_CHUNK) {
            should.push(json!({"term": {(ip_field): cidr}}));
        }
    } else {
        for suffix in job.changed_suffixes.iter().take(CIDR_CHUNK) {
            let trimmed = suffix.trim_start_matches("*.");
            should.push(json!({"wildcard": {(name_field): {"value": format!("*{trimmed}")}}}));
        }
    }
    if should.is_empty() {
        return json!({"match_none": {}});
    }
    json!({"bool": {"should": should, "minimum_should_match": 1}})
}

async fn rebuild_endpoints(
    es: &ElasticsearchService,
    job: &RebuildJob,
) -> Result<(Option<Value>, bool, usize), String> {
    let matcher = active_matcher();
    let mut cursor = job.cursor.clone();
    let mut processed = 0usize;
    let index = es.current_endpoint_index_name();
    let now_ms = Utc::now().timestamp_millis();

    while processed < DOC_BUDGET_PER_TICK {
        let mut body = json!({
            "size": PAGE_SIZE,
            "track_total_hits": false,
            "query": build_filter_query(job, "ip", "tls_names"),
            "_source": ["ip", "asn", "tls_names", "tls_issuer", "data", "web"],
            "sort": [{"ip": "asc"}, {"port": "asc"}, {"endpoint_key": "asc"}]
        });
        if let Some(c) = &cursor {
            body["search_after"] = c.clone();
        }
        let resp = es.raw_search(&index, &body).await?;
        let hits = resp
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if hits.is_empty() {
            return Ok((cursor, true, processed));
        }
        let next_cursor = hits.last().and_then(|h| h.get("sort").cloned());
        let mut bulk = String::new();
        let mut batch_count = 0usize;
        for hit in &hits {
            let (Some(id), Some(source)) =
                (hit.get("_id").and_then(Value::as_str), hit.get("_source"))
            else {
                continue;
            };
            let tls_names: Vec<String> = source
                .get("tls_names")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let web: Option<crate::web_detection::WebInference> = source
                .get("web")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok());
            let http_headers = extract_http_headers(source.get("data"));
            let cdn = infer_endpoint(
                &EndpointInput {
                    ip: source
                        .get("ip")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse().ok()),
                    asn: source.get("asn").and_then(Value::as_str),
                    tls_names: &tls_names,
                    tls_issuer: source.get("tls_issuer").and_then(Value::as_str),
                    tls_default_cert: extract_tls_default_cert(source.get("data")),
                    http_headers: &http_headers,
                    web: web.as_ref(),
                    ip_reverse_hint: None,
                    evaluated_at: now_ms,
                },
                &matcher,
            );
            bulk.push_str(
                &json!({"update": {"_index": index, "_id": id, "retry_on_conflict": 3}})
                    .to_string(),
            );
            bulk.push('\n');
            bulk.push_str(&json!({"doc": {"cdn": cdn}}).to_string());
            bulk.push('\n');
            batch_count += 1;
        }
        if !bulk.is_empty() {
            let bulk_resp = es.raw_bulk(&bulk).await?;
            check_bulk_update_response(&bulk_resp, batch_count)?;
            processed += batch_count;
        }
        cursor = next_cursor;
        if hits.len() < PAGE_SIZE {
            return Ok((cursor, true, processed));
        }
    }
    Ok((cursor, false, processed))
}

async fn rebuild_domain_assets(
    es: &ElasticsearchService,
    job: &RebuildJob,
) -> Result<(Option<Value>, bool, usize), String> {
    let matcher = active_matcher();
    let mut cursor = job.cursor.clone();
    let mut processed = 0usize;
    let index = es.domain_asset_index();
    let now_ms = Utc::now().timestamp_millis();

    while processed < DOC_BUDGET_PER_TICK {
        let mut body = json!({
            "size": PAGE_SIZE,
            "track_total_hits": false,
            "query": build_filter_query(job, "addresses", "cname"),
            "_source": ["domain", "cname", "addresses"],
            "sort": [{"domain": "asc"}]
        });
        if let Some(c) = &cursor {
            body["search_after"] = c.clone();
        }
        let resp = es.raw_search(&index, &body).await?;
        let hits = resp
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if hits.is_empty() {
            return Ok((cursor, true, processed));
        }
        let next_cursor = hits.last().and_then(|h| h.get("sort").cloned());
        let mut bulk = String::new();
        let mut batch_count = 0usize;
        for hit in &hits {
            let (Some(id), Some(source)) =
                (hit.get("_id").and_then(Value::as_str), hit.get("_source"))
            else {
                continue;
            };
            let domain = source
                .get("domain")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let cname_chain: Vec<String> = source
                .get("cname")
                .and_then(Value::as_str)
                .map(|s| vec![s.to_owned()])
                .unwrap_or_default();
            let addresses: Vec<IpAddr> = source
                .get("addresses")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter_map(|s| s.parse().ok())
                        .collect()
                })
                .unwrap_or_default();
            let (cdn, fronting) = infer_domain(
                domain,
                &cname_chain,
                &addresses,
                &BTreeMap::new(),
                &matcher,
                now_ms,
            );
            bulk.push_str(
                &json!({"update": {"_index": index, "_id": id, "retry_on_conflict": 3}})
                    .to_string(),
            );
            bulk.push('\n');
            bulk.push_str(
                &json!({"doc": {"cdn": cdn, "cdn_fronting": fronting.as_str()}}).to_string(),
            );
            bulk.push('\n');
            batch_count += 1;
        }
        if !bulk.is_empty() {
            let bulk_resp = es.raw_bulk(&bulk).await?;
            check_bulk_update_response(&bulk_resp, batch_count)?;
            processed += batch_count;
        }
        cursor = next_cursor;
        if hits.len() < PAGE_SIZE {
            return Ok((cursor, true, processed));
        }
    }
    Ok((cursor, false, processed))
}

fn check_bulk_update_response(response: &Value, expected: usize) -> Result<(), String> {
    let items = response
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "CDN rebuild bulk response missing items".to_owned())?;
    let mut failures = Vec::new();
    for item in items {
        let Some(update) = item.get("update") else {
            failures.push("missing update result".to_owned());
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
            "CDN rebuild bulk update failed (expected={}, items={}): {}",
            expected,
            items.len(),
            failures.join("; ")
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check_bulk_update_response;
    use serde_json::json;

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
        let err = check_bulk_update_response(&blocked, 1).unwrap_err();
        assert!(err.contains("429"));
        assert!(err.contains("cluster_block_exception"));
    }
}
