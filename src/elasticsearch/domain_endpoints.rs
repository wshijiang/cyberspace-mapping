//! Elasticsearch storage and search for `domain_endpoint` assets keyed by
//! `(scope_type, scope_id, domain, scheme, port)`.
//!
//! Anti-redundancy guarantees:
//! - Only SNI/Host-sensitive protocols are written here (never SSH/MySQL/etc.).
//! - Raw evidence `data` stays in the TTL-managed monthly observation stream;
//!   `domain_endpoint` current documents keep only a compact `observation_ref`.
//! - Favicon binaries are content-addressed by `icon_md5` in a dedicated
//!   deduplicated index (`<dns_record_index>-domain-favicon-v1`), so thousands
//!   of domains sharing one icon store the image bytes once.

use super::domain_assets::reversed_domain;
use super::projection::asset_scopes;
use super::*;
use crate::web_assets::FaviconStored;
use chrono::TimeZone;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;

const DOMAIN_ENDPOINT_SCHEMA_VERSION: u32 = 1;
const MAX_DOMAIN_BODY_BYTES: usize = 32 * 1024;

pub(crate) struct DomainEndpointWrite {
    pub(crate) domain: String,
    pub(crate) sni: Option<String>,
    pub(crate) http_host: Option<String>,
    pub(crate) scheme: String,
    pub(crate) port: u16,
    pub(crate) protocol: String,
    pub(crate) ip: String,
    pub(crate) resolved_ips: Vec<String>,
    pub(crate) cname_chain: Vec<String>,
    pub(crate) svcb_hints: Vec<Value>,
    pub(crate) http_status_code: Option<u16>,
    pub(crate) title: Option<String>,
    pub(crate) http_header: Vec<String>,
    pub(crate) http_headers: Vec<Value>,
    pub(crate) http_body: Option<String>,
    pub(crate) http_body_truncated: bool,
    pub(crate) final_url: Option<String>,
    pub(crate) banner: Option<String>,
    pub(crate) tls_mode: Option<String>,
    pub(crate) tls_version: Option<String>,
    pub(crate) tls_cipher_suite: Option<String>,
    pub(crate) tls_subject: Option<String>,
    pub(crate) tls_issuer: Option<String>,
    pub(crate) tls_names: Vec<String>,
    pub(crate) tls_serial_number: Option<String>,
    pub(crate) tls_not_before: Option<String>,
    pub(crate) tls_not_after: Option<String>,
    pub(crate) tls_fingerprint_sha256: Option<String>,
    pub(crate) tls_self_signed: Option<bool>,
    pub(crate) tls_hostname_match: Option<bool>,
    pub(crate) icon_md5: Option<String>,
    pub(crate) favicon_url: Option<String>,
    pub(crate) favicon: Option<FaviconStored>,
    pub(crate) js_names: Vec<String>,
    pub(crate) js_md5s: Vec<String>,
    pub(crate) web: Value,
    pub(crate) products: Value,
    pub(crate) jarm: Option<String>,
    pub(crate) ja3s: Option<String>,
    pub(crate) cdn: Value,
    pub(crate) cdn_flag: bool,
    pub(crate) cdn_fronting: String,
    pub(crate) asn: Option<String>,
    pub(crate) asn_number: Option<i64>,
    pub(crate) isp: Option<String>,
    pub(crate) as_org: Option<String>,
    pub(crate) country_code: Option<String>,
    pub(crate) country_name: Option<String>,
    pub(crate) region_name: Option<String>,
    pub(crate) city_name: Option<String>,
    pub(crate) latitude: Option<f64>,
    pub(crate) longitude: Option<f64>,
    pub(crate) source: String,
    pub(crate) observed_at_ms: i64,
    pub(crate) raw_data: Option<Value>,
}

#[derive(Debug, Serialize)]
pub(crate) struct DomainEndpointSearchResult {
    pub(crate) items: Vec<Value>,
    pub(crate) total: u64,
    pub(crate) es_took_ms: u64,
}

pub(crate) fn domain_endpoint_key(domain: &str, scheme: &str, port: u16) -> String {
    format!(
        "{}|{}|{}",
        domain.trim().trim_end_matches('.').to_ascii_lowercase(),
        scheme.trim().to_ascii_lowercase(),
        port
    )
}

pub(crate) fn domain_endpoint_doc_id(
    scope_type: &str,
    scope_id: i32,
    domain: &str,
    scheme: &str,
    port: u16,
) -> String {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let scheme = scheme.trim().to_ascii_lowercase();
    sha256_hex(format!("{scope_type}\0{scope_id}\0{domain}\0{scheme}\0{port}").as_bytes())
}

fn domain_endpoint_mapping() -> Value {
    json!({
        "dynamic": "strict",
        "_meta": {
            "application": "network-mapping",
            "schema_version": DOMAIN_ENDPOINT_SCHEMA_VERSION,
            "purpose": "domain-scoped SNI/Host endpoint projection"
        },
        "properties": {
            "scope_type": {"type": "keyword"},
            "scope_id": {"type": "integer"},
            "endpoint_key": {"type": "keyword"},
            "domain": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 255},
            "domain_reversed": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 256},
            "sni": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 255},
            "http_host": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 255},
            "scheme": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "port": {"type": "integer"},
            "protocol": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "ip": {"type": "ip"},
            "resolved_ips": {"type": "ip"},
            "cname_chain": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 255},
            "svcb_hints": {"type": "object", "enabled": false},
            "http_status_code": {"type": "integer"},
            "title": {
                "type": "text",
                "copy_to": "title_contains",
                "fields": {"raw": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 512}}
            },
            "title_contains": {"type": "wildcard"},
            "http_header": {"type": "wildcard"},
            "http_headers": http_headers_mapping(),
            "http_body": {"type": "match_only_text"},
            "http_body_truncated": {"type": "boolean"},
            "final_url": {"type": "keyword", "ignore_above": 2048},
            "banner": {"type": "wildcard", "copy_to": "banner_text"},
            "banner_text": {"type": "text"},
            "tls_mode": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "tls_version": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "tls_cipher_suite": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "tls_subject": {"type": "wildcard", "copy_to": "tls_subject_text"},
            "tls_subject_text": {"type": "text"},
            "tls_issuer": {"type": "wildcard", "copy_to": "tls_issuer_text"},
            "tls_issuer_text": {"type": "text"},
            "tls_names": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 512},
            "tls_serial_number": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 512},
            "tls_not_before": {"type": "date"},
            "tls_not_after": {"type": "date"},
            "tls_fingerprint_sha256": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 128},
            "tls_self_signed": {"type": "boolean"},
            "tls_hostname_match": {"type": "boolean"},
            "icon_md5": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 64},
            "favicon_url": {"type": "keyword", "ignore_above": 512},
            "favicon_meta": {
                "properties": {
                    "content_type": {"type": "keyword", "ignore_above": 128},
                    "size": {"type": "integer"}
                }
            },
            "js_name": {"type": "wildcard", "copy_to": "js_name_text"},
            "js_name_text": {"type": "text"},
            "js_md5": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 64},
            "web": crate::web_detection::mapping(),
            "products": crate::service_products::mapping(),
            "jarm": {"type": "keyword", "ignore_above": 62},
            "ja3s": {"type": "keyword", "ignore_above": 32},
            "cdn": crate::cdn::mapping(),
            "cdn_flag": {"type": "boolean"},
            "cdn_fronting": {"type": "keyword"},
            "asn": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "asn_number": {"type": "long"},
            "isp": {"type": "wildcard"},
            "as_org": {"type": "wildcard"},
            "country_code": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "country_name": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "region_name": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "city_name": {"type": "wildcard"},
            "latitude": {"type": "double"},
            "longitude": {"type": "double"},
            "source": {"type": "keyword", "normalizer": "lowercase_normalizer"},
            "first_seen": {"type": "date"},
            "first_seen_ms": {"type": "long"},
            "last_seen": {"type": "date"},
            "observed_at_ms": {"type": "long"},
            "task_id": {"type": "keyword"},
            "execution_id": {"type": "keyword"},
            "user_id": {"type": "integer"},
            "task_source": {"type": "keyword"},
            "scanner_id": {"type": "keyword"},
            "scanner_name": {"type": "wildcard"},
            "observation_ref": {"type": "object", "enabled": false}
        }
    })
}

fn domain_favicon_mapping() -> Value {
    json!({
        "dynamic": "strict",
        "_meta": {
            "application": "network-mapping",
            "schema_version": DOMAIN_ENDPOINT_SCHEMA_VERSION,
            "purpose": "content-addressed deduplicated favicons for domain endpoints"
        },
        "properties": {
            "icon_md5": {"type": "keyword", "normalizer": "lowercase_normalizer", "ignore_above": 64},
            "data_base64": {"type": "keyword", "index": false},
            "content_type": {"type": "keyword", "ignore_above": 128},
            "size": {"type": "integer"},
            "first_seen_at": {"type": "date"},
            "last_seen_at": {"type": "date"}
        }
    })
}

const UPSERT_DOMAIN_ENDPOINT_SCRIPT: &str = r#"
    def incoming = params.doc;
    if (ctx._source.observed_at_ms == null || incoming.observed_at_ms >= ctx._source.observed_at_ms) {
        def firstSeen = ctx._source.first_seen;
        def firstSeenMs = ctx._source.first_seen_ms;
        def existingIps = ctx._source.resolved_ips;
        ctx._source.putAll(incoming);
        if (firstSeenMs != null && firstSeenMs < incoming.first_seen_ms) {
            ctx._source.first_seen = firstSeen;
            ctx._source.first_seen_ms = firstSeenMs;
        }
        def merged = new LinkedHashSet();
        if (incoming.ip != null) { merged.add(incoming.ip); }
        if (incoming.resolved_ips != null) {
            for (def addr : incoming.resolved_ips) { if (merged.size() < 32) { merged.add(addr); } }
        }
        if (existingIps != null) {
            for (def addr : existingIps) { if (merged.size() < 32) { merged.add(addr); } }
        }
        ctx._source.resolved_ips = new ArrayList(merged);
    } else if (ctx._source.first_seen_ms == null || incoming.first_seen_ms < ctx._source.first_seen_ms) {
        ctx._source.first_seen = incoming.first_seen;
        ctx._source.first_seen_ms = incoming.first_seen_ms;
    }
"#;

fn build_domain_endpoint_raw_observation_doc(
    context: &ScanBatchContext,
    item: &DomainEndpointWrite,
) -> Value {
    json!({
        "kind": "domain_endpoint",
        "task_id": context.task_id,
        "execution_id": context.execution_id,
        "user_id": context.user_id,
        "task_source": context.task_source,
        "scanner_id": context.scanner_id,
        "scanner_name": context.scanner_name,
        "ip_address": item.ip,
        "port": i32::from(item.port),
        "protocol": item.protocol,
        "service": item.scheme,
        "banner": item.banner,
        "title": item.title,
        "http_status_code": item.http_status_code,
        "http_host": item.http_host,
        "tls_sni": item.sni,
        "source": item.source,
        "observed_at": item.observed_at_ms,
        "data": item.raw_data,
    })
}

fn filter_dns_clue_hits(hits: Vec<Value>, owned_tasks: Option<&BTreeSet<String>>) -> Vec<Value> {
    let Some(owned) = owned_tasks else {
        return hits;
    };
    hits.into_iter()
        .filter(|hit| {
            hit.pointer("/_source/last_task_id")
                .and_then(Value::as_str)
                .is_some_and(|id| owned.contains(id))
        })
        .collect()
}

fn truncate_domain_body(body: Option<&str>, already_truncated: bool) -> (Option<String>, bool) {
    let Some(body) = body else {
        return (None, false);
    };
    if body.len() <= MAX_DOMAIN_BODY_BYTES {
        return (Some(body.to_owned()), already_truncated);
    }
    let mut end = MAX_DOMAIN_BODY_BYTES;
    while !body.is_char_boundary(end) {
        end -= 1;
    }
    (Some(body[..end].to_owned()), true)
}

impl ElasticsearchService {
    pub(crate) fn domain_endpoint_index(&self) -> String {
        format!("{}-domain-endpoint-v1", self.inner.config.dns_record_index)
    }

    pub(crate) fn domain_favicon_index(&self) -> String {
        format!("{}-domain-favicon-v1", self.inner.config.dns_record_index)
    }

    pub(crate) async fn ensure_domain_endpoint_indices(&self) -> Result<(), String> {
        if !self.enabled() {
            return Err("domain endpoint storage requires elasticsearch.enabled=true".into());
        }
        if self
            .inner
            .domain_endpoint_index_ready
            .load(Ordering::Acquire)
        {
            return Ok(());
        }
        let replicas = self.inner.config.scan_number_of_replicas;
        let endpoint_index = self.domain_endpoint_index();
        let favicon_index = self.domain_favicon_index();
        self.ensure_named_index(
            &endpoint_index,
            &json!({
                "settings": scan_index_settings(replicas),
                "mappings": domain_endpoint_mapping()
            }),
        )
        .await?;
        self.ensure_named_index_mapping(
            &endpoint_index,
            &json!({"properties": domain_endpoint_mapping()["properties"]}),
        )
        .await?;
        self.ensure_named_index(
            &favicon_index,
            &json!({
                "settings": scan_index_settings(replicas),
                "mappings": domain_favicon_mapping()
            }),
        )
        .await?;
        self.inner
            .domain_endpoint_index_ready
            .store(true, Ordering::Release);
        Ok(())
    }

    /// Persist a batch of `domain_endpoint` observations:
    /// 1. Raw observations (with `data`) go to the monthly observation index.
    /// 2. Unique favicons are deduplicated by `icon_md5` in `domain_favicon_index`.
    /// 3. Lean current-state docs (no raw `data`, no embedded base64 favicon)
    ///    are upserted across every authorized scope keyed by `(domain, scheme, port)`.
    pub(crate) async fn persist_domain_endpoints(
        &self,
        context: &ScanBatchContext,
        api_client_id: Option<i32>,
        publish_global: bool,
        items: &[DomainEndpointWrite],
    ) -> Result<Vec<String>, String> {
        self.ensure_not_restore_mode()?;
        self.ensure_domain_endpoint_indices().await?;
        if items.is_empty() {
            return Ok(vec![self.domain_endpoint_index()]);
        }

        let mut storage_refs = BTreeSet::new();
        let endpoint_index = self.domain_endpoint_index();
        let favicon_index = self.domain_favicon_index();
        storage_refs.insert(endpoint_index.clone());

        // 1. Write raw observations to monthly observation indices (best-effort idempotent create).
        let mut obs_body = String::new();
        let mut obs_refs: Vec<Value> = Vec::with_capacity(items.len());
        let mut favicons_by_md5: BTreeMap<String, (&FaviconStored, String)> = BTreeMap::new();

        for item in items {
            let obs_index = scan_observation_index(
                &self.inner.config.observation_index_prefix,
                item.observed_at_ms,
            )?;
            let obs_id = sha256_hex(
                format!(
                    "domain-endpoint-obs-v1\0{}\0{}\0{}\0{}\0{}\0{}",
                    context.execution_id,
                    item.domain,
                    item.scheme,
                    item.port,
                    item.ip,
                    item.observed_at_ms
                )
                .as_bytes(),
            );
            let observed_at_iso = Utc
                .timestamp_millis_opt(item.observed_at_ms)
                .single()
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            storage_refs.insert(obs_index.clone());
            obs_refs.push(json!({
                "index": obs_index,
                "id": obs_id,
                "observed_at": item.observed_at_ms,
                "task_source": context.task_source,
            }));

            let raw_doc = build_domain_endpoint_raw_observation_doc(context, item);
            obs_body.push_str(
                &serde_json::to_string(&json!({"create": {"_index": obs_index, "_id": obs_id}}))
                    .map_err(|e| e.to_string())?,
            );
            obs_body.push('\n');
            obs_body.push_str(&serde_json::to_string(&raw_doc).map_err(|e| e.to_string())?);
            obs_body.push('\n');

            if let (Some(md5), Some(fav)) = (item.icon_md5.as_ref(), item.favicon.as_ref()) {
                favicons_by_md5
                    .entry(md5.clone())
                    .or_insert((fav, observed_at_iso));
            }
        }

        if !obs_body.is_empty() {
            // Ensure monthly observation indices exist (reuses standard helper).
            let _ = self.ensure_scan_indices().await;
            let obs_resp = self
                .send_bulk_with_retry("/_bulk", &obs_body, false)
                .await?;
            validate_dns_bulk_result(&obs_resp)?;
        }

        // 2. Upsert deduplicated favicons keyed by `icon_md5`.
        if !favicons_by_md5.is_empty() {
            storage_refs.insert(favicon_index.clone());
            let mut fav_body = String::new();
            for (md5, (fav, ts)) in favicons_by_md5 {
                fav_body.push_str(
                    &serde_json::to_string(&json!({
                        "update": {"_index": favicon_index, "_id": md5, "retry_on_conflict": 3}
                    }))
                    .map_err(|e| e.to_string())?,
                );
                fav_body.push('\n');
                fav_body.push_str(
                    &serde_json::to_string(&json!({
                        "doc": {
                            "icon_md5": md5,
                            "data_base64": fav.data_base64,
                            "content_type": fav.content_type,
                            "size": fav.size,
                            "last_seen_at": ts
                        },
                        "upsert": {
                            "icon_md5": md5,
                            "data_base64": fav.data_base64,
                            "content_type": fav.content_type,
                            "size": fav.size,
                            "first_seen_at": ts,
                            "last_seen_at": ts
                        }
                    }))
                    .map_err(|e| e.to_string())?,
                );
                fav_body.push('\n');
            }
            let fav_resp = self
                .send_bulk_with_retry("/_bulk", &fav_body, false)
                .await?;
            validate_dns_bulk_result(&fav_resp)?;
        }

        // 3. Upsert lean `domain_endpoint` current projections across authorized scopes.
        let scopes: Vec<(&'static str, i32)> =
            asset_scopes(context.user_id, api_client_id, publish_global).collect();
        let mut endpoint_body = String::new();
        for (item, obs_ref) in items.iter().zip(obs_refs) {
            let observed_at_iso = Utc
                .timestamp_millis_opt(item.observed_at_ms)
                .single()
                .unwrap_or_else(Utc::now)
                .to_rfc3339();
            let (body_trimmed, body_truncated) =
                truncate_domain_body(item.http_body.as_deref(), item.http_body_truncated);
            let favicon_meta = item.favicon.as_ref().map(|fav| {
                json!({
                    "content_type": fav.content_type,
                    "size": fav.size,
                })
            });
            let key = domain_endpoint_key(&item.domain, &item.scheme, item.port);
            let rev = reversed_domain(&item.domain);
            for &(scope_type, scope_id) in &scopes {
                let id = domain_endpoint_doc_id(
                    scope_type,
                    scope_id,
                    &item.domain,
                    &item.scheme,
                    item.port,
                );
                let doc = json!({
                    "scope_type": scope_type,
                    "scope_id": scope_id,
                    "endpoint_key": key,
                    "domain": item.domain,
                    "domain_reversed": rev,
                    "sni": item.sni,
                    "http_host": item.http_host,
                    "scheme": item.scheme,
                    "port": i32::from(item.port),
                    "protocol": item.protocol,
                    "ip": item.ip,
                    "resolved_ips": item.resolved_ips,
                    "cname_chain": item.cname_chain,
                    "svcb_hints": item.svcb_hints,
                    "http_status_code": item.http_status_code,
                    "title": item.title,
                    "http_header": item.http_header,
                    "http_headers": item.http_headers,
                    "http_body": body_trimmed,
                    "http_body_truncated": body_truncated,
                    "final_url": item.final_url,
                    "banner": item.banner,
                    "tls_mode": item.tls_mode,
                    "tls_version": item.tls_version,
                    "tls_cipher_suite": item.tls_cipher_suite,
                    "tls_subject": item.tls_subject,
                    "tls_issuer": item.tls_issuer,
                    "tls_names": item.tls_names,
                    "tls_serial_number": item.tls_serial_number,
                    "tls_not_before": item.tls_not_before,
                    "tls_not_after": item.tls_not_after,
                    "tls_fingerprint_sha256": item.tls_fingerprint_sha256,
                    "tls_self_signed": item.tls_self_signed,
                    "tls_hostname_match": item.tls_hostname_match,
                    "icon_md5": item.icon_md5,
                    "favicon_url": item.favicon_url,
                    "favicon_meta": favicon_meta,
                    "js_name": item.js_names,
                    "js_md5": item.js_md5s,
                    "web": item.web,
                    "products": item.products,
                    "jarm": item.jarm,
                    "ja3s": item.ja3s,
                    "cdn": item.cdn,
                    "cdn_flag": item.cdn_flag,
                    "cdn_fronting": item.cdn_fronting,
                    "asn": item.asn,
                    "asn_number": item.asn_number,
                    "isp": item.isp,
                    "as_org": item.as_org,
                    "country_code": item.country_code,
                    "country_name": item.country_name,
                    "region_name": item.region_name,
                    "city_name": item.city_name,
                    "latitude": item.latitude,
                    "longitude": item.longitude,
                    "source": item.source,
                    "first_seen": observed_at_iso,
                    "first_seen_ms": item.observed_at_ms,
                    "last_seen": observed_at_iso,
                    "observed_at_ms": item.observed_at_ms,
                    "task_id": context.task_id,
                    "execution_id": context.execution_id,
                    "user_id": context.user_id,
                    "task_source": context.task_source,
                    "scanner_id": context.scanner_id,
                    "scanner_name": context.scanner_name,
                    "observation_ref": obs_ref,
                });
                endpoint_body.push_str(
                    &serde_json::to_string(&json!({
                        "update": {
                            "_index": endpoint_index,
                            "_id": id,
                            "retry_on_conflict": 5
                        }
                    }))
                    .map_err(|e| e.to_string())?,
                );
                endpoint_body.push('\n');
                endpoint_body.push_str(
                    &serde_json::to_string(&json!({
                        "scripted_upsert": true,
                        "script": {
                            "lang": "painless",
                            "source": UPSERT_DOMAIN_ENDPOINT_SCRIPT,
                            "params": {"doc": doc}
                        },
                        "upsert": doc
                    }))
                    .map_err(|e| e.to_string())?,
                );
                endpoint_body.push('\n');
            }
        }
        let endpoint_resp = self
            .send_bulk_with_retry("/_bulk?refresh=wait_for", &endpoint_body, false)
            .await?;
        validate_dns_bulk_result(&endpoint_resp)?;
        Ok(storage_refs.into_iter().collect())
    }

    pub(crate) async fn user_can_access_domain_favicon(
        &self,
        scope_type: &str,
        scope_id: i32,
        icon_md5: &str,
    ) -> Result<bool, String> {
        if !self.enabled() {
            return Ok(false);
        }
        let md5 = icon_md5.trim().to_ascii_lowercase();
        if md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(false);
        }
        self.ensure_domain_endpoint_indices().await?;
        let query = json!({
            "size": 0,
            "track_total_hits": 1,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"scope_type": scope_type}},
                        {"term": {"scope_id": scope_id}},
                        {"term": {"icon_md5": md5}}
                    ]
                }
            }
        });
        let response = self
            .send_json_request(
                ElasticsearchOperation::ScanQuery,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.domain_endpoint_index()
                ),
                |r| r.json(&query),
            )
            .await?;
        validate_scan_search_response(&response)?;
        let total = response
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok(total > 0)
    }

    pub(crate) async fn get_domain_favicon(
        &self,
        icon_md5: &str,
    ) -> Result<Option<FaviconStored>, String> {
        if !self.enabled() {
            return Ok(None);
        }
        let md5 = icon_md5.trim().to_ascii_lowercase();
        if md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(None);
        }
        self.ensure_domain_endpoint_indices().await?;
        let response = self
            .send_request(
                ElasticsearchOperation::ScanQuery,
                Method::GET,
                &format!("/{}/_doc/{md5}", self.domain_favicon_index()),
                |r| r,
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let body: Value = response.json().await.map_err(|e| e.to_string())?;
        if body.get("found").and_then(Value::as_bool) != Some(true) {
            return Ok(None);
        }
        let Some(source) = body.get("_source") else {
            return Ok(None);
        };
        Ok(serde_json::from_value(source.clone()).ok())
    }

    pub(crate) async fn search_domain_endpoints(
        &self,
        scope_type: &str,
        scope_id: i32,
        filter: Value,
        limit: i64,
        offset: i64,
        sort: SearchSort,
    ) -> Result<DomainEndpointSearchResult, String> {
        self.ensure_domain_endpoint_indices().await?;
        let mut sort_clauses = match sort.field {
            SearchSortField::Ip => vec![json!({"ip": {"order": sort.order_name()}})],
            SearchSortField::Port => vec![json!({"port": {"order": sort.order_name()}})],
            SearchSortField::FirstSeen => {
                vec![json!({"first_seen": {"order": sort.order_name()}})]
            }
            SearchSortField::LastSeen => {
                vec![json!({"last_seen": {"order": sort.order_name()}})]
            }
        };
        sort_clauses.push(json!({"endpoint_key": {"order": "asc"}}));
        let query = json!({
            "from": offset.max(0),
            "size": limit.clamp(1, 200),
            "track_total_hits": true,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"scope_type": scope_type}},
                        {"term": {"scope_id": scope_id}},
                        filter
                    ]
                }
            },
            "sort": sort_clauses
        });
        let response = self
            .send_json_request(
                ElasticsearchOperation::ScanQuery,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.domain_endpoint_index()
                ),
                |r| r.json(&query),
            )
            .await?;
        validate_scan_search_response(&response)?;
        let es_took_ms = response.get("took").and_then(Value::as_u64).unwrap_or(0);
        let total = response
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let items = response
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|hit| hit.get("_source").cloned())
            .collect();
        Ok(DomainEndpointSearchResult {
            items,
            total,
            es_took_ms,
        })
    }

    pub(crate) async fn count_domain_endpoints(
        &self,
        scope_type: &str,
        scope_id: i32,
        filter: Value,
    ) -> Result<(u64, u64), String> {
        self.ensure_domain_endpoint_indices().await?;
        let query = json!({
            "size": 0,
            "track_total_hits": true,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"scope_type": scope_type}},
                        {"term": {"scope_id": scope_id}},
                        filter
                    ]
                }
            }
        });
        let response = self
            .send_json_request(
                ElasticsearchOperation::ScanQuery,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.domain_endpoint_index()
                ),
                |r| r.json(&query),
            )
            .await?;
        validate_scan_search_response(&response)?;
        let es_took_ms = response.get("took").and_then(Value::as_u64).unwrap_or(0);
        let total = response
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Ok((total, es_took_ms))
    }

    /// Look up already-discovered open SNI/Host-sensitive ports on `ips` in
    /// `current_endpoint_index` so DNS resolution can feed known non-standard
    /// Web/TLS ports into `domain_probe` without blind port guessing.
    pub(crate) async fn known_open_web_tls_ports(
        &self,
        scope_type: &str,
        scope_id: i32,
        ips: &[IpAddr],
    ) -> Result<HashMap<IpAddr, Vec<u16>>, String> {
        if !self.enabled() || ips.is_empty() {
            return Ok(HashMap::new());
        }
        let ip_strings: Vec<String> = ips.iter().take(256).map(ToString::to_string).collect();
        let query = json!({
            "size": 1000,
            "track_total_hits": false,
            "_source": ["ip", "port", "service"],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"scope_type": scope_type}},
                        {"term": {"scope_id": scope_id}},
                        {"terms": {"ip": ip_strings}},
                        {"terms": {"service": crate::domain_probe::DOMAIN_SENSITIVE_SCHEMES}}
                    ]
                }
            }
        });
        let response = self
            .send_json_request(
                ElasticsearchOperation::ScanQuery,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.inner.config.current_endpoint_index
                ),
                |r| r.timeout(Duration::from_millis(800)).json(&query),
            )
            .await?;
        if response.get("error").is_some() {
            return Ok(HashMap::new());
        }
        let mut by_ip: HashMap<IpAddr, BTreeSet<u16>> = HashMap::new();
        for hit in response
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(source) = hit.get("_source") else {
                continue;
            };
            let Some(ip) = source
                .get("ip")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<IpAddr>().ok())
            else {
                continue;
            };
            let Some(port) = source
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0)
            else {
                continue;
            };
            by_ip.entry(ip).or_default().insert(port);
        }
        Ok(by_ip
            .into_iter()
            .map(|(ip, ports)| (ip, ports.into_iter().collect()))
            .collect())
    }

    /// When a `domain_endpoint` search for a specific domain returns 0 hits,
    /// inspect `dns_record_index` and `current_endpoint_index` to inform the
    /// caller if DNS answers + known IP ports already exist (先 IP 后 DNS).
    pub(crate) async fn domain_dns_clue(
        &self,
        pool: &Pool,
        domain: &str,
        scope_type: &str,
        scope_id: i32,
    ) -> Result<Option<Value>, String> {
        if !self.enabled() {
            return Ok(None);
        }
        let Ok(domain) = crate::dns::canonical_domain(domain) else {
            return Ok(None);
        };
        let dns_query = json!({
            "size": 64,
            "track_total_hits": false,
            "_source": ["record_type", "value", "ip", "target_domain", "last_task_id"],
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"tenant_id": "default"}},
                        {"term": {"state": "active"}},
                        {"term": {"domain": domain}},
                        {"terms": {"record_type": ["A", "AAAA", "CNAME", "HTTPS", "SVCB"]}}
                    ]
                }
            }
        });
        let dns_resp = self
            .send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.inner.config.dns_record_index
                ),
                |r| r.timeout(Duration::from_millis(600)).json(&dns_query),
            )
            .await?;
        let hits = dns_resp
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if hits.is_empty() {
            return Ok(None);
        }
        let owned_tasks = if matches!(scope_type, "user" | "api_client") {
            let task_ids: Vec<&str> = hits
                .iter()
                .filter_map(|hit| hit.pointer("/_source/last_task_id").and_then(Value::as_str))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut owned = BTreeSet::new();
            if !task_ids.is_empty() {
                let client = pool.get().await.map_err(|error| error.to_string())?;
                let sql = if scope_type == "api_client" {
                    "SELECT task_id FROM scan_task WHERE api_client_id = $1 AND task_id = ANY($2)"
                } else {
                    "SELECT task_id FROM scan_task WHERE user_id = $1 AND task_id = ANY($2)"
                };
                owned.extend(
                    client
                        .query(sql, &[&scope_id, &task_ids])
                        .await
                        .map_err(|error| error.to_string())?
                        .iter()
                        .map(|row| row.get::<_, String>(0)),
                );
            }
            Some(owned)
        } else {
            None
        };
        let hits = filter_dns_clue_hits(hits, owned_tasks.as_ref());
        if hits.is_empty() {
            return Ok(None);
        }
        let mut resolved_ips = BTreeSet::new();
        let mut cname_targets = BTreeSet::new();
        let mut svcb_hints = Vec::new();
        for hit in hits {
            let Some(src) = hit.get("_source") else {
                continue;
            };
            match src.get("record_type").and_then(Value::as_str) {
                Some("A" | "AAAA") => {
                    if let Some(ip) = src
                        .get("ip")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<IpAddr>().ok())
                    {
                        resolved_ips.insert(ip);
                    }
                }
                Some("CNAME") => {
                    if let Some(target) = src.get("target_domain").and_then(Value::as_str) {
                        cname_targets.insert(target.to_owned());
                    }
                }
                Some(kind @ ("HTTPS" | "SVCB")) => {
                    if let Some(val) = src.get("value").and_then(Value::as_str)
                        && let Some(hint) = crate::dns::parse_svcb_rdata(kind, val)
                    {
                        svcb_hints.push(json!(hint));
                    }
                }
                _ => {}
            }
        }
        let mut known_open_ports = Vec::new();
        if !resolved_ips.is_empty() {
            let ip_list: Vec<String> = resolved_ips.iter().map(ToString::to_string).collect();
            let ep_query = json!({
                "size": 100,
                "track_total_hits": false,
                "_source": ["ip", "port", "protocol", "service"],
                "query": {
                    "bool": {
                        "filter": [
                            {"term": {"scope_type": scope_type}},
                            {"term": {"scope_id": scope_id}},
                            {"terms": {"ip": ip_list}}
                        ]
                    }
                }
            });
            if let Ok(ep_resp) = self
                .send_json_request(
                    ElasticsearchOperation::ScanQuery,
                    Method::POST,
                    &format!(
                        "/{}/_search?{SCAN_INDEX_OPTIONS}",
                        self.inner.config.current_endpoint_index
                    ),
                    |r| r.timeout(Duration::from_millis(600)).json(&ep_query),
                )
                .await
            {
                for hit in ep_resp
                    .pointer("/hits/hits")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(src) = hit.get("_source") {
                        known_open_ports.push(json!({
                            "ip": src.get("ip"),
                            "port": src.get("port"),
                            "protocol": src.get("protocol"),
                            "service": src.get("service"),
                        }));
                    }
                }
            }
        }
        Ok(Some(json!({
            "domain": domain,
            "resolved_ips": resolved_ips.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "cname_targets": cname_targets.into_iter().collect::<Vec<_>>(),
            "svcb_hints": svcb_hints,
            "known_open_ports": known_open_ports,
            "probe_recommended": !resolved_ips.is_empty(),
        })))
    }

    /// Fetch current and historical DNS resource records for a canonical domain
    /// from `dns_record_index`, bounded by `limit`, along with the exact hit total.
    pub(crate) async fn domain_dns_records(
        &self,
        domain: &str,
        limit: usize,
    ) -> Result<(Vec<Value>, i64), String> {
        if !self.enabled() {
            return Err("domain DNS lookup requires elasticsearch.enabled=true".into());
        }
        let query = json!({
            "size": limit.clamp(1, 500),
            "track_total_hits": true,
            "query": {
                "bool": {
                    "filter": [
                        {"term": {"tenant_id": "default"}},
                        {"term": {"domain": domain}}
                    ]
                }
            },
            "sort": [
                {"last_seen_ms": {"order": "desc", "missing": "_last"}},
                {"record_type": "asc"}
            ]
        });
        let response = self
            .send_json_request(
                ElasticsearchOperation::DomainFilter,
                Method::POST,
                &format!(
                    "/{}/_search?{SCAN_INDEX_OPTIONS}",
                    self.inner.config.dns_record_index
                ),
                |r| r.json(&query),
            )
            .await?;
        validate_scan_search_response(&response)?;
        let items: Vec<Value> = response
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|hit| hit.get("_source").cloned())
            .collect();
        let total = response
            .pointer("/hits/total/value")
            .and_then(Value::as_i64)
            .unwrap_or(items.len() as i64);
        Ok((items, total))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_endpoint_identity_separates_vhosts_and_schemes() {
        let a_https = domain_endpoint_doc_id("global", 0, "a.example.com", "https", 443);
        let b_https = domain_endpoint_doc_id("global", 0, "b.example.com", "https", 443);
        let a_http = domain_endpoint_doc_id("global", 0, "a.example.com", "http", 443);
        let a_upper = domain_endpoint_doc_id("global", 0, "A.Example.COM.", "HTTPS", 443);
        assert_ne!(a_https, b_https);
        assert_ne!(a_https, a_http);
        assert_eq!(a_https, a_upper);
    }

    #[test]
    fn domain_endpoint_mapping_is_strict_and_excludes_raw_data_and_favicon_blob() {
        let map = domain_endpoint_mapping();
        assert_eq!(map["dynamic"], "strict");
        let props = map["properties"].as_object().unwrap();
        for required in [
            "domain",
            "domain_reversed",
            "sni",
            "http_host",
            "scheme",
            "port",
            "ip",
            "resolved_ips",
            "http_status_code",
            "title",
            "tls_subject",
            "tls_names",
            "tls_hostname_match",
            "icon_md5",
            "js_md5",
            "web",
            "cdn",
            "cdn_flag",
            "first_seen",
            "last_seen",
            "observation_ref",
        ] {
            assert!(props.contains_key(required), "missing field {required}");
        }
        assert!(!props.contains_key("data"));
        assert!(!props.contains_key("favicon"));
    }

    #[test]
    fn raw_observation_doc_keys_match_strict_scan_observation_template() {
        let context = ScanBatchContext {
            task_id: "00000000-0000-0000-0000-000000000001".into(),
            execution_id: "00000000-0000-0000-0000-000000000002".into(),
            user_id: 1,
            task_source: "dns_follow_up".into(),
            scanner_id: "00000000-0000-0000-0000-000000000003".into(),
            scanner_name: Some("scanner-1".into()),
            upload_id: "00000000-0000-0000-0000-000000000004".into(),
            batch_index: 0,
            is_final: true,
        };
        let item = DomainEndpointWrite {
            domain: "app.example.com".into(),
            sni: Some("app.example.com".into()),
            http_host: Some("app.example.com".into()),
            scheme: "https".into(),
            port: 443,
            protocol: "tcp".into(),
            ip: "192.0.2.1".into(),
            resolved_ips: vec!["192.0.2.1".into()],
            cname_chain: vec![],
            svcb_hints: vec![],
            http_status_code: Some(200),
            title: Some("App".into()),
            http_header: vec![],
            http_headers: vec![],
            http_body: None,
            http_body_truncated: false,
            final_url: None,
            banner: Some("HTTP/1.1 200 OK".into()),
            tls_mode: None,
            tls_version: None,
            tls_cipher_suite: None,
            tls_subject: None,
            tls_issuer: None,
            tls_names: vec![],
            tls_serial_number: None,
            tls_not_before: None,
            tls_not_after: None,
            tls_fingerprint_sha256: None,
            tls_self_signed: None,
            tls_hostname_match: None,
            icon_md5: None,
            favicon_url: None,
            favicon: None,
            js_names: vec![],
            js_md5s: vec![],
            web: json!({}),
            products: json!([]),
            jarm: None,
            ja3s: None,
            cdn: json!({}),
            cdn_flag: false,
            cdn_fronting: "none".into(),
            asn: None,
            asn_number: None,
            isp: None,
            as_org: None,
            country_code: None,
            country_name: None,
            region_name: None,
            city_name: None,
            latitude: None,
            longitude: None,
            source: "domain_probe".into(),
            observed_at_ms: 1_700_000_000_000,
            raw_data: Some(json!({"evidence": []})),
        };
        let raw_doc = build_domain_endpoint_raw_observation_doc(&context, &item);
        let template = super::scan_observation_template("scan-observations", 0);
        let allowed_props = template["template"]["mappings"]["properties"]
            .as_object()
            .expect("template properties");
        let raw_obj = raw_doc.as_object().expect("raw_doc object");
        assert!(!raw_obj.contains_key("@timestamp"));
        for key in raw_obj.keys() {
            assert!(
                allowed_props.contains_key(key),
                "raw_doc key `{key}` is missing from strict scan_observation_template"
            );
        }
    }

    #[test]
    fn filter_dns_clue_hits_enforces_task_ownership_for_scoped_viewers() {
        let hits = vec![
            json!({"_source": {"record_type": "A", "ip": "192.0.2.1", "last_task_id": "mine"}}),
            json!({"_source": {"record_type": "A", "ip": "192.0.2.2", "last_task_id": "other"}}),
            json!({"_source": {"record_type": "A", "ip": "192.0.2.3"}}),
        ];
        let owned = BTreeSet::from(["mine".to_owned()]);
        let scoped = filter_dns_clue_hits(hits.clone(), Some(&owned));
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0]["_source"]["ip"], "192.0.2.1");

        let global = filter_dns_clue_hits(hits, None);
        assert_eq!(global.len(), 3);
    }
}
