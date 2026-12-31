//! Transactional ingestion pipeline for `domain_probe` tasks (`kind = "domain_endpoint"`).
//!
//! Validates every observation strictly against `scan_plan.domain_probe_targets`,
//! enriches with MaxMind, `search_content`, `web_assets`, `web_detection`,
//! `service_products`, and `cdn` (combining CNAME chain + HTTP headers + TLS + IP),
//! and writes to Elasticsearch without holding any PostgreSQL lock across ES I/O.

use super::model::*;
use super::storage::{
    ResultOrigin, confirm_ingest_assignment, scanner_ingest_permission,
    scanner_result_database_error, validate_execution_upload_ids,
};
use super::telemetry::WriteStage;
use super::upload_stream;
use super::validation::{sanitize_json_value, sanitize_text};
use crate::clock::get_unix_epoch_ms;
use crate::domain_probe::{DomainProbeTarget, is_domain_sensitive_scheme, tls_names_match_domain};
use crate::elasticsearch::domain_endpoints::DomainEndpointWrite;
use crate::elasticsearch::{ElasticsearchService, ScanBatchContext};
use crate::identity::hash_scanner_token;
use crate::maxmind::MaxMindState;
use crate::scan_control::dispatch::refresh_task_aggregate;
use serde_json::{Value, json};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

const DOMAIN_PROBE_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const DOMAIN_PROBE_LEASE_SECONDS: i64 = 45;

async fn record_domain_probe_batch_write_error(
    pool: &deadpool_postgres::Pool,
    execution_id: i32,
    upload_id: &str,
    batch_index: i32,
    write_token: Uuid,
    message: &str,
) {
    let message = message.chars().take(2_000).collect::<String>();
    let Ok(Ok(client)) = tokio::time::timeout(Duration::from_secs(1), pool.get()).await else {
        tracing::warn!(
            event = "DomainProbeBatchWriteErrorNotRecorded",
            execution_id,
            upload_id,
            batch_index,
            "无法获取 PostgreSQL 连接记录 domain_probe 批次写入错误"
        );
        return;
    };
    if let Err(error) = client
        .execute(
            "UPDATE scan_result_batch SET last_write_error = $5, \
             write_token = NULL, write_lease_expires_at = NULL \
             WHERE execution_id = $1 AND upload_id = $2 AND batch_index = $3 \
               AND storage_backend = 'pending' AND write_token = $4;",
            &[
                &execution_id,
                &upload_id,
                &batch_index,
                &write_token,
                &message,
            ],
        )
        .await
    {
        tracing::warn!(
            event = "DomainProbeBatchWriteErrorNotRecorded",
            execution_id,
            upload_id,
            batch_index,
            %error,
            "记录 domain_probe 批次写入错误失败"
        );
    }
}

fn batch_checksum(
    execution_id: &str,
    upload_id: &str,
    batch_index: i32,
    is_final: bool,
    items: &[&DomainEndpointInput],
) -> Result<String, SaveScannerResultsError> {
    let bytes = serde_json::to_vec(&json!({
        "execution_id": execution_id,
        "upload_id": upload_id,
        "batch_index": batch_index,
        "is_final": is_final,
        "items": items.iter().map(|i| json!({
            "domain": i.domain,
            "sni": i.sni,
            "scheme": i.scheme,
            "ip": i.ip,
            "port": i.port,
            "protocol": i.protocol,
            "http_status_code": i.http_status_code,
            "banner": i.banner,
            "source": i.source,
            "data": i.data,
            "observed_at": i.observed_at,
        })).collect::<Vec<_>>(),
    }))
    .map_err(scanner_result_database_error)?;
    Ok(openssl::sha::sha256(&bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

struct DomainEndpointInput {
    domain: String,
    sni: Option<String>,
    scheme: String,
    ip: String,
    parsed_ip: IpAddr,
    port: u16,
    protocol: String,
    http_status_code: Option<u16>,
    banner: Option<String>,
    source: String,
    data: Option<Value>,
    observed_at: Option<i64>,
}

fn validate_against_plan(
    plan: &Value,
    items: &[DomainEndpointInput],
) -> Result<HashMap<String, DomainProbeTarget>, SaveScannerResultsError> {
    let targets: Vec<DomainProbeTarget> = plan
        .get("domain_probe_targets")
        .cloned()
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    if targets.is_empty() && !items.is_empty() {
        return Err(SaveScannerResultsError::InvalidUpload(
            "domain_probe task has no assigned domain_probe_targets".into(),
        ));
    }
    let mut by_domain: HashMap<String, Vec<DomainProbeTarget>> = HashMap::new();
    let mut primary_meta: HashMap<String, DomainProbeTarget> = HashMap::new();
    for target in targets {
        let key = target.domain.to_ascii_lowercase();
        primary_meta
            .entry(key.clone())
            .or_insert_with(|| target.clone());
        by_domain.entry(key).or_default().push(target);
    }

    for item in items {
        if !is_domain_sensitive_scheme(&item.scheme) {
            return Err(SaveScannerResultsError::InvalidUpload(format!(
                "scheme '{}' is not a domain-sensitive protocol",
                item.scheme
            )));
        }
        let Some(candidates) = by_domain.get(&item.domain) else {
            return Err(SaveScannerResultsError::InvalidUpload(format!(
                "domain_endpoint domain '{}' is outside assigned task targets",
                item.domain
            )));
        };
        let allowed = candidates.iter().any(|target| {
            let ip_ok = target
                .ip
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip == item.parsed_ip)
                || target
                    .fallback_ips
                    .iter()
                    .any(|fb| fb.parse::<IpAddr>().is_ok_and(|ip| ip == item.parsed_ip));
            ip_ok && target.ports.contains(&item.port)
        });
        if !allowed {
            return Err(SaveScannerResultsError::InvalidUpload(format!(
                "domain_endpoint ({}, {}, {}) is outside assigned task scope",
                item.domain, item.ip, item.port
            )));
        }
    }
    Ok(primary_meta)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn save_domain_probe_results(
    pool: &deadpool_postgres::Pool,
    maxmind: &MaxMindState,
    elasticsearch: &ElasticsearchService,
    upload: &ScannerResultUpload,
    token: &str,
    token_pepper: &str,
) -> Result<usize, SaveScannerResultsError> {
    if !elasticsearch.enabled() {
        return Err(SaveScannerResultsError::Storage(
            "domain_probe observations require elasticsearch.enabled=true".into(),
        ));
    }
    let mut items = Vec::with_capacity(upload.observations.len());
    for obs in &upload.observations {
        match obs {
            ScannerObservation::DomainEndpoint {
                domain,
                sni,
                scheme,
                ip,
                port,
                protocol,
                service: _,
                http_status_code,
                banner,
                source,
                data,
                observed_at,
            } => {
                let domain = crate::dns::canonical_scan_domain(domain)
                    .map_err(SaveScannerResultsError::InvalidUpload)?;
                let parsed_ip = ip.trim().parse::<IpAddr>().map_err(|_| {
                    SaveScannerResultsError::InvalidUpload(format!(
                        "invalid domain_endpoint ip '{ip}'"
                    ))
                })?;
                let scheme = sanitize_text(scheme).trim().to_ascii_lowercase();
                if scheme.is_empty() {
                    return Err(SaveScannerResultsError::InvalidUpload(
                        "domain_endpoint scheme must not be empty".into(),
                    ));
                }
                let sni = sni
                    .as_deref()
                    .and_then(|s| crate::dns::canonical_domain(s).ok());
                items.push(DomainEndpointInput {
                    domain,
                    sni,
                    scheme,
                    ip: parsed_ip.to_string(),
                    parsed_ip,
                    port: *port,
                    protocol: sanitize_text(protocol).trim().to_ascii_lowercase(),
                    http_status_code: *http_status_code,
                    banner: banner.as_deref().map(sanitize_text),
                    source: sanitize_text(source),
                    data: data.clone().map(sanitize_json_value),
                    observed_at: *observed_at,
                });
            }
            _ => {
                return Err(SaveScannerResultsError::InvalidUpload(
                    "a domain_probe upload batch may contain only domain_endpoint observations"
                        .into(),
                ));
            }
        }
    }

    let observation_count = i32::try_from(items.len()).map_err(|_| {
        SaveScannerResultsError::ObservationLimitExceeded {
            actual: items.len(),
            limit: i32::MAX as usize,
        }
    })?;
    let upload_id = upload
        .upload_id
        .expect("typed upload_id was validated")
        .to_string();
    let batch_index = i32::try_from(upload.batch_index.expect("typed batch_index was validated"))
        .map_err(|_| {
        SaveScannerResultsError::InvalidUpload("batch_index is too large".into())
    })?;
    let is_final = upload.is_final.expect("typed is_final was validated");

    let mut client = crate::db::acquire_write_connection(pool, "reserve_domain_probe_batch")
        .await
        .map_err(scanner_result_database_error)?;
    let transaction = client
        .transaction()
        .await
        .map_err(scanner_result_database_error)?;
    transaction
        .batch_execute("SET LOCAL lock_timeout = '1500ms'; SET LOCAL statement_timeout = '5s';")
        .await
        .map_err(scanner_result_database_error)?;

    let token_hash =
        hash_scanner_token(token, token_pepper).map_err(scanner_result_database_error)?;
    let scanner_id = upload.scanner_id.to_string();
    let stage = WriteStage::new("authenticate_domain_probe_execution");
    let scanner_publish_global = scanner_ingest_permission(
        &transaction,
        &scanner_id,
        &token_hash,
        ResultOrigin::Scanner,
    )
    .await?;

    let task = transaction
        .query_opt(
            "SELECT t.id AS task_id, t.user_id, t.task_source, t.task_kind, t.scan_profile, \
             t.scan_plan, t.api_client_id, t.generation_metadata, \
             e.id AS execution_id, e.execution_id AS public_execution_id, e.execution_status, \
             e.task_start_time, scan_execution_global_allowed(t, e) AS global_allowed, \
             NOT e.cancel_requested AND api_scan_task_enabled(t) AND dns_scan_task_enabled(t) \
                 AND monitor_scan_task_enabled(t) AND generation_scan_task_enabled(t,$2) \
                 AND user_scan_scanner_allowed(t,$2) AS authorized, \
             COALESCE(s.name, e.assigned_scanner_id) AS scanner_name \
             FROM scan_task t JOIN scan_task_execution e ON e.task_id = t.id \
             LEFT JOIN scanner_info s ON s.scanner_id = e.assigned_scanner_id \
             WHERE t.task_id = $1 AND e.assigned_scanner_id = $2 \
             AND e.execution_status IN ('running', 'succeeded') LIMIT 1 FOR UPDATE OF e;",
            &[&upload.task_id.to_string(), &scanner_id],
        )
        .await
        .map_err(scanner_result_database_error)?;
    let Some(task) = task else {
        return Err(SaveScannerResultsError::TaskNotFound);
    };
    stage.finish(true);

    let already_succeeded = task.get::<_, String>("execution_status") == "succeeded";
    if !already_succeeded && !task.get::<_, bool>("authorized") {
        return Err(SaveScannerResultsError::TaskNotOwned);
    }
    if task.get::<_, &str>("scan_profile") != "domain_probe"
        || task.get::<_, &str>("task_kind") != "domain_probe"
    {
        return Err(SaveScannerResultsError::InvalidUpload(
            "task does not accept domain_endpoint observations".into(),
        ));
    }

    let scan_plan: Value = task.get("scan_plan");
    let target_meta = validate_against_plan(&scan_plan, &items)?;
    let task_db_id: i32 = task.get("task_id");
    let execution_db_id: i32 = task.get("execution_id");
    let api_client_id: Option<i32> = task.get("api_client_id");
    let _ = scanner_publish_global;
    let publish_global = true;
    let fallback_observed_at = task
        .get::<_, Option<i64>>("task_start_time")
        .unwrap_or_else(get_unix_epoch_ms);

    validate_execution_upload_ids(
        &transaction,
        execution_db_id,
        std::slice::from_ref(&upload_id),
    )
    .await?;

    let context = ScanBatchContext {
        task_id: upload.task_id.to_string(),
        execution_id: task.get("public_execution_id"),
        user_id: task.get("user_id"),
        task_source: task.get("task_source"),
        scanner_id: scanner_id.clone(),
        scanner_name: task.get("scanner_name"),
        upload_id: upload_id.clone(),
        batch_index,
        is_final,
    };

    let item_refs: Vec<&DomainEndpointInput> = items.iter().collect();
    let payload_checksum = batch_checksum(
        &context.execution_id,
        &upload_id,
        batch_index,
        is_final,
        &item_refs,
    )?;

    if is_final {
        upload_stream::validate_final(
            &transaction,
            execution_db_id,
            &upload_id,
            batch_index,
            "domain_probe",
            false,
        )
        .await?;
    }

    let write_token = Uuid::new_v4();
    if let Some(existing) = transaction
        .query_opt(
            "SELECT is_final, observation_count, payload_checksum, storage_backend \
             FROM scan_result_batch WHERE execution_id = $1 AND upload_id = $2 AND batch_index = $3;",
            &[&execution_db_id, &upload_id, &batch_index],
        )
        .await
        .map_err(scanner_result_database_error)?
    {
        let existing_checksum: Option<String> = existing.get("payload_checksum");
        let matches = existing.get::<_, bool>("is_final") == is_final
            && existing.get::<_, i32>("observation_count") == observation_count
            && existing_checksum.as_deref() == Some(payload_checksum.as_str());
        if !matches {
            return Err(SaveScannerResultsError::BatchPayloadConflict {
                execution_id: execution_db_id,
                upload_id: upload_id.clone(),
                batch_index,
                content_kind: "domain_probe",
                expected_checksum: existing_checksum,
                received_checksum: payload_checksum,
            });
        }
        if existing.get::<_, String>("storage_backend") != "pending" {
            transaction
                .commit()
                .await
                .map_err(scanner_result_database_error)?;
            return Ok(0);
        }
        let claimed = transaction
            .query_opt(
                "UPDATE scan_result_batch SET write_token = $4, \
                 write_lease_expires_at = clock_timestamp() + ($5::BIGINT * INTERVAL '1 second'), \
                 write_started_at = clock_timestamp(), write_attempts = write_attempts + 1, \
                 last_write_error = NULL \
                 WHERE execution_id = $1 AND upload_id = $2 AND batch_index = $3 \
                   AND storage_backend = 'pending' \
                   AND (write_token IS NULL OR write_lease_expires_at IS NULL \
                        OR write_lease_expires_at <= clock_timestamp()) \
                 RETURNING write_attempts;",
                &[
                    &execution_db_id,
                    &upload_id,
                    &batch_index,
                    &write_token,
                    &DOMAIN_PROBE_LEASE_SECONDS,
                ],
            )
            .await
            .map_err(scanner_result_database_error)?;
        if claimed.is_none() {
            return Err(SaveScannerResultsError::BatchBusy {
                retry_after_seconds: 2,
            });
        }
    } else {
        upload_stream::ensure_open(
            &transaction,
            execution_db_id,
            &upload_id,
            batch_index,
            "domain_probe",
        )
        .await?;
        if already_succeeded {
            return Err(SaveScannerResultsError::CompletedExecutionNewBatch {
                execution_id: execution_db_id,
                upload_id: upload_id.clone(),
                batch_index,
            });
        }
        transaction
            .execute(
                "INSERT INTO scan_result_batch (execution_id, upload_id, batch_index, is_final, \
                 observation_count, protocol_version, payload_checksum, storage_backend, \
                 storage_references, write_token, write_lease_expires_at, write_attempts, \
                 write_started_at, scope_validated) \
                 VALUES ($1, $2, $3, $4, $5, 4, $6, 'pending', '[]'::JSONB, $7, \
                         clock_timestamp() + ($8::BIGINT * INTERVAL '1 second'), 1, clock_timestamp(), TRUE);",
                &[
                    &execution_db_id,
                    &upload_id,
                    &batch_index,
                    &is_final,
                    &observation_count,
                    &payload_checksum,
                    &write_token,
                    &DOMAIN_PROBE_LEASE_SECONDS,
                ],
            )
            .await
            .map_err(scanner_result_database_error)?;
    }

    let parent_exec_id = task
        .get::<_, Option<Value>>("generation_metadata")
        .as_ref()
        .and_then(|m| m.pointer("/domain_probe/parent_execution_db_id"))
        .and_then(Value::as_i64)
        .and_then(|id| i32::try_from(id).ok());

    // Release PG write lock & connection before reading bindings or running ES I/O.
    transaction
        .commit()
        .await
        .map_err(scanner_result_database_error)?;
    drop(client);

    // Load optional DNS metadata (all resolved IPs, deduplicated svcb_hints) for
    // only this batch's domains using a short read connection outside the write tx.
    let mut binding_ips: HashMap<String, Vec<String>> = HashMap::new();
    let mut binding_svcb: HashMap<String, Vec<Value>> = HashMap::new();
    if let Some(parent_exec_id) = parent_exec_id {
        let batch_domains: Vec<String> = items
            .iter()
            .map(|item| item.domain.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !batch_domains.is_empty()
            && let Ok(read_conn) = pool.get().await
            && let Ok(rows) = read_conn
                .query(
                    "SELECT domain, host(ip_address) AS ip, svcb_hints \
                     FROM dns_resolved_binding WHERE execution_id = $1 AND domain = ANY($2);",
                    &[&parent_exec_id, &batch_domains],
                )
                .await
        {
            for row in rows {
                let d: String = row.get("domain");
                if let Some(ip) = row.get::<_, Option<String>>("ip") {
                    let entry = binding_ips.entry(d.clone()).or_default();
                    if !entry.contains(&ip) && entry.len() < 32 {
                        entry.push(ip);
                    }
                }
                let hints: Value = row.get("svcb_hints");
                if let Some(arr) = hints.as_array()
                    && !arr.is_empty()
                {
                    let entry = binding_svcb.entry(d).or_default();
                    for hint in arr {
                        if !entry.contains(hint) {
                            entry.push(hint.clone());
                        }
                    }
                }
            }
        }
    }

    let cdn_matcher = crate::cdn::active_matcher();
    let mut ip_intel_cache = HashMap::new();
    let mut writes = Vec::with_capacity(items.len());
    let mut unique_ips = BTreeSet::new();

    for item in items {
        unique_ips.insert(item.ip.clone());
        let observed_at_ms = item.observed_at.unwrap_or(fallback_observed_at);
        let intel = ip_intel_cache
            .entry(item.parsed_ip)
            .or_insert_with(|| maxmind.lookup(item.parsed_ip))
            .clone();
        let extracted = crate::search_content::extract_search_content(item.data.as_ref());
        let web_assets = crate::web_assets::extract(item.data.as_ref());
        let http_headers_cdn = crate::cdn::extract_http_headers(item.data.as_ref());
        let tls_default_cert = crate::cdn::extract_tls_default_cert(item.data.as_ref());

        // Synchronous web tech detection so `tech` is immediately searchable.
        let web_inference = crate::web_detection::infer_with_excerpt_limit(
            Some(item.scheme.as_str()),
            item.data.as_ref(),
            observed_at_ms,
            None,
            256,
        );

        let assessment = crate::service_fingerprint::assess(
            item.data.as_ref(),
            observed_at_ms,
            &context.task_id,
            &context.execution_id,
        );
        let product_detection = crate::service_products::infer_with_certificate(
            item.data.as_ref(),
            observed_at_ms,
            None,
            &assessment,
        );
        let jarm = product_detection
            .product_identification
            .jarm
            .as_ref()
            .and_then(|j| j.fingerprint.clone());
        let ja3s = product_detection.product_identification.ja3s.clone();

        let meta = target_meta.get(&item.domain);
        let cname_chain = meta.map(|m| m.cname_chain.clone()).unwrap_or_default();
        let mut resolved_ips = binding_ips.get(&item.domain).cloned().unwrap_or_default();
        if !resolved_ips.contains(&item.ip) {
            resolved_ips.insert(0, item.ip.clone());
        }
        let parsed_resolved: Vec<IpAddr> = resolved_ips
            .iter()
            .filter_map(|s| s.parse::<IpAddr>().ok())
            .collect();

        // Joint CDN inference combining domain CNAME chain + endpoint headers/TLS/IP.
        let endpoint_cdn = crate::cdn::infer_endpoint(
            &crate::cdn::EndpointInput {
                ip: Some(item.parsed_ip),
                asn: intel.asn.as_deref(),
                tls_names: &extracted.tls_names,
                tls_issuer: extracted.tls_issuer.as_deref(),
                tls_default_cert,
                http_headers: &http_headers_cdn,
                web: Some(&web_inference),
                ip_reverse_hint: None,
                evaluated_at: observed_at_ms,
            },
            &cdn_matcher,
        );
        let mut endpoint_hints = std::collections::BTreeMap::new();
        if endpoint_cdn.is_cdn
            && let (Some(provider), Some(kind)) =
                (endpoint_cdn.provider.as_ref(), endpoint_cdn.kind)
        {
            endpoint_hints.insert(item.parsed_ip, (provider.clone(), kind));
        }
        let (domain_cdn, fronting) = crate::cdn::infer_domain(
            &item.domain,
            &cname_chain,
            &parsed_resolved,
            &endpoint_hints,
            &cdn_matcher,
            observed_at_ms,
        );
        let effective_cdn = if domain_cdn.score >= endpoint_cdn.score {
            domain_cdn
        } else {
            endpoint_cdn
        };
        let cdn_flag = effective_cdn.is_cdn;

        let asn_number = intel.asn.as_deref().and_then(|s| {
            s.trim_start_matches(['A', 'S', 'a', 's'])
                .parse::<i64>()
                .ok()
        });
        let final_url = item
            .data
            .as_ref()
            .and_then(|d| d.get("evidence"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .find(|e| e.get("module").and_then(Value::as_str) == Some("web_assets"))
                    .and_then(|e| e.pointer("/result/landing/url"))
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            });
        let tls_hostname_match = if extracted.tls_names.is_empty() {
            None
        } else {
            Some(tls_names_match_domain(&item.domain, &extracted.tls_names))
        };
        let http_header_lines: Vec<String> = extracted
            .http_headers
            .iter()
            .map(|h| h.formatted_line())
            .collect();
        let search_http_headers: Vec<Value> = extracted
            .http_headers
            .iter()
            .map(|h| json!({"name": h.name, "value": h.value}))
            .collect();

        writes.push(DomainEndpointWrite {
            domain: item.domain.clone(),
            sni: item
                .sni
                .or(extracted.tls_sni)
                .or_else(|| Some(item.domain.clone())),
            http_host: extracted.http_host.or_else(|| Some(item.domain.clone())),
            scheme: item.scheme,
            port: item.port,
            protocol: if item.protocol.is_empty() {
                "tcp".into()
            } else {
                item.protocol
            },
            ip: item.ip,
            resolved_ips,
            cname_chain,
            svcb_hints: binding_svcb.get(&item.domain).cloned().unwrap_or_default(),
            http_status_code: item.http_status_code.or(extracted.http_status_code),
            title: extracted.title,
            http_header: http_header_lines,
            http_headers: search_http_headers,
            http_body: extracted.http_body,
            http_body_truncated: extracted.http_body_truncated,
            final_url,
            banner: item.banner,
            tls_mode: extracted.tls_mode,
            tls_version: extracted.tls_version,
            tls_cipher_suite: extracted.tls_cipher_suite,
            tls_subject: extracted.tls_subject,
            tls_issuer: extracted.tls_issuer,
            tls_names: extracted.tls_names,
            tls_serial_number: extracted.tls_serial_number,
            tls_not_before: extracted.tls_not_before,
            tls_not_after: extracted.tls_not_after,
            tls_fingerprint_sha256: extracted.tls_fingerprint_sha256,
            tls_self_signed: extracted.tls_self_signed,
            tls_hostname_match,
            icon_md5: web_assets.icon_md5,
            favicon_url: web_assets.favicon_url,
            favicon: web_assets.favicon,
            js_names: web_assets.js_names,
            js_md5s: web_assets.js_md5s,
            web: json!(web_inference),
            products: json!(product_detection.products),
            jarm,
            ja3s,
            cdn: json!(effective_cdn),
            cdn_flag,
            cdn_fronting: fronting.as_str().to_owned(),
            asn: intel.asn,
            asn_number,
            isp: intel.isp,
            as_org: intel.as_org,
            country_code: intel.country_code,
            country_name: intel.country_name,
            region_name: intel.region_name,
            city_name: intel.city_name,
            latitude: intel.latitude,
            longitude: intel.longitude,
            source: item.source,
            observed_at_ms,
            raw_data: item.data,
        });
    }

    let storage_refs = match tokio::time::timeout(
        DOMAIN_PROBE_WRITE_TIMEOUT,
        elasticsearch.persist_domain_endpoints(&context, api_client_id, publish_global, &writes),
    )
    .await
    {
        Ok(Ok(refs)) => refs,
        Ok(Err(message)) => {
            record_domain_probe_batch_write_error(
                pool,
                execution_db_id,
                &upload_id,
                batch_index,
                write_token,
                &message,
            )
            .await;
            return Err(SaveScannerResultsError::Storage(message));
        }
        Err(_) => {
            let message = "domain_endpoint Elasticsearch 持久化超过 30 秒预算".to_owned();
            record_domain_probe_batch_write_error(
                pool,
                execution_db_id,
                &upload_id,
                batch_index,
                write_token,
                &message,
            )
            .await;
            return Err(SaveScannerResultsError::Storage(message));
        }
    };

    let mut client = crate::db::acquire_write_connection(pool, "confirm_domain_probe_batch")
        .await
        .map_err(scanner_result_database_error)?;
    let transaction = client
        .transaction()
        .await
        .map_err(scanner_result_database_error)?;
    transaction
        .batch_execute("SET LOCAL lock_timeout = '1500ms'; SET LOCAL statement_timeout = '10s';")
        .await
        .map_err(scanner_result_database_error)?;
    scanner_ingest_permission(
        &transaction,
        &scanner_id,
        &token_hash,
        ResultOrigin::Scanner,
    )
    .await?;
    confirm_ingest_assignment(
        &transaction,
        execution_db_id,
        &scanner_id,
        ResultOrigin::Scanner,
    )
    .await?;
    let updated = transaction
        .execute(
            "UPDATE scan_result_batch SET storage_backend = 'elasticsearch', storage_references = $4, \
             write_token = NULL, write_lease_expires_at = NULL, last_write_error = NULL \
             WHERE execution_id = $1 AND upload_id = $2 AND batch_index = $3 \
             AND storage_backend = 'pending' AND write_token = $5;",
            &[
                &execution_db_id,
                &upload_id,
                &batch_index,
                &json!(storage_refs),
                &write_token,
            ],
        )
        .await
        .map_err(scanner_result_database_error)?;
    if updated == 0 {
        return Err(SaveScannerResultsError::BatchBusy {
            retry_after_seconds: 1,
        });
    }
    let ip_count = i64::try_from(unique_ips.len()).unwrap_or(0);
    let obs_count = i64::from(observation_count);
    if is_final {
        upload_stream::validate_final(
            &transaction,
            execution_db_id,
            &upload_id,
            batch_index,
            "domain_probe",
            true,
        )
        .await?;
        transaction
            .execute(
                "UPDATE scan_task_execution SET execution_status = 'succeeded', task_end_time = $1, \
                 lease_expires_at = NULL, failure_reason = NULL, cancel_requested = false, \
                 maintenance_hold = FALSE, maintenance_hold_until = NULL, \
                 result_ip_count = COALESCE(result_ip_count, 0) + $4, \
                 result_port_count = (SELECT confirmed_observations FROM scan_upload_stream WHERE execution_id = $2 AND upload_id = $3), \
                 result_observation_count = (SELECT confirmed_observations FROM scan_upload_stream WHERE execution_id = $2 AND upload_id = $3) \
                 WHERE id = $2;",
                &[
                    &get_unix_epoch_ms(),
                    &execution_db_id,
                    &upload_id,
                    &ip_count,
                ],
            )
            .await
            .map_err(scanner_result_database_error)?;
        refresh_task_aggregate(&transaction, task_db_id)
            .await
            .map_err(scanner_result_database_error)?;
        crate::scan_control::routing::record_outcome(&transaction, execution_db_id, false)
            .await
            .map_err(scanner_result_database_error)?;
    } else {
        transaction
            .execute(
                "UPDATE scan_task_execution \
                 SET result_ip_count = COALESCE(result_ip_count, 0) + $2, \
                     result_port_count = COALESCE(result_port_count, 0) + $3 \
                 WHERE id = $1;",
                &[&execution_db_id, &ip_count, &obs_count],
            )
            .await
            .map_err(scanner_result_database_error)?;
    }
    transaction
        .commit()
        .await
        .map_err(scanner_result_database_error)?;
    Ok(usize::try_from(observation_count).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> DomainEndpointInput {
        DomainEndpointInput {
            domain: "app.example.com".into(),
            sni: Some("app.example.com".into()),
            scheme: "https".into(),
            ip: "192.0.2.1".into(),
            parsed_ip: "192.0.2.1".parse().unwrap(),
            port: 443,
            protocol: "tcp".into(),
            http_status_code: Some(200),
            banner: Some("HTTP/1.1 200 OK".into()),
            source: "domain_probe".into(),
            data: Some(json!({"b": 2, "a": 1})),
            observed_at: Some(1_700_000_000_000),
        }
    }

    #[test]
    fn batch_checksum_covers_protocol_source_and_canonical_data() {
        let base = sample_input();
        let base_sum = batch_checksum("exec-1", "up-1", 0, true, &[&base]).unwrap();

        let mut reordered = sample_input();
        reordered.data = Some(json!({"a": 1, "b": 2}));
        assert_eq!(
            batch_checksum("exec-1", "up-1", 0, true, &[&reordered]).unwrap(),
            base_sum
        );

        let mut diff_proto = sample_input();
        diff_proto.protocol = "udp".into();
        assert_ne!(
            batch_checksum("exec-1", "up-1", 0, true, &[&diff_proto]).unwrap(),
            base_sum
        );

        let mut diff_source = sample_input();
        diff_source.source = "other_probe".into();
        assert_ne!(
            batch_checksum("exec-1", "up-1", 0, true, &[&diff_source]).unwrap(),
            base_sum
        );

        let mut diff_data = sample_input();
        diff_data.data = Some(json!({"a": 1, "b": 3}));
        assert_ne!(
            batch_checksum("exec-1", "up-1", 0, true, &[&diff_data]).unwrap(),
            base_sum
        );
    }
}
