use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::str::FromStr;

use actix_web::{HttpRequest, HttpResponse, Responder, get, post, web};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin::UserBaseI;
use crate::elasticsearch::{ElasticsearchService, ScanQueryIndex, SearchSort};
use crate::handlers::tags::{AssetTag, tags_from_json};
use crate::logs::write::error_logs;

const DEFAULT_PORT_LIMIT: i64 = 20;
const MAX_PORT_LIMIT: i64 = 100;
const DEFAULT_HISTORY_LIMIT: i64 = 50;
const MAX_HISTORY_LIMIT: i64 = 100;
const ASSET_DOMAIN_LIMIT: usize = 50;
const MAX_DOMAIN_ENDPOINTS: i64 = 100;
const MAX_DOMAIN_DNS_RECORDS: usize = 200;
const MAX_DOMAIN_RESOLVED_IPS: usize = 32;

#[derive(Deserialize)]
pub(crate) struct AssetQuery {
    ip: String,
}

#[derive(Deserialize)]
pub(crate) struct DomainAssetQuery {
    domain: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AssetAutoGenerateRequest {
    target_kind: String,
    target: String,
}

#[derive(Deserialize)]
pub(crate) struct AssetPortsQuery {
    ip: String,
    limit: Option<i64>,
    offset: Option<i64>,
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct AssetPortHistoryQuery {
    ip: String,
    protocol: Option<String>,
    port: u16,
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Deserialize)]
pub(crate) struct AssetFaviconQuery {
    ip: String,
    port: u16,
    protocol: Option<String>,
}

#[derive(Serialize)]
struct AssetPortCurrent {
    port: i32,
    data: Option<Value>,
    intel: crate::threat_intel::Annotation,
    protocol: Option<String>,
    service: Option<String>,
    banner: Option<String>,
    source: String,
    service_source: Option<String>,
    first_seen_at: i64,
    last_seen_at: i64,
    service_observed_at: Option<i64>,
    service_stale: bool,
    os: Option<crate::os_detection::OsInference>,
    web: Option<crate::web_detection::WebInference>,
    cdn: Option<crate::cdn::CdnInference>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    products: Option<crate::service_products::Products>,
    c2_fingerprint: Value,
    c2_fingerprint_stale: bool,
    last_c2_fingerprint: Option<Value>,
    icon_md5: Option<String>,
    favicon_url: Option<String>,
    favicon: Option<crate::web_assets::FaviconView>,
    js_names: Vec<String>,
    js_md5s: Vec<String>,
    execution_id: String,
    task_id: String,
}

#[derive(Serialize)]
struct AssetSummary {
    os: crate::os_detection::OsInference,
    cdn: Option<crate::cdn::CdnInference>,
    ip: String,
    domains: Vec<String>,
    asn: Option<String>,
    isp: Option<String>,
    as_org: Option<String>,
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    port_count: i64,
    service_count: i64,
    scanner_count: i64,
    observation_count: i64,
    first_seen_at: Option<i64>,
    last_seen_at: Option<i64>,
    intel: crate::threat_intel::Annotation,
    tags: Vec<AssetTag>,
    can_manage_tags: bool,
}

#[derive(Serialize)]
struct AssetObservationHistoryItem {
    id: i64,
    kind: String,
    state: String,
    protocol: Option<String>,
    service: Option<String>,
    banner: Option<String>,
    source: String,
    data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    c2_fingerprint: Option<Value>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    products: Option<crate::service_products::Products>,
    observed_at: i64,
    execution_id: String,
    task_id: String,
    scanner_name: Option<String>,
    upload_id: String,
    batch_index: i32,
}

#[derive(Serialize)]
struct DomainAssetSummary {
    domain: String,
    endpoint_count: usize,
    endpoints_truncated: bool,
    dns_record_count: usize,
    dns_records_truncated: bool,
    active_dns_count: usize,
    resolved_ip_count: usize,
    scanner_count: usize,
    first_seen_at: Option<i64>,
    last_seen_at: Option<i64>,
    cname_chain: Vec<String>,
    cdn: Option<Value>,
    cdn_flag: bool,
    cdn_fronting: Option<String>,
    asn: Option<String>,
    isp: Option<String>,
    as_org: Option<String>,
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    intel: crate::threat_intel::Annotation,
    can_view_discovery: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
struct DomainDnsRecord {
    record_type: String,
    value: String,
    ip: Option<String>,
    target_domain: Option<String>,
    ttl: Option<i64>,
    priority: Option<i64>,
    weight: Option<i64>,
    port: Option<i64>,
    state: String,
    first_seen_at: Option<i64>,
    last_seen_at: Option<i64>,
    last_task_id: Option<String>,
    dns_view_id: Option<String>,
    evidence_sources: Vec<String>,
}

#[derive(Serialize, Clone, Debug, Default)]
struct DomainResolvedIp {
    ip: String,
    asn: Option<String>,
    isp: Option<String>,
    as_org: Option<String>,
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    port_count: i64,
    last_seen_at: Option<i64>,
    from_dns: bool,
    from_endpoint: bool,
}

fn normalize_ip(value: &str) -> Result<String, &'static str> {
    IpAddr::from_str(value.trim())
        .map(|address| address.to_string())
        .map_err(|_| "IP 地址格式无效")
}

fn normalize_domain_query(value: &str) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("域名不能为空");
    }
    let canonical = crate::dns::canonical_domain(trimmed).map_err(|_| "域名格式无效")?;
    if canonical.parse::<IpAddr>().is_ok() {
        return Err("请输入域名而非 IP 地址");
    }
    Ok(canonical)
}

fn normalize_port_pagination(
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<(i64, i64), &'static str> {
    let limit = limit.unwrap_or(DEFAULT_PORT_LIMIT);
    let offset = offset.unwrap_or(0);
    if !(1..=MAX_PORT_LIMIT).contains(&limit) {
        return Err("limit 必须在 1 到 100 之间");
    }
    if !(0..=10_000).contains(&offset) {
        return Err("offset 超出允许范围");
    }
    Ok((limit, offset))
}

fn normalize_history_pagination(
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<(i64, i64), &'static str> {
    let limit = limit.unwrap_or(DEFAULT_HISTORY_LIMIT);
    let offset = offset.unwrap_or(0);
    if !(1..=MAX_HISTORY_LIMIT).contains(&limit) {
        return Err("limit 必须在 1 到 100 之间");
    }
    if !(0..=10_000).contains(&offset) {
        return Err("offset 超出允许范围");
    }
    Ok((limit, offset))
}

fn bad_request(message: &'static str) -> HttpResponse {
    HttpResponse::BadRequest().json(serde_json::json!({"message": message}))
}

async fn is_auto_generation_needed(
    req: &HttpRequest,
    target_kind: &str,
    target_value: &str,
    last_seen_at_ms: Option<i64>,
) -> bool {
    let may_generate = crate::access::Access::from_request(req)
        .is_some_and(|access| access.allows_automatic_scan());
    if !may_generate {
        return false;
    }
    let Some(settings) = req.app_data::<web::Data<crate::runtime_config::RuntimeSettings>>() else {
        return false;
    };
    let policy = settings.automatic_target.get().await;
    if !policy.value.search_generation.enabled {
        return false;
    }
    if target_kind == "domain" {
        if !policy.value.search_generation.domain_enabled {
            return false;
        }
        let dns_policy = settings.dns_follow_up.get().await.value;
        if !dns_policy.enabled || !dns_policy.allows_domain(target_value) {
            return false;
        }
    }
    let stale_ms = i64::from(policy.value.search_generation.stale_after_days) * 86_400_000;
    let now_ms = chrono::Utc::now().timestamp_millis();
    !last_seen_at_ms.is_some_and(|seen| now_ms.saturating_sub(seen) <= stale_ms)
}

fn asset_generation_query(target_kind: &str, target_value: &str) -> Option<String> {
    if !matches!(target_kind, "ip" | "domain") {
        return None;
    }
    let quoted = serde_json::to_string(target_value).ok()?;
    Some(format!("{target_kind} = {quoted}"))
}

async fn has_other_user_inflight_domain_task(pool: &Pool, user_id: i32, domain: &str) -> bool {
    let Ok(client) = pool.get().await else {
        return false;
    };
    client
        .query_opt(
            "SELECT 1 FROM scan_task t \
             JOIN scan_task_execution e ON e.task_id = t.id \
             WHERE t.user_id <> $1 AND t.task_kind = 'dns' \
               AND $2 = ANY(t.dns_targets) \
               AND e.execution_status IN ('pending', 'running') \
             LIMIT 1;",
            &[&user_id, &domain],
        )
        .await
        .ok()
        .flatten()
        .is_some()
}

async fn try_auto_generate_asset(
    req: &HttpRequest,
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    user: &UserBaseI,
    target_kind: &str,
    target_value: &str,
) -> crate::target_generated::search::GenerationResult {
    let may_generate = crate::access::Access::from_request(req)
        .is_some_and(|access| access.allows_automatic_scan());
    if !may_generate {
        return crate::target_generated::search::GenerationResult::status("disabled");
    }
    let Some(settings) = req.app_data::<web::Data<crate::runtime_config::RuntimeSettings>>() else {
        return crate::target_generated::search::GenerationResult::status("unavailable");
    };
    let Some(query) = asset_generation_query(target_kind, target_value) else {
        return crate::target_generated::search::GenerationResult::status("unsupported");
    };
    if target_kind == "domain"
        && has_other_user_inflight_domain_task(pool, user.id, target_value).await
    {
        return crate::target_generated::search::GenerationResult {
            status: "existing",
            reason: None,
            target: Some(target_value.to_owned()),
            task_id: None,
            next_eligible_at: None,
        };
    }
    let policy = settings.automatic_target.get().await;
    let dns_policy = settings.dns_follow_up.get().await.value;
    let audit = crate::audit::AuditContext::from_request(req);
    match tokio::time::timeout(
        std::time::Duration::from_secs(4),
        crate::target_generated::search::generate(
            pool,
            elasticsearch,
            user,
            &policy.value,
            policy.revision,
            &query,
            &dns_policy,
            &audit,
        ),
    )
    .await
    {
        Ok(Ok(result)) => result,
        result => {
            tracing::warn!(
                event = "AssetDetailGenerationUnavailable",
                target_kind,
                target_value,
                error = ?result
            );
            crate::target_generated::search::GenerationResult::status("unavailable")
        }
    }
}

#[post("/api/assets/auto-generate")]
pub(crate) async fn post_asset_auto_generate(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    payload: web::Json<AssetAutoGenerateRequest>,
    user: UserBaseI,
) -> impl Responder {
    let target_kind = payload.target_kind.trim().to_ascii_lowercase();
    let normalized = match target_kind.as_str() {
        "ip" => match normalize_ip(&payload.target) {
            Ok(value) => value,
            Err(message) => return bad_request(message),
        },
        "domain" => match normalize_domain_query(&payload.target) {
            Ok(value) => value,
            Err(message) => return bad_request(message),
        },
        _ => return bad_request("不支持的目标类型"),
    };
    if !elasticsearch.enabled() {
        return HttpResponse::ServiceUnavailable()
            .json(json!({"message": "扫描结果索引暂时不可用"}));
    }
    let result = try_auto_generate_asset(
        &req,
        pool.get_ref(),
        elasticsearch.get_ref(),
        &user,
        &target_kind,
        &normalized,
    )
    .await;
    HttpResponse::Ok().json(json!({
        "success": true,
        "auto_generation": result,
    }))
}

#[get("/api/assets/summary")]
pub(crate) async fn get_asset_summary(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<AssetQuery>,
    user: UserBaseI,
) -> impl Responder {
    let ip = match normalize_ip(&query.ip) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };

    get_asset_summary_from_elasticsearch(&req, pool.get_ref(), elasticsearch.get_ref(), &ip, &user)
        .await
}

#[get("/api/assets/domain-summary")]
pub(crate) async fn get_domain_asset_summary(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<DomainAssetQuery>,
    user: UserBaseI,
) -> impl Responder {
    let domain = match normalize_domain_query(&query.domain) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    if !elasticsearch.enabled() {
        return HttpResponse::ServiceUnavailable()
            .json(json!({"message": "扫描结果索引暂时不可用"}));
    }

    get_domain_asset_summary_from_elasticsearch(
        &req,
        pool.get_ref(),
        elasticsearch.get_ref(),
        &domain,
        &user,
    )
    .await
}

#[get("/api/assets/ports")]
pub(crate) async fn get_asset_ports(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<AssetPortsQuery>,
    user: UserBaseI,
) -> impl Responder {
    let ip = match normalize_ip(&query.ip) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    let (limit, offset) = match normalize_port_pagination(query.limit, query.offset) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    let fingerprint = match query.fingerprint.as_deref() {
        None
        | Some(
            crate::service_fingerprint::COBALT_STRIKE | crate::service_fingerprint::ASYNCRAT_FAMILY,
        ) => query.fingerprint.as_deref(),
        _ => return bad_request("不支持的服务端指纹类型"),
    };
    if fingerprint.is_some() && !crate::access::allows_service_identification(&req, &user) {
        return HttpResponse::Forbidden().json(json!({
            "code": "PERMISSION_DENIED",
            "message": "当前账号未获授予查看服务识别权限"
        }));
    }

    return get_asset_ports_from_elasticsearch(
        &req,
        pool.get_ref(),
        elasticsearch.get_ref(),
        &ip,
        (limit, offset),
        fingerprint,
        &user,
    )
    .await;
}

#[get("/api/assets/port-history")]
pub(crate) async fn get_asset_port_history(
    req: HttpRequest,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<AssetPortHistoryQuery>,
    user: UserBaseI,
) -> impl Responder {
    let ip = match normalize_ip(&query.ip) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    if query.port == 0 {
        return bad_request("端口必须在 1 到 65535 之间");
    }
    let (limit, offset) = match normalize_history_pagination(query.limit, query.offset) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    if query
        .protocol
        .as_ref()
        .is_some_and(|p| !matches!(p.as_str(), "tcp" | "udp" | "unknown"))
    {
        return bad_request("传输协议无效");
    }
    let port = i32::from(query.port);

    return get_asset_history_from_elasticsearch(
        &req,
        elasticsearch.get_ref(),
        &ip,
        port,
        query.protocol.as_deref(),
        limit,
        offset,
        &user,
    )
    .await;
}

/// Serve the stored favicon bytes for an endpoint. Reads only Elasticsearch
/// storage (no outbound fetch to the target); the browser never hotlinks the
/// scanned host. Missing icons return 404 so the UI can hide the image.
#[derive(Deserialize)]
pub(crate) struct DomainFaviconQuery {
    pub(crate) icon_md5: String,
}

fn safe_domain_favicon_content_type(raw: &str) -> &'static str {
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match media_type.as_str() {
        "image/x-icon" => "image/x-icon",
        "image/vnd.microsoft.icon" => "image/vnd.microsoft.icon",
        "image/png" => "image/png",
        "image/jpeg" => "image/jpeg",
        "image/gif" => "image/gif",
        "image/webp" => "image/webp",
        "image/bmp" => "image/bmp",
        "image/avif" => "image/avif",
        _ => "application/octet-stream",
    }
}

#[get("/api/assets/domain-favicon")]
pub(crate) async fn get_domain_favicon(
    req: HttpRequest,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<DomainFaviconQuery>,
    user: UserBaseI,
) -> impl Responder {
    let md5 = query.icon_md5.trim().to_ascii_lowercase();
    if md5.len() != 32 || !md5.bytes().all(|b| b.is_ascii_hexdigit()) {
        return bad_request("icon_md5 必须是 32 位十六进制字符串");
    }
    if !can_read_all_assets(&req, &user) {
        match elasticsearch
            .user_can_access_domain_favicon("user", user.id, &md5)
            .await
        {
            Ok(true) => {}
            Ok(false) => return HttpResponse::NotFound().finish(),
            Err(error) => {
                error_logs(&req, "DomainFaviconElasticsearchError", &error);
                return HttpResponse::ServiceUnavailable().finish();
            }
        }
    }
    let stored = match elasticsearch.get_domain_favicon(&md5).await {
        Ok(Some(fav)) => fav,
        Ok(None) => return HttpResponse::NotFound().finish(),
        Err(error) => {
            error_logs(&req, "DomainFaviconElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable().finish();
        }
    };
    use base64::Engine as _;
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(&stored.data_base64) else {
        return HttpResponse::NotFound().finish();
    };
    if bytes.is_empty() {
        return HttpResponse::NotFound().finish();
    }
    let etag = format!("\"{md5}\"");
    if req
        .headers()
        .get(actix_web::http::header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == etag || candidate.strip_prefix("W/") == Some(&etag))
        })
    {
        return HttpResponse::NotModified()
            .insert_header((actix_web::http::header::ETAG, etag))
            .insert_header((actix_web::http::header::CACHE_CONTROL, "private, no-cache"))
            .insert_header(("X-Content-Type-Options", "nosniff"))
            .insert_header(("Content-Security-Policy", "default-src 'none'; sandbox"))
            .finish();
    }
    let ct = safe_domain_favicon_content_type(&stored.content_type);
    HttpResponse::Ok()
        .insert_header((actix_web::http::header::CONTENT_TYPE, ct))
        .insert_header((actix_web::http::header::CACHE_CONTROL, "private, no-cache"))
        .insert_header((actix_web::http::header::ETAG, etag))
        .insert_header(("X-Content-Type-Options", "nosniff"))
        .insert_header(("Content-Security-Policy", "default-src 'none'; sandbox"))
        .body(bytes)
}

#[get("/api/assets/favicon")]
pub(crate) async fn get_asset_favicon(
    req: HttpRequest,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<AssetFaviconQuery>,
    user: UserBaseI,
) -> impl Responder {
    let ip = match normalize_ip(&query.ip) {
        Ok(value) => value,
        Err(message) => return bad_request(message),
    };
    if query.port == 0 {
        return bad_request("端口必须在 1 到 65535 之间");
    }
    if query
        .protocol
        .as_ref()
        .is_some_and(|p| !matches!(p.as_str(), "tcp" | "udp" | "unknown"))
    {
        return bad_request("传输协议无效");
    }
    let mut filters = current_scope_filters(&req, &user);
    filters.push(json!({"term": {"ip": ip}}));
    filters.push(json!({"term": {"port": i32::from(query.port)}}));
    if let Some(protocol) = &query.protocol {
        filters.push(json!({"term": {"protocol": protocol}}));
    }
    filters.push(json!({"exists": {"field": "icon_md5"}}));
    let result = match elasticsearch
        .scan_query(
            ScanQueryIndex::CurrentEndpoints,
            &json!({
                "size": 5,
                "_source": ["favicon", "icon_md5"],
                "query": {"bool": {"filter": filters}}
            }),
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            error_logs(&req, "AssetFaviconElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable().finish();
        }
    };
    let Some(source) = result
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|hit| hit.get("_source"))
        .find(|source| {
            source
                .pointer("/favicon/data_base64")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty())
        })
    else {
        return HttpResponse::NotFound().finish();
    };
    use base64::Engine as _;
    let encoded = source
        .pointer("/favicon/data_base64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
        return HttpResponse::NotFound().finish();
    };
    if bytes.is_empty() {
        return HttpResponse::NotFound().finish();
    }
    let icon_md5 = source
        .get("icon_md5")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // Require authorization again when another session requests this URL.
    let etag = format!("\"{icon_md5}\"");
    if req
        .headers()
        .get("if-none-match")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == etag)
    {
        return HttpResponse::NotModified()
            .insert_header(("ETag", etag))
            .insert_header(("Cache-Control", "private, no-cache"))
            .finish();
    }
    let stored_type = source
        .pointer("/favicon/content_type")
        .and_then(Value::as_str)
        .unwrap_or("");
    let content_type = if stored_type.starts_with("image/")
        && !stored_type.bytes().any(|byte| byte.is_ascii_control())
    {
        stored_type.to_owned()
    } else {
        "application/octet-stream".to_owned()
    };
    HttpResponse::Ok()
        .content_type(content_type)
        .insert_header(("ETag", etag))
        .insert_header(("Cache-Control", "private, no-cache"))
        .body(bytes)
}

fn can_read_all_assets(_req: &HttpRequest, _user: &UserBaseI) -> bool {
    true
}

fn current_scope_filters(_req: &HttpRequest, _user: &UserBaseI) -> Vec<Value> {
    vec![
        json!({"term": {"scope_type": "global"}}),
        json!({"term": {"scope_id": 0}}),
    ]
}

fn observation_access_filters(_req: &HttpRequest, _user: &UserBaseI) -> Vec<Value> {
    Vec::new()
}

fn es_total(result: &Value) -> i64 {
    result
        .pointer("/hits/total/value")
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

fn es_time_ms(value: Option<&Value>) -> Option<i64> {
    value.and_then(|value| {
        value.as_i64().or_else(|| {
            value
                .as_str()
                .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok())
                .map(|time| time.timestamp_millis())
        })
    })
}

fn asset_history_search_body(filters: Vec<Value>, limit: i64, offset: i64) -> Value {
    json!({
        "from": offset,
        "size": limit,
        "track_total_hits": true,
        "query": {"bool": {"filter": filters}},
        "sort": [
            {"observed_at": {"order": "desc", "format": "epoch_millis"}},
            {"execution_id": "desc"},
            {"observation_key": "desc"}
        ]
    })
}

fn asset_summary_current_search_body(filters: Vec<Value>) -> Value {
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": {"bool": {"filter": filters}},
        "aggs": {
            "os_by_status": {"terms":{"field":"os.status","size":8}, "aggs":{
                "families":{"terms":{"field":"os.family","missing":"unknown","size":8}, "aggs":{
                    "samples":{"top_hits":{"size":8,"sort":[{"os.observed_at":{"order":"desc","missing":"_last"}},{"port":"asc"}],"_source":["os","port","scanner_id","observed_at_ms"]}}
                }}
            }},
            "services": {"cardinality": {"field": "service", "precision_threshold": 40000}},
            "scanners": {"cardinality": {"field": "scanner_id", "precision_threshold": 40000}},
            "latest": {"top_hits": {"size": 1, "sort": [
                {"observed_at_ms": "desc"},
                {"port": "asc"}
            ], "_source": ["asn", "isp", "as_org", "country_code", "country_name", "region_name", "city_name", "latitude", "longitude"]}}
        }
    })
}

async fn get_asset_summary_from_elasticsearch(
    req: &HttpRequest,
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    ip: &str,
    user: &UserBaseI,
) -> HttpResponse {
    let mut current_filters = current_scope_filters(req, user);
    current_filters.push(json!({"term": {"ip": ip}}));
    let current = elasticsearch
        .scan_query(
            ScanQueryIndex::CurrentEndpoints,
            &asset_summary_current_search_body(current_filters),
        )
        .await;
    let mut observation_filters = observation_access_filters(req, user);
    observation_filters.push(json!({"term": {"ip_address": ip}}));
    let observations = elasticsearch
        .scan_query(
            ScanQueryIndex::Observations,
            &json!({
                "size": 0, "track_total_hits": true,
                "query": {"bool": {"filter": observation_filters}},
                "aggs": {"first": {"min": {"field": "observed_at"}}, "last": {"max": {"field": "observed_at"}}}
            }),
        )
        .await;
    let (current, observations) = match (current, observations) {
        (Ok(current), Ok(observations)) => (current, observations),
        (Err(error), _) | (_, Err(error)) => {
            error_logs(req, "AssetSummaryElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable()
                .json(json!({"message": "扫描结果索引暂时不可用"}));
        }
    };
    let observation_count = es_total(&observations);
    if observation_count == 0 {
        let auto_generation_needed = is_auto_generation_needed(req, "ip", ip, None).await;
        return HttpResponse::NotFound().json(json!({
            "message": "没有可访问的资产观察记录",
            "auto_generation_needed": auto_generation_needed,
        }));
    }
    let latest = current.pointer("/aggregations/latest/hits/hits/0/_source");
    let tags = match pool.get().await {
        Ok(connection) => connection
            .query_one(
                "SELECT COALESCE(JSONB_AGG(JSONB_BUILD_OBJECT('id', tag.id, 'name', tag.name, \
                    'kind', tag.kind, 'description', tag.description, 'category_id', category.id, \
                    'category_name', category.name, 'assigned_at', assignment.assigned_at, \
                    'expires_at', assignment.expires_at, 'source', assignment.source) \
                    ORDER BY category.sort_order, LOWER(category.name), tag.id) \
                    FILTER (WHERE tag.id IS NOT NULL), '[]'::JSONB) AS tags \
                 FROM asset_ip_tag assignment JOIN asset_tag tag ON tag.id = assignment.tag_id \
                 JOIN asset_tag_category category ON category.id = tag.category_id \
                 WHERE assignment.ip_address = $1::TEXT::INET AND tag.is_active AND category.is_active;",
                &[&ip],
            )
            .await
            .map(|row| tags_from_json(row.get("tags")))
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };
    let text = |field: &str| {
        latest
            .and_then(|source| source.get(field))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let number = |field: &str| {
        latest
            .and_then(|source| source.get(field))
            .and_then(Value::as_f64)
    };
    let mut os_sources = Vec::new();
    if let Some(statuses) = current
        .pointer("/aggregations/os_by_status/buckets")
        .and_then(Value::as_array)
    {
        for status in statuses {
            if let Some(families) = status
                .pointer("/families/buckets")
                .and_then(Value::as_array)
            {
                for family in families {
                    if let Some(hits) = family
                        .pointer("/samples/hits/hits")
                        .and_then(Value::as_array)
                    {
                        os_sources
                            .extend(hits.iter().filter_map(|hit| hit.get("_source")).cloned());
                    }
                }
            }
        }
    }
    let mut host_os =
        crate::os_detection::summarize(&os_sources, chrono::Utc::now().timestamp_millis());
    if current
        .pointer("/aggregations/scanners/value")
        .and_then(Value::as_f64)
        .unwrap_or(0.0)
        > 1.0
        && host_os.confidence == "high"
    {
        host_os.confidence = "medium".into();
    }
    if es_total(&current) > os_sources.len() as i64 {
        host_os.distribution = None;
    }
    let keys = [crate::threat_intel::endpoint_keys(ip, None)];
    let asn = text("asn");
    let asns = [asn.as_deref()];
    let owner = (!can_read_all_assets(req, user)).then_some(user.id);
    let (mut intelligence, domains) = tokio::join!(
        crate::threat_intel::annotate_assets(pool, &keys, &asns),
        elasticsearch.associated_domains(pool, [ip], owner, ASSET_DOMAIN_LIMIT),
    );
    let domains = match domains {
        Ok(mut domains) => ip
            .parse::<IpAddr>()
            .ok()
            .and_then(|address| domains.remove(&address))
            .unwrap_or_default(),
        Err(error) => {
            tracing::warn!(event = "AssetAssociatedDomainsUnavailable", %error);
            Vec::new()
        }
    };
    let ip_cdn = ip.parse::<IpAddr>().ok().map(|parsed| {
        let matcher = crate::cdn::active_matcher();
        crate::cdn::infer_endpoint(
            &crate::cdn::EndpointInput {
                ip: Some(parsed),
                asn: asn.as_deref(),
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &[],
                web: None,
                ip_reverse_hint: None,
                evaluated_at: chrono::Utc::now().timestamp_millis(),
            },
            &matcher,
        )
    });
    let summary = AssetSummary {
        intel: intelligence.remove(0),
        os: host_os,
        cdn: ip_cdn,
        ip: ip.to_owned(),
        domains,
        asn,
        isp: text("isp"),
        as_org: text("as_org"),
        country_code: text("country_code"),
        country_name: text("country_name"),
        region_name: text("region_name"),
        city_name: text("city_name"),
        latitude: number("latitude"),
        longitude: number("longitude"),
        port_count: es_total(&current),
        service_count: if crate::access::allows_service_identification(req, user) {
            current
                .pointer("/aggregations/services/value")
                .and_then(Value::as_f64)
                .unwrap_or(0.0) as i64
        } else {
            0
        },
        scanner_count: current
            .pointer("/aggregations/scanners/value")
            .and_then(Value::as_f64)
            .unwrap_or(0.0) as i64,
        observation_count,
        first_seen_at: observations
            .pointer("/aggregations/first/value")
            .and_then(Value::as_f64)
            .map(|v| v as i64),
        last_seen_at: observations
            .pointer("/aggregations/last/value")
            .and_then(Value::as_f64)
            .map(|v| v as i64),
        tags,
        can_manage_tags: crate::access::Access::from_request(req)
            .is_some_and(|access| access.role == crate::access::ADMIN),
    };
    let auto_generation_needed =
        is_auto_generation_needed(req, "ip", ip, summary.last_seen_at).await;
    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "summary": summary,
            "auto_generation_needed": auto_generation_needed,
        }
    }))
}

async fn get_asset_ports_from_elasticsearch(
    req: &HttpRequest,
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    ip: &str,
    (limit, offset): (i64, i64),
    fingerprint: Option<&str>,
    user: &UserBaseI,
) -> HttpResponse {
    let mut filters = current_scope_filters(req, user);
    filters.push(json!({"term": {"ip": ip}}));
    if let Some(family) = fingerprint {
        filters.push(json!({"term": {"c2_fingerprint.matches.family": family}}));
    }
    let result = match elasticsearch
        .scan_query(
            ScanQueryIndex::CurrentEndpoints,
            &json!({
                "from": offset, "size": limit, "track_total_hits": true,
                "query": {"bool": {"filter": filters}},
                "sort": [{"port": "asc"}, {"protocol": "asc"}]
            }),
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            error_logs(req, "AssetPortsElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable()
                .json(json!({"message": "扫描结果索引暂时不可用"}));
        }
    };
    let total = es_total(&result);
    if total == 0 && fingerprint.is_none() {
        return HttpResponse::NotFound().json(json!({"message": "没有可访问的资产观察记录"}));
    }
    let allow_web = crate::access::allows_web_detection(req, user);
    let allow_service = crate::access::allows_service_identification(req, user);
    let mut items = result
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|hit| hit.get("_source"))
        .map(|source| {
            let last_seen_at = source
                .get("observed_at_ms")
                .and_then(Value::as_i64)
                .or_else(|| es_time_ms(source.get("last_seen")))
                .unwrap_or(0);
            let service_observed_at = if allow_service {
                source.get("service_observed_at_ms").and_then(Value::as_i64)
            } else {
                None
            };
            // In a legacy projection, data may be from a different observation
            // than the service summary, for example after a port-only update.
            let legacy_service =
                source["kind"] == "service" && service_observed_at == Some(last_seen_at);
            let (c2_fingerprint, c2_fingerprint_stale, last_c2_fingerprint) = if allow_service {
                let c2 = fingerprint_view(source, last_seen_at, legacy_service);
                let stale = c2["observed_at"]
                    .as_i64()
                    .is_some_and(|at| at < last_seen_at);
                let last = (c2["status"] == "insufficient_evidence")
                    .then(|| {
                        source
                            .get("last_c2_fingerprint")
                            .filter(|value| !value.is_null())
                            .cloned()
                    })
                    .flatten();
                (c2, stale, last)
            } else {
                (Value::Null, false, None)
            };
            AssetPortCurrent {
                products: allow_service.then(|| {
                    crate::service_products::view(
                        source,
                        last_seen_at,
                        legacy_service
                            && !matches!(
                                source["task_source"].as_str(),
                                Some("import" | "federation")
                            ),
                    )
                }),
                data: if allow_service {
                    source.get("data").filter(|d| !d.is_null()).cloned()
                } else {
                    None
                },
                intel: Default::default(),
                port: source.get("port").and_then(Value::as_i64).unwrap_or(0) as i32,
                protocol: source
                    .get("protocol")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                service: if allow_service {
                    source
                        .get("service")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                },
                banner: if allow_service {
                    source
                        .get("banner")
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                },
                source: source
                    .get("source")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                service_source: if allow_service {
                    source
                        .get("service")
                        .and_then(Value::as_str)
                        .and_then(|_| source.get("source"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                } else {
                    None
                },
                first_seen_at: es_time_ms(source.get("first_seen")).unwrap_or(last_seen_at),
                last_seen_at,
                service_observed_at,
                service_stale: allow_service
                    && service_observed_at.is_some_and(|time| time < last_seen_at),
                c2_fingerprint,
                c2_fingerprint_stale,
                last_c2_fingerprint,
                web: if allow_web {
                    crate::web_detection::endpoint_view(
                        source
                            .get("web")
                            .cloned()
                            .and_then(|v| serde_json::from_value(v).ok()),
                        last_seen_at,
                        chrono::Utc::now().timestamp_millis(),
                    )
                } else {
                    None
                },
                cdn: source
                    .get("cdn")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok()),
                os: crate::os_detection::endpoint_view(
                    source
                        .get("os")
                        .cloned()
                        .and_then(|value| serde_json::from_value(value).ok()),
                    last_seen_at,
                    chrono::Utc::now().timestamp_millis(),
                ),
                icon_md5: source
                    .get("icon_md5")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                favicon_url: source
                    .get("favicon_url")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                favicon: source
                    .get("favicon")
                    .cloned()
                    .and_then(|value| serde_json::from_value(value).ok()),
                js_names: source
                    .get("js_name")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                js_md5s: source
                    .get("js_md5")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                execution_id: source
                    .get("execution_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                task_id: source
                    .get("task_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            }
        })
        .collect::<Vec<_>>();
    let keys = items
        .iter()
        .map(|item| crate::threat_intel::endpoint_keys(ip, Some(item.port)))
        .collect::<Vec<_>>();
    for (item, intel) in items
        .iter_mut()
        .zip(crate::threat_intel::annotate(pool, &keys).await)
    {
        item.intel = intel;
    }
    HttpResponse::Ok().json(json!({"success": true, "data": {
        "ip": ip, "items": items, "total": total, "limit": limit, "offset": offset
    }}))
}

fn fingerprint_view(source: &Value, observed_at: i64, use_raw_data: bool) -> Value {
    if let Some(result) = source
        .get("c2_fingerprint")
        .filter(|value| !value.is_null())
    {
        return result.clone();
    }
    let mut result = json!(crate::service_fingerprint::assess(
        source.get("data").filter(|_| use_raw_data),
        observed_at,
        source["task_id"].as_str().unwrap_or_default(),
        source["execution_id"].as_str().unwrap_or_default(),
    ));
    if use_raw_data {
        result["observation_key"] = source["observation_key"].clone();
        result["recomputed"] = json!(true);
    }
    result
}

#[allow(clippy::too_many_arguments)]
async fn get_asset_history_from_elasticsearch(
    req: &HttpRequest,
    elasticsearch: &ElasticsearchService,
    ip: &str,
    port: i32,
    protocol: Option<&str>,
    limit: i64,
    offset: i64,
    user: &UserBaseI,
) -> HttpResponse {
    let mut filters = observation_access_filters(req, user);
    filters.push(json!({"term": {"ip_address": ip}}));
    filters.push(json!({"term": {"port": port}}));
    if let Some(protocol) = protocol {
        if protocol == "unknown" {
            filters.push(json!({"bool":{"must_not":{"terms":{"protocol":["tcp","udp"]}}}}));
        } else {
            filters.push(json!({"term":{"protocol":protocol}}));
        }
    }
    let result = match elasticsearch
        .scan_query(
            ScanQueryIndex::Observations,
            &asset_history_search_body(filters, limit, offset),
        )
        .await
    {
        Ok(value) => value,
        Err(error) => {
            error_logs(req, "AssetHistoryElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable()
                .json(json!({"message": "扫描结果索引暂时不可用"}));
        }
    };
    let total = es_total(&result);
    let allow_service = crate::access::allows_service_identification(req, user);
    let items = result
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|hit| Some((hit.get("_id")?.as_str()?, hit.get("_source")?)))
        .map(|(id, source)| AssetObservationHistoryItem {
            products: allow_service.then(|| {
                crate::service_products::view(
                    source,
                    es_time_ms(source.get("observed_at")).unwrap_or_default(),
                    source["kind"] == "service"
                        && !matches!(
                            source["task_source"].as_str(),
                            Some("import" | "federation")
                        ),
                )
            }),
            id: i64::from_str_radix(&id[..id.len().min(15)], 16).unwrap_or_default(),
            kind: source
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state: source
                .pointer("/data/state")
                .and_then(Value::as_str)
                .unwrap_or("open")
                .to_owned(),
            protocol: source
                .get("protocol")
                .and_then(Value::as_str)
                .map(str::to_owned),
            service: if allow_service {
                source
                    .get("service")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            },
            banner: if allow_service {
                source
                    .get("banner")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            } else {
                None
            },
            source: source
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            data: if allow_service {
                source.get("data").cloned().filter(|value| !value.is_null())
            } else {
                None
            },
            c2_fingerprint: (allow_service && source["kind"] == "service").then(|| {
                fingerprint_view(
                    source,
                    es_time_ms(source.get("observed_at")).unwrap_or_default(),
                    true,
                )
            }),
            observed_at: es_time_ms(source.get("observed_at")).unwrap_or_default(),
            execution_id: source
                .get("execution_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            task_id: source
                .get("task_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            scanner_name: source
                .get("scanner_name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            upload_id: source
                .get("upload_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            batch_index: source
                .get("batch_index")
                .and_then(Value::as_i64)
                .unwrap_or_default() as i32,
        })
        .collect::<Vec<_>>();
    HttpResponse::Ok().json(json!({"success": true, "data": {
        "ip": ip, "port": port, "items": items, "total": total, "limit": limit, "offset": offset
    }}))
}

fn dns_record_sort_rank(record_type: &str) -> u8 {
    match record_type {
        "A" => 0,
        "AAAA" => 1,
        "CNAME" => 2,
        "HTTPS" => 3,
        "SVCB" => 4,
        "MX" => 5,
        "NS" => 6,
        "TXT" => 7,
        "SOA" => 8,
        "CAA" => 9,
        "SRV" => 10,
        "PTR" => 11,
        _ => 12,
    }
}

fn parse_dns_record(source: &Value) -> Option<DomainDnsRecord> {
    let record_type = source
        .get("record_type")
        .and_then(Value::as_str)?
        .trim()
        .to_ascii_uppercase();
    let value = source
        .get("value")
        .and_then(Value::as_str)
        .or_else(|| source.get("ip").and_then(Value::as_str))
        .or_else(|| source.get("target_domain").and_then(Value::as_str))
        .unwrap_or_default()
        .to_owned();
    let state = source
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("active")
        .to_owned();
    let evidence_sources = source
        .get("evidence_sources")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    Some(DomainDnsRecord {
        record_type,
        value,
        ip: source.get("ip").and_then(Value::as_str).map(str::to_owned),
        target_domain: source
            .get("target_domain")
            .and_then(Value::as_str)
            .map(str::to_owned),
        ttl: source.get("ttl").and_then(Value::as_i64),
        priority: source.get("priority").and_then(Value::as_i64),
        weight: source.get("weight").and_then(Value::as_i64),
        port: source.get("port").and_then(Value::as_i64),
        state,
        first_seen_at: es_time_ms(source.get("first_seen_ms"))
            .or_else(|| es_time_ms(source.get("first_seen_at"))),
        last_seen_at: es_time_ms(source.get("last_seen_ms"))
            .or_else(|| es_time_ms(source.get("last_seen_at"))),
        last_task_id: source
            .get("last_task_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        dns_view_id: source
            .get("dns_view_id")
            .and_then(Value::as_str)
            .map(str::to_owned),
        evidence_sources,
    })
}

fn redact_domain_endpoint(item: &mut Value, allow_web: bool, allow_service: bool) {
    if allow_web && allow_service {
        return;
    }
    if let Some(obj) = item.as_object_mut() {
        if !allow_web {
            obj.remove("web");
        }
        if !allow_service {
            obj.remove("banner");
            obj.remove("products");
            obj.remove("jarm");
            obj.remove("ja3s");
        }
    }
}

fn domain_resolved_ips_agg_body(filters: Vec<Value>, ips: &[String]) -> Value {
    let mut all_filters = filters;
    all_filters.push(json!({"terms": {"ip": ips}}));
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"bool": {"filter": all_filters}},
        "aggs": {
            "by_ip": {
                "terms": {"field": "ip", "size": MAX_DOMAIN_RESOLVED_IPS},
                "aggs": {
                    "latest": {
                        "top_hits": {
                            "size": 1,
                            "sort": [{"observed_at_ms": "desc"}, {"port": "asc"}],
                            "_source": [
                                "asn", "isp", "as_org", "country_code", "country_name",
                                "region_name", "city_name", "latitude", "longitude",
                                "observed_at_ms", "last_seen"
                            ]
                        }
                    }
                }
            }
        }
    })
}

fn pick_primary_domain_cdn(endpoints: &[Value]) -> (Option<Value>, bool, Option<String>) {
    let mut notable: Option<(Value, bool, Option<String>)> = None;
    let mut fallback: Option<(Value, bool, Option<String>)> = None;
    for endpoint in endpoints {
        let Some(cdn) = endpoint.get("cdn").filter(|v| v.is_object()) else {
            continue;
        };
        let is_cdn = cdn.get("is_cdn").and_then(Value::as_bool).unwrap_or(false)
            || endpoint
                .get("cdn_flag")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        let status = cdn
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let fronting = endpoint
            .get("cdn_fronting")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && *v != "none")
            .map(str::to_owned);
        if is_cdn {
            return (Some(cdn.clone()), true, fronting);
        }
        if matches!(status, "suspected" | "expired") && notable.is_none() {
            notable = Some((cdn.clone(), false, fronting));
        } else if fallback.is_none() {
            fallback = Some((cdn.clone(), false, fronting));
        }
    }
    match notable.or(fallback) {
        Some((cdn, flag, fronting)) => (Some(cdn), flag, fronting),
        None => (None, false, None),
    }
}

async fn get_domain_asset_summary_from_elasticsearch(
    req: &HttpRequest,
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    domain: &str,
    user: &UserBaseI,
) -> HttpResponse {
    let (endpoints_result, dns_result) = tokio::join!(
        elasticsearch.search_domain_endpoints(
            "global",
            0,
            json!({"term": {"domain": domain}}),
            MAX_DOMAIN_ENDPOINTS,
            0,
            SearchSort::default(),
        ),
        elasticsearch.domain_dns_records(domain, MAX_DOMAIN_DNS_RECORDS),
    );

    let (mut endpoints, endpoint_total, raw_dns, dns_total) = match (endpoints_result, dns_result) {
        (Ok(ep), Ok((dns, dns_total))) => (ep.items, ep.total, dns, dns_total),
        (Err(error), _) | (_, Err(error)) => {
            error_logs(req, "DomainAssetSummaryElasticsearchError", &error);
            return HttpResponse::ServiceUnavailable()
                .json(json!({"message": "扫描结果索引暂时不可用"}));
        }
    };

    let mut dns_records: Vec<DomainDnsRecord> =
        raw_dns.iter().filter_map(parse_dns_record).collect();
    dns_records.sort_by(|a, b| {
        let a_active = a.state == "active";
        let b_active = b.state == "active";
        b_active
            .cmp(&a_active)
            .then_with(|| {
                dns_record_sort_rank(&a.record_type).cmp(&dns_record_sort_rank(&b.record_type))
            })
            .then_with(|| b.last_seen_at.cmp(&a.last_seen_at))
            .then_with(|| a.value.cmp(&b.value))
    });

    if endpoints.is_empty() && dns_records.is_empty() {
        let auto_generation_needed = is_auto_generation_needed(req, "domain", domain, None).await;
        return HttpResponse::NotFound().json(json!({
            "message": "没有可访问的域名资产记录",
            "auto_generation_needed": auto_generation_needed,
        }));
    }

    endpoints.sort_by(|a, b| {
        let port_a = a.get("port").and_then(Value::as_i64).unwrap_or(0);
        let port_b = b.get("port").and_then(Value::as_i64).unwrap_or(0);
        let scheme_a = a.get("scheme").and_then(Value::as_str).unwrap_or_default();
        let scheme_b = b.get("scheme").and_then(Value::as_str).unwrap_or_default();
        port_a
            .cmp(&port_b)
            .then_with(|| scheme_a.cmp(scheme_b))
            .then_with(|| {
                es_time_ms(b.get("observed_at_ms")).cmp(&es_time_ms(a.get("observed_at_ms")))
            })
    });

    let allow_web = crate::access::allows_web_detection(req, user);
    let allow_service = crate::access::allows_service_identification(req, user);
    for item in &mut endpoints {
        redact_domain_endpoint(item, allow_web, allow_service);
    }

    let mut first_seen_at: Option<i64> = None;
    let mut last_seen_at: Option<i64> = None;
    let mut update_bounds = |first: Option<i64>, last: Option<i64>| {
        if let Some(t) = first.filter(|t| *t > 0) {
            first_seen_at = Some(first_seen_at.map_or(t, |cur| cur.min(t)));
        }
        if let Some(t) = last.filter(|t| *t > 0) {
            last_seen_at = Some(last_seen_at.map_or(t, |cur| cur.max(t)));
        }
    };

    let mut scanners = BTreeSet::new();
    let mut cname_seen = BTreeSet::new();
    let mut cname_chain = Vec::new();
    let mut ip_map: BTreeMap<String, DomainResolvedIp> = BTreeMap::new();

    for record in &dns_records {
        update_bounds(record.first_seen_at, record.last_seen_at);
        if record.state == "active" {
            if matches!(record.record_type.as_str(), "A" | "AAAA")
                && let Some(ip_str) = record.ip.as_deref().or(Some(record.value.as_str()))
                && let Ok(parsed) = ip_str.parse::<IpAddr>()
            {
                let key = parsed.to_string();
                let entry = ip_map
                    .entry(key.clone())
                    .or_insert_with(|| DomainResolvedIp {
                        ip: key,
                        ..DomainResolvedIp::default()
                    });
                entry.from_dns = true;
                if let Some(ts) = record.last_seen_at {
                    entry.last_seen_at = Some(entry.last_seen_at.map_or(ts, |cur| cur.max(ts)));
                }
            } else if record.record_type == "CNAME"
                && let Some(target) = record
                    .target_domain
                    .as_deref()
                    .filter(|v| !v.is_empty())
                    .or_else(|| (!record.value.is_empty()).then_some(record.value.as_str()))
                && cname_seen.insert(target.to_ascii_lowercase())
            {
                cname_chain.push(target.to_owned());
            }
        }
    }

    for source in &raw_dns {
        if let Some(scanner_id) = source
            .get("last_scanner_id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            scanners.insert(scanner_id.to_owned());
        }
    }

    for ep in &endpoints {
        let ep_first =
            es_time_ms(ep.get("first_seen_ms")).or_else(|| es_time_ms(ep.get("first_seen")));
        let ep_last =
            es_time_ms(ep.get("observed_at_ms")).or_else(|| es_time_ms(ep.get("last_seen")));
        update_bounds(ep_first, ep_last);

        if let Some(scanner_id) = ep
            .get("scanner_id")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            scanners.insert(scanner_id.to_owned());
        }
        for cname in ep
            .get("cname_chain")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|v| !v.is_empty())
        {
            if cname_seen.insert(cname.to_ascii_lowercase()) {
                cname_chain.push(cname.to_owned());
            }
        }

        let primary_ip = ep
            .get("ip")
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<IpAddr>().ok())
            .map(|a| a.to_string());
        if let Some(ref ip_key) = primary_ip {
            let entry = ip_map
                .entry(ip_key.clone())
                .or_insert_with(|| DomainResolvedIp {
                    ip: ip_key.clone(),
                    ..DomainResolvedIp::default()
                });
            entry.from_endpoint = true;
            let text = |field: &str| {
                ep.get(field)
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
            };
            if entry.asn.is_none() {
                entry.asn = text("asn");
            }
            if entry.isp.is_none() {
                entry.isp = text("isp");
            }
            if entry.as_org.is_none() {
                entry.as_org = text("as_org");
            }
            if entry.country_code.is_none() {
                entry.country_code = text("country_code");
            }
            if entry.country_name.is_none() {
                entry.country_name = text("country_name");
            }
            if entry.region_name.is_none() {
                entry.region_name = text("region_name");
            }
            if entry.city_name.is_none() {
                entry.city_name = text("city_name");
            }
            if entry.latitude.is_none() {
                entry.latitude = ep.get("latitude").and_then(Value::as_f64);
            }
            if entry.longitude.is_none() {
                entry.longitude = ep.get("longitude").and_then(Value::as_f64);
            }
            if let Some(ts) = ep_last {
                entry.last_seen_at = Some(entry.last_seen_at.map_or(ts, |cur| cur.max(ts)));
            }
        }

        for extra_ip in ep
            .get("resolved_ips")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|s| s.parse::<IpAddr>().ok())
        {
            let key = extra_ip.to_string();
            let entry = ip_map
                .entry(key.clone())
                .or_insert_with(|| DomainResolvedIp {
                    ip: key,
                    ..DomainResolvedIp::default()
                });
            entry.from_endpoint = true;
        }
    }

    // Batch-enrich resolved IPs from current_endpoint_index in one ES aggregation,
    // prioritizing endpoint-observed IPs before truncating to MAX_DOMAIN_RESOLVED_IPS.
    let mut ranked_ips: Vec<(&String, bool)> = ip_map
        .iter()
        .map(|(ip, entry)| (ip, entry.from_endpoint))
        .collect();
    ranked_ips.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let lookup_ips: Vec<String> = ranked_ips
        .into_iter()
        .take(MAX_DOMAIN_RESOLVED_IPS)
        .map(|(ip, _)| ip.clone())
        .collect();
    if !lookup_ips.is_empty() {
        let body = domain_resolved_ips_agg_body(current_scope_filters(req, user), &lookup_ips);
        match elasticsearch
            .scan_query(ScanQueryIndex::CurrentEndpoints, &body)
            .await
        {
            Ok(resp) => {
                if let Some(buckets) = resp
                    .pointer("/aggregations/by_ip/buckets")
                    .and_then(Value::as_array)
                {
                    for bucket in buckets {
                        let Some(key) = bucket.get("key").and_then(Value::as_str) else {
                            continue;
                        };
                        let Some(entry) = ip_map.get_mut(key) else {
                            continue;
                        };
                        entry.port_count =
                            bucket.get("doc_count").and_then(Value::as_i64).unwrap_or(0);
                        if let Some(src) = bucket.pointer("/latest/hits/hits/0/_source") {
                            let text = |field: &str| {
                                src.get(field)
                                    .and_then(Value::as_str)
                                    .filter(|v| !v.is_empty())
                                    .map(str::to_owned)
                            };
                            if let Some(v) = text("asn") {
                                entry.asn = Some(v);
                            }
                            if let Some(v) = text("isp") {
                                entry.isp = Some(v);
                            }
                            if let Some(v) = text("as_org") {
                                entry.as_org = Some(v);
                            }
                            if let Some(v) = text("country_code") {
                                entry.country_code = Some(v);
                            }
                            if let Some(v) = text("country_name") {
                                entry.country_name = Some(v);
                            }
                            if let Some(v) = text("region_name") {
                                entry.region_name = Some(v);
                            }
                            if let Some(v) = text("city_name") {
                                entry.city_name = Some(v);
                            }
                            if let Some(v) = src.get("latitude").and_then(Value::as_f64) {
                                entry.latitude = Some(v);
                            }
                            if let Some(v) = src.get("longitude").and_then(Value::as_f64) {
                                entry.longitude = Some(v);
                            }
                            if let Some(ts) = es_time_ms(src.get("observed_at_ms"))
                                .or_else(|| es_time_ms(src.get("last_seen")))
                            {
                                entry.last_seen_at =
                                    Some(entry.last_seen_at.map_or(ts, |cur| cur.max(ts)));
                            }
                        }
                    }
                }
            }
            Err(error) => {
                tracing::warn!(
                    event = "DomainResolvedIpEnrichmentUnavailable",
                    domain,
                    %error
                );
            }
        }
    }

    let mut resolved_ips: Vec<DomainResolvedIp> = ip_map.into_values().collect();
    resolved_ips.sort_by(|a, b| {
        b.from_endpoint
            .cmp(&a.from_endpoint)
            .then_with(|| b.port_count.cmp(&a.port_count))
            .then_with(|| a.ip.cmp(&b.ip))
    });

    let primary_ip_info = resolved_ips
        .iter()
        .find(|item| item.latitude.is_some() && item.longitude.is_some())
        .or_else(|| {
            resolved_ips
                .iter()
                .find(|item| item.country_code.is_some() || item.asn.is_some())
        })
        .or_else(|| resolved_ips.first());

    let (mut cdn, mut cdn_flag, cdn_fronting) = pick_primary_domain_cdn(&endpoints);
    if cdn.is_none()
        && let Some(first_ip) = primary_ip_info
        && let Ok(parsed) = first_ip.ip.parse::<IpAddr>()
    {
        let matcher = crate::cdn::active_matcher();
        let inferred = crate::cdn::infer_endpoint(
            &crate::cdn::EndpointInput {
                ip: Some(parsed),
                asn: first_ip.asn.as_deref(),
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &[],
                web: None,
                ip_reverse_hint: None,
                evaluated_at: chrono::Utc::now().timestamp_millis(),
            },
            &matcher,
        );
        cdn_flag = inferred.is_cdn;
        if let Ok(value) = serde_json::to_value(inferred) {
            cdn = Some(value);
        }
    }

    let primary_asn = primary_ip_info.and_then(|item| item.asn.as_deref());
    let keys = [vec![("domain".to_owned(), domain.to_owned())]];
    let asns = [primary_asn];
    let mut intelligence = crate::threat_intel::annotate_assets(pool, &keys, &asns).await;

    let active_dns_count = dns_records.iter().filter(|r| r.state == "active").count();
    let endpoint_count = usize::try_from(endpoint_total)
        .unwrap_or(endpoints.len())
        .max(endpoints.len());
    let dns_record_count = usize::try_from(dns_total)
        .unwrap_or(dns_records.len())
        .max(dns_records.len());
    let summary = DomainAssetSummary {
        domain: domain.to_owned(),
        endpoint_count,
        endpoints_truncated: endpoint_count > endpoints.len(),
        dns_record_count,
        dns_records_truncated: dns_record_count > dns_records.len(),
        active_dns_count,
        resolved_ip_count: resolved_ips.len(),
        scanner_count: scanners.len(),
        first_seen_at,
        last_seen_at,
        cname_chain,
        cdn,
        cdn_flag,
        cdn_fronting,
        asn: primary_ip_info.and_then(|i| i.asn.clone()),
        isp: primary_ip_info.and_then(|i| i.isp.clone()),
        as_org: primary_ip_info.and_then(|i| i.as_org.clone()),
        country_code: primary_ip_info.and_then(|i| i.country_code.clone()),
        country_name: primary_ip_info.and_then(|i| i.country_name.clone()),
        region_name: primary_ip_info.and_then(|i| i.region_name.clone()),
        city_name: primary_ip_info.and_then(|i| i.city_name.clone()),
        latitude: primary_ip_info.and_then(|i| i.latitude),
        longitude: primary_ip_info.and_then(|i| i.longitude),
        intel: intelligence.remove(0),
        can_view_discovery: crate::access::Access::from_request(req)
            .is_some_and(|access| access.role == crate::access::ADMIN),
    };
    let auto_generation_needed =
        is_auto_generation_needed(req, "domain", domain, summary.last_seen_at).await;

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "summary": summary,
            "endpoints": endpoints,
            "dns_records": dns_records,
            "resolved_ips": resolved_ips,
            "auto_generation_needed": auto_generation_needed,
        }
    }))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        asset_history_search_body, asset_summary_current_search_body, normalize_history_pagination,
        normalize_ip, normalize_port_pagination,
    };

    #[test]
    fn asset_scopes_always_use_global_projection() {
        use crate::access::{Access, Permission, Policy, READ_ONLY};
        use actix_web::{HttpMessage, test::TestRequest};
        let user = crate::admin::UserBaseI {
            id: 42,
            username: "reader".into(),
            role: READ_ONLY,
            email: None,
            limit_login: false,
            enable_2fa: false,
        };
        let req = TestRequest::default().to_http_request();
        req.extensions_mut().insert(Access {
            role: READ_ONLY,
            version: 1,
            policy: Some(Policy {
                permissions: vec![Permission::ReadResults],
                ..Policy::default()
            }),
        });
        assert_eq!(
            super::current_scope_filters(&req, &user),
            vec![
                json!({"term": {"scope_type": "global"}}),
                json!({"term": {"scope_id": 0}})
            ]
        );
        assert!(super::observation_access_filters(&req, &user).is_empty());
    }

    #[test]
    fn normalizes_asset_ip_addresses() {
        assert_eq!(normalize_ip(" 192.0.2.1 "), Ok("192.0.2.1".to_owned()));
        assert_eq!(normalize_ip("2001:0db8::1"), Ok("2001:db8::1".to_owned()));
        assert!(normalize_ip("192.0.2.0/24").is_err());
    }

    #[test]
    fn domain_favicon_content_type_allows_only_safe_raster_images() {
        for safe in [
            "image/x-icon",
            "image/vnd.microsoft.icon",
            "image/png",
            "image/jpeg",
            "image/gif",
            "image/webp",
            "image/bmp",
            "image/avif",
        ] {
            assert_eq!(super::safe_domain_favicon_content_type(safe), safe);
        }
        assert_eq!(
            super::safe_domain_favicon_content_type("IMAGE/PNG; charset=binary"),
            "image/png"
        );
        for unsafe_ct in [
            "",
            "image/svg+xml",
            "text/html",
            "text/html; charset=utf-8",
            "application/javascript",
            "image/png\r\nX-Injected: 1",
        ] {
            assert_eq!(
                super::safe_domain_favicon_content_type(unsafe_ct),
                "application/octet-stream",
                "expected fallback for {unsafe_ct:?}"
            );
        }
    }

    #[test]
    fn validates_asset_query_ranges() {
        assert_eq!(normalize_port_pagination(None, None), Ok((20, 0)));
        assert!(normalize_port_pagination(Some(101), None).is_err());
        assert_eq!(normalize_history_pagination(None, None), Ok((50, 0)));
        assert!(normalize_history_pagination(Some(101), None).is_err());
    }

    #[test]
    fn asset_history_search_uses_sortable_stable_tie_breakers() {
        let body = asset_history_search_body(
            vec![
                json!({"term": {"ip_address": "192.0.2.1"}}),
                json!({"term": {"port": 443}}),
            ],
            50,
            100,
        );

        assert_eq!(
            body["sort"],
            json!([
                {"observed_at": {"order": "desc", "format": "epoch_millis"}},
                {"execution_id": "desc"},
                {"observation_key": "desc"}
            ])
        );
        assert_eq!(body["from"], 100);
        assert_eq!(body["size"], 50);
        assert!(!body.to_string().contains("\"_id\""));
    }

    #[test]
    fn asset_summary_latest_hit_has_stable_tie_breaker() {
        let body = asset_summary_current_search_body(vec![json!({"term": {"ip": "192.0.2.1"}})]);

        assert_eq!(
            body["aggs"]["latest"]["top_hits"]["sort"],
            json!([
                {"observed_at_ms": "desc"},
                {"port": "asc"}
            ])
        );
    }

    #[test]
    fn normalizes_domain_asset_queries_and_rejects_ips() {
        assert_eq!(
            super::normalize_domain_query("  Example.COM. "),
            Ok("example.com".to_owned())
        );
        assert!(super::normalize_domain_query("").is_err());
        assert!(super::normalize_domain_query("192.0.2.1").is_err());
        assert!(super::normalize_domain_query("2001:db8::1").is_err());
    }

    #[test]
    fn redacts_domain_endpoint_fields_by_permission() {
        let mut item = json!({
            "domain": "app.example.com",
            "web": {"status": "identified"},
            "banner": "HTTP/1.1 200 OK",
            "products": [{"id": "nginx"}],
            "jarm": "abc"
        });
        super::redact_domain_endpoint(&mut item, false, false);
        assert!(item.get("web").is_none());
        assert!(item.get("banner").is_none());
        assert!(item.get("products").is_none());
        assert!(item.get("jarm").is_none());
        assert_eq!(item["domain"], "app.example.com");
    }

    #[test]
    fn parses_dns_record_and_ranks_common_types_first() {
        let raw = json!({
            "record_type": "a",
            "value": "203.0.113.10",
            "ip": "203.0.113.10",
            "ttl": 300,
            "state": "active",
            "first_seen_ms": 1_700_000_000_000i64,
            "last_seen_ms": 1_700_000_100_000i64,
            "evidence_sources": ["dns"]
        });
        let parsed = super::parse_dns_record(&raw).expect("valid dns record");
        assert_eq!(parsed.record_type, "A");
        assert_eq!(parsed.ip.as_deref(), Some("203.0.113.10"));
        assert_eq!(parsed.ttl, Some(300));
        assert!(super::dns_record_sort_rank("A") < super::dns_record_sort_rank("CNAME"));
        assert!(super::dns_record_sort_rank("CNAME") < super::dns_record_sort_rank("TXT"));
    }

    #[test]
    fn domain_resolved_ips_agg_batches_lookup_with_stable_sort() {
        let body = super::domain_resolved_ips_agg_body(
            vec![json!({"term": {"scope_type": "global"}})],
            &["192.0.2.1".to_owned(), "2001:db8::1".to_owned()],
        );
        assert_eq!(
            body["aggs"]["by_ip"]["aggs"]["latest"]["top_hits"]["sort"],
            json!([{"observed_at_ms": "desc"}, {"port": "asc"}])
        );
    }

    #[test]
    fn detail_auto_generation_query_builder_works() {
        let domain_query =
            super::asset_generation_query("domain", "mxn.mxhichina.com").expect("domain query");
        assert_eq!(domain_query, "domain = \"mxn.mxhichina.com\"");
        let parsed_domain =
            crate::handlers::search_dsl::extract_search_target(&domain_query).expect("target");
        assert_eq!(parsed_domain.kind, "domain");
        assert_eq!(parsed_domain.key, "mxn.mxhichina.com");

        let ip_query = super::asset_generation_query("ip", "192.0.2.1").expect("ip query");
        assert_eq!(ip_query, "ip = \"192.0.2.1\"");
        let parsed_ip =
            crate::handlers::search_dsl::extract_search_target(&ip_query).expect("target");
        assert_eq!(parsed_ip.kind, "ip");
        assert_eq!(parsed_ip.key, "192.0.2.1");
        assert!(super::asset_generation_query("other", "192.0.2.1").is_none());
    }
}
