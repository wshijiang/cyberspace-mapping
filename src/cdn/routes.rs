//! HTTP management API under `/api/cdn/*`.
use super::store::{self, CustomRuleBatch, CustomRuleInput, ProviderInput, ProviderUpdateInput};
use super::{EndpointInput, active_matcher, feeds, infer_domain, infer_endpoint, settings};
use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent};
use crate::elasticsearch::ElasticsearchService;
use actix_web::{HttpRequest, HttpResponse, http::StatusCode, web};
use chrono::{NaiveDate, Utc};
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;

fn admin(user: &UserBaseI) -> Result<(), HttpResponse> {
    if user.role == 1 {
        Ok(())
    } else {
        Err(HttpResponse::Forbidden().json(json!({
            "success": false,
            "code": "forbidden",
            "message": "仅管理员可以管理 CDN 识别规则"
        })))
    }
}

fn bad_request(message: impl Into<String>) -> HttpResponse {
    HttpResponse::BadRequest().json(json!({
        "success": false,
        "code": "invalid_request",
        "message": message.into()
    }))
}

fn internal_error(message: impl Into<String>) -> HttpResponse {
    HttpResponse::InternalServerError().json(json!({
        "success": false,
        "code": "internal_error",
        "message": message.into()
    }))
}

async fn audit_config(
    pool: &Pool,
    req: &HttpRequest,
    user: &UserBaseI,
    action: &str,
    resource_id: &str,
    details: serde_json::Value,
) {
    let mut event = AuditEvent::user("configuration", action, "success", user)
        .resource("cdn", resource_id.to_owned());
    event.metadata = details;
    let ctx = AuditContext::from_request(req);
    let _ = crate::audit::write_standalone(pool, &ctx, &event).await;
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/cdn")
            .route("/providers", web::get().to(list_providers))
            .route("/providers", web::post().to(create_provider))
            .route("/providers/{id}", web::put().to(update_provider))
            .route("/providers/{id}", web::delete().to(delete_provider))
            .route("/lookup", web::get().to(lookup))
            .route("/rules", web::get().to(list_rules))
            .route("/rules/all", web::get().to(list_all_rules))
            .route("/rules", web::post().to(create_rule))
            .route("/rules/batch", web::post().to(create_rule_batch))
            .route("/rules/{id}", web::put().to(update_rule))
            .route("/rules/{id}", web::delete().to(delete_rule))
            .route("/datasets", web::get().to(list_datasets))
            .route("/datasets/refresh", web::post().to(refresh_datasets))
            .route("/datasets/upload", web::post().to(upload_dataset))
            .route("/datasets/{id}/activate", web::post().to(activate_dataset))
            .route("/datasets/{id}/reject", web::post().to(reject_dataset))
            .route("/settings", web::get().to(get_settings))
            .route("/settings", web::put().to(put_settings))
            .route("/rebuild", web::post().to(rebuild))
            .route("/rebuild/status", web::get().to(rebuild_status))
            .route("/rebuild/cancel", web::post().to(cancel_rebuild))
            .route("/rebuild/restart", web::post().to(restart_rebuild))
            .route("/coverage", web::get().to(coverage)),
    );
}

#[derive(Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum RebuildScope {
    All,
    WebBackfill,
    Range {
        start_date: NaiveDate,
        end_date: NaiveDate,
        timezone: String,
    },
}

async fn rebuild(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    body: web::Bytes,
) -> HttpResponse {
    if let Err(response) = admin(&user) {
        return response;
    }
    if !es.enabled() {
        return HttpResponse::ServiceUnavailable().json(json!({
            "success": false,
            "code": "cdn_rebuild_unavailable",
            "message": "Elasticsearch 未启用，无法重新识别"
        }));
    }
    let scope = if body.iter().all(u8::is_ascii_whitespace) {
        RebuildScope::All
    } else {
        match serde_json::from_slice::<RebuildScope>(&body) {
            Ok(scope) => scope,
            Err(_) => return bad_request("无效的重算时间范围参数"),
        }
    };
    let (scope_name, start_at, end_at) = match scope {
        RebuildScope::All => ("all", None, None),
        RebuildScope::WebBackfill => ("web_backfill", None, None),
        RebuildScope::Range {
            start_date,
            end_date,
            timezone,
        } => {
            let settings = match crate::system_time::refresh(&pool).await {
                Ok(settings) => settings,
                Err(error) => return internal_error(error),
            };
            if timezone != settings.document.timezone {
                return HttpResponse::Conflict().json(json!({
                    "success": false,
                    "code": "timezone_changed",
                    "message": "系统时区已改变，请重新打开重算窗口。"
                }));
            }
            let Ok(zone) = timezone.parse() else {
                return internal_error("invalid configured timezone");
            };
            match crate::system_time::calendar_date_range(start_date, end_date, zone, Utc::now()) {
                Ok((start, end)) => ("range", Some(start), Some(end)),
                Err(message) => return bad_request(message),
            }
        }
    };
    let enqueue = if scope_name == "web_backfill" {
        store::enqueue_web_cdn_backfill(&pool).await
    } else {
        store::enqueue_full_rebuild_with_range(&pool, start_at, end_at).await
    };
    match enqueue {
        Ok(true) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn.rebuild",
                "all",
                json!({
                    "scope": scope_name,
                    "start_at": start_at,
                    "end_at": end_at,
                }),
            )
            .await;
            HttpResponse::Accepted().json(json!({"success": true, "data": {"queued": true}}))
        }
        Ok(false) => HttpResponse::Ok().json(json!({"success": true, "data": {"queued": false}})),
        Err(error) => internal_error(error),
    }
}

async fn rebuild_status(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(response) = admin(&user) {
        return response;
    }
    match store::rebuild_status(&pool).await {
        Ok(status) => HttpResponse::Ok()
            .insert_header(("Cache-Control", "no-store"))
            .json(json!({"success": true, "data": status})),
        Err(error) => internal_error(error),
    }
}

async fn cancel_rebuild(req: HttpRequest, pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(response) = admin(&user) {
        return response;
    }
    match store::cancel_rebuild(&pool).await {
        Ok(cancelled) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn.rebuild.cancel",
                "all",
                json!({"cancelled": cancelled}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true, "data": {"cancelled": cancelled}}))
        }
        Err(error) => internal_error(error),
    }
}

async fn restart_rebuild(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
) -> HttpResponse {
    if let Err(response) = admin(&user) {
        return response;
    }
    if !es.enabled() {
        return HttpResponse::ServiceUnavailable().json(json!({
            "success": false,
            "code": "cdn_rebuild_unavailable",
            "message": "Elasticsearch 未启用，无法重新识别"
        }));
    }
    match store::restart_rebuild(&pool).await {
        Ok(queued) => {
            audit_config(&pool, &req, &user, "cdn.rebuild.restart", "all", json!({})).await;
            HttpResponse::Accepted().json(json!({"success": true, "data": {"queued": queued}}))
        }
        Err(error) => internal_error(error),
    }
}

async fn list_providers(pool: web::Data<Pool>, _user: UserBaseI) -> HttpResponse {
    match store::list_providers(&pool).await {
        Ok(items) => HttpResponse::Ok().json(json!({"success": true, "data": items})),
        Err(_) => {
            HttpResponse::Ok().json(json!({"success": true, "data": active_matcher().providers()}))
        }
    }
}

async fn create_provider(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    body: web::Json<ProviderInput>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    match store::create_provider(&pool, &body).await {
        Ok(provider) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_provider.create",
                &provider.id,
                json!({"name": provider.name, "kind": provider.kind.as_str(), "self_operated": provider.self_operated}),
            )
            .await;
            HttpResponse::Created().json(json!({"success": true, "data": provider}))
        }
        Err(e) => bad_request(e),
    }
}

async fn update_provider(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<String>,
    body: web::Json<ProviderUpdateInput>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::update_provider(&pool, &id, &body).await {
        Ok(Some(provider)) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_provider.update",
                &provider.id,
                json!({"name": provider.name, "kind": provider.kind.as_str(), "enabled": provider.enabled}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true, "data": provider}))
        }
        Ok(None) => HttpResponse::NotFound()
            .json(json!({"success": false, "code": "not_found", "message": "厂商不存在"})),
        Err(e) => bad_request(e),
    }
}

async fn delete_provider(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<String>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::delete_provider(&pool, &id).await {
        Ok(true) => {
            audit_config(&pool, &req, &user, "cdn_provider.delete", &id, json!({})).await;
            HttpResponse::Ok().json(json!({"success": true}))
        }
        Ok(false) => HttpResponse::NotFound()
            .json(json!({"success": false, "code": "not_found", "message": "厂商不存在"})),
        Err(e) => bad_request(e),
    }
}

#[derive(Deserialize)]
struct LookupQuery {
    ip: Option<String>,
    domain: Option<String>,
    asn: Option<String>,
    cname: Option<String>,
    headers: Option<String>,
}

fn parse_lookup_headers(raw: Option<&str>) -> Vec<(String, String)> {
    raw.unwrap_or_default()
        .split(['\n', ';'])
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            match trimmed.split_once(':') {
                Some((k, v)) if !k.trim().is_empty() => {
                    Some((k.trim().to_owned(), v.trim().to_owned()))
                }
                _ => Some((trimmed.to_owned(), String::new())),
            }
        })
        .take(32)
        .collect()
}

fn synthetic_web_from_headers(
    headers: &[(String, String)],
    now_ms: i64,
) -> Option<crate::web_detection::WebInference> {
    if headers.is_empty() {
        return None;
    }
    let mut map = serde_json::Map::new();
    for (k, v) in headers {
        let key = k.to_ascii_lowercase();
        match map.get_mut(&key) {
            Some(serde_json::Value::Array(arr)) => arr.push(json!(v)),
            Some(existing) => {
                let prev = existing.take();
                *existing = json!([prev, v]);
            }
            None => {
                map.insert(key, json!(v));
            }
        }
    }
    let data = json!({
        "schema_version": 2,
        "evidence": [{
            "module": "http",
            "result": {
                "response": {
                    "headers": map
                }
            }
        }]
    });
    Some(crate::web_detection::infer_with_excerpt_limit(
        Some("http"),
        Some(&data),
        now_ms,
        None,
        crate::limits::DEFAULT_EXCERPT_BYTES,
    ))
}

async fn lookup(query: web::Query<LookupQuery>, _user: UserBaseI) -> HttpResponse {
    let matcher = active_matcher();
    let now = Utc::now().timestamp_millis();
    let parsed_headers = parse_lookup_headers(query.headers.as_deref());
    let synthetic_web = synthetic_web_from_headers(&parsed_headers, now);
    if let Some(raw_ip) = query.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let Ok(ip) = raw_ip.parse::<IpAddr>() else {
            return bad_request("无效 IP 地址");
        };
        let result = infer_endpoint(
            &EndpointInput {
                ip: Some(ip),
                asn: query.asn.as_deref(),
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &parsed_headers,
                web: synthetic_web.as_ref(),
                ip_reverse_hint: None,
                evaluated_at: now,
            },
            &matcher,
        );
        return HttpResponse::Ok().json(json!({"success": true, "data": result}));
    }
    if let Some(domain) = query
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let cname_chain: Vec<String> = query
            .cname
            .as_deref()
            .into_iter()
            .flat_map(|s| s.split(','))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let (result, fronting) =
            infer_domain(domain, &cname_chain, &[], &BTreeMap::new(), &matcher, now);
        return HttpResponse::Ok().json(json!({
            "success": true,
            "data": {
                "cdn": result,
                "cdn_fronting": fronting.as_str()
            }
        }));
    }
    bad_request("请提供 ip 或 domain 参数")
}

async fn list_rules(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    match store::list_rules(&pool).await {
        Ok(items) => HttpResponse::Ok().json(json!({"success": true, "data": items})),
        Err(e) => internal_error(e),
    }
}

async fn list_all_rules(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    match store::list_all_rules(&pool).await {
        Ok(items) => HttpResponse::Ok().json(json!({"success": true, "data": items})),
        Err(e) => internal_error(e),
    }
}

async fn create_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    body: web::Json<CustomRuleInput>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    match store::create_rule(&pool, &body, user.id).await {
        Ok(record) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_rule.create",
                &record.id.to_string(),
                json!({"provider_id": record.provider_id, "signal": record.signal, "value": record.value}),
            )
            .await;
            HttpResponse::Created().json(json!({"success": true, "data": record}))
        }
        Err(e) => bad_request(e),
    }
}

async fn create_rule_batch(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    body: web::Json<CustomRuleBatch>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let batch = body.into_inner();
    let provider = batch.rule.provider_id.trim().to_owned();
    let signal = batch.rule.signal.trim().to_owned();
    match store::create_rule_batch(&pool, batch, user.id).await {
        Ok(result) => {
            if !result.created.is_empty() {
                let ids: Vec<i64> = result.created.iter().map(|record| record.id).collect();
                audit_config(
                    &pool,
                    &req,
                    &user,
                    "cdn_rule.create_batch",
                    &provider,
                    json!({
                        "provider_id": provider, "signal": signal, "rule_ids": ids,
                        "created": result.created.len(), "failed": result.failed.len()
                    }),
                )
                .await;
            }
            HttpResponse::Ok().json(json!({"success": true, "data": result}))
        }
        Err(error) => bad_request(error),
    }
}

async fn update_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<i64>,
    body: web::Json<CustomRuleInput>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::update_rule(&pool, id, &body).await {
        Ok(Some(record)) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_rule.update",
                &id.to_string(),
                json!({"provider_id": record.provider_id, "signal": record.signal, "value": record.value}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true, "data": record}))
        }
        Ok(None) => HttpResponse::NotFound()
            .json(json!({"success": false, "code": "not_found", "message": "规则不存在"})),
        Err(e) => bad_request(e),
    }
}

async fn delete_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<i64>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::delete_rule(&pool, id).await {
        Ok(true) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_rule.delete",
                &id.to_string(),
                json!({}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true}))
        }
        Ok(false) => HttpResponse::NotFound()
            .json(json!({"success": false, "code": "not_found", "message": "规则不存在"})),
        Err(e) => internal_error(e),
    }
}

async fn list_datasets(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    match store::list_datasets(&pool).await {
        Ok(items) => HttpResponse::Ok().json(json!({"success": true, "data": items})),
        Err(e) => internal_error(e),
    }
}

async fn refresh_datasets(
    req: HttpRequest,
    pool: web::Data<Pool>,
    global_proxy: web::Data<crate::network_proxy::GlobalProxyState>,
    user: UserBaseI,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let resolved = global_proxy
        .resolve(&crate::outbound_proxy::ProxyConfig::default())
        .await
        .ok();
    let reports = feeds::refresh_all(&pool, resolved.as_ref(), Some(user.id)).await;
    let payload: Vec<_> = reports
        .into_iter()
        .map(|r| {
            json!({
                "source": r.source,
                "entry_count": r.entry_count,
                "activated": r.activated,
                "error": r.error
            })
        })
        .collect();
    audit_config(
        &pool,
        &req,
        &user,
        "cdn_dataset.refresh",
        "all",
        json!({"count": payload.len()}),
    )
    .await;
    HttpResponse::Ok().json(json!({"success": true, "data": payload}))
}

#[derive(Deserialize)]
struct UploadQuery {
    source: String,
}

async fn upload_dataset(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    query: web::Query<UploadQuery>,
    body: web::Bytes,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let source = query.source.trim();
    if source.is_empty() || source.len() > 64 {
        return bad_request("source 参数无效");
    }
    if body.len() > feeds::MAX_FEED_BYTES {
        return HttpResponse::build(StatusCode::PAYLOAD_TOO_LARGE).json(json!({
            "success": false,
            "code": "payload_too_large",
            "message": "上传内容超过 8 MiB 上限"
        }));
    }
    let rules = match feeds::parse_uploaded_dataset(source, &body) {
        Ok(r) => r,
        Err(e) => return bad_request(e),
    };
    let normalized_source = if source.starts_with("upload:") {
        source.to_owned()
    } else {
        format!("upload:{source}")
    };
    match store::stage_dataset(&pool, &normalized_source, &rules, false, 0.5, Some(user.id)).await {
        Ok((summary, _)) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_dataset.upload",
                &summary.id.to_string(),
                json!({"source": summary.source, "entry_count": summary.entry_count}),
            )
            .await;
            HttpResponse::Created().json(json!({"success": true, "data": summary}))
        }
        Err(e) => internal_error(e),
    }
}

async fn activate_dataset(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<i64>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::activate_dataset(&pool, id, Some(user.id)).await {
        Ok(()) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_dataset.activate",
                &id.to_string(),
                json!({}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true}))
        }
        Err(e) => bad_request(e),
    }
}

async fn reject_dataset(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    path: web::Path<i64>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let id = path.into_inner();
    match store::reject_dataset(&pool, id).await {
        Ok(true) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_dataset.reject",
                &id.to_string(),
                json!({}),
            )
            .await;
            HttpResponse::Ok().json(json!({"success": true}))
        }
        Ok(false) => bad_request("仅 staged 状态的数据集可拒绝"),
        Err(e) => internal_error(e),
    }
}

async fn get_settings(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    let doc = settings::read(&pool).await;
    HttpResponse::Ok().json(json!({"success": true, "data": doc}))
}

async fn put_settings(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    body: web::Json<settings::CdnRuntimeSettings>,
) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    if let Err(e) = body.validate() {
        return bad_request(e);
    }
    let client = match pool.get().await {
        Ok(c) => c,
        Err(e) => return internal_error(e.to_string()),
    };
    match settings::save(&client, &body, user.id).await {
        Ok(revision) => {
            audit_config(
                &pool,
                &req,
                &user,
                "cdn_settings.update",
                "cdn",
                json!({"revision": revision}),
            )
            .await;
            HttpResponse::Ok().json(json!({
                "success": true,
                "data": {"revision": revision, "settings": body.into_inner()}
            }))
        }
        Err(e) => internal_error(e),
    }
}

async fn coverage(es: web::Data<ElasticsearchService>, user: UserBaseI) -> HttpResponse {
    if let Err(resp) = admin(&user) {
        return resp;
    }
    if !es.enabled() {
        return coverage_response(&serde_json::Value::Null);
    }
    let index = es.current_endpoint_index_name();
    match es.raw_search(&index, &coverage_query()).await {
        Ok(resp) => match crate::elasticsearch::validate_scan_search_response(&resp) {
            Ok(()) => coverage_response(&resp),
            Err(error) => internal_error(error),
        },
        Err(e) => internal_error(e),
    }
}

fn coverage_query() -> serde_json::Value {
    let review = json!({"bool": {
        "filter": [{"term": {"cdn.conflict": true}}],
        "must_not": [{"term": {"cdn.status": "expired"}}]
    }});
    let web_backfill = super::rebuild::missing_web_cdn_query();
    let ips = json!({"cardinality": {"field": "ip"}});
    let by = |field| {
        json!({
            "terms": {"field": field, "size": 20},
            "aggs": {"distinct_ips": ips},
        })
    };
    json!({
        "size": 0,
        "track_total_hits": false,
        "query": {"bool": {"should": [review, web_backfill], "minimum_should_match": 1}},
        "aggs": {
            "response_only": {
                "filter": review,
                "aggs": {
                    "distinct_ips": ips,
                    "by_provider": by("cdn.provider"),
                    "by_asn": by("asn"),
                },
            },
            "web_backfill": {"filter": web_backfill}
        }
    })
}

fn coverage_response(resp: &serde_json::Value) -> HttpResponse {
    use serde_json::Value;
    let count = |ptr| resp.pointer(ptr).and_then(Value::as_u64).unwrap_or(0);
    let buckets = |ptr| {
        resp.pointer(ptr)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    let asns = buckets("/aggregations/response_only/by_asn/buckets");
    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "total_conflicts": count("/aggregations/response_only/doc_count"),
            "distinct_ips": count("/aggregations/response_only/distinct_ips/value"),
            "conflicts": buckets("/aggregations/response_only/by_provider/buckets"),
            "response_only_asns": asns,
            "uncovered_asns": asns,
            "web_backfill_candidates": count("/aggregations/web_backfill/doc_count")
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(role: i32) -> UserBaseI {
        UserBaseI {
            id: 1,
            username: "cdn-admin".into(),
            role,
            email: None,
            limit_login: false,
            enable_2fa: false,
        }
    }

    #[test]
    fn admin_guard_allows_only_role_one() {
        assert!(admin(&user(1)).is_ok());
        for role in [0, 2, 3, 4] {
            assert_eq!(
                admin(&user(role)).unwrap_err().status(),
                StatusCode::FORBIDDEN
            );
        }
    }

    #[test]
    fn lookup_headers_match_tencent_cos_and_builtin_web_markers() {
        let matcher = super::super::CdnMatcher::builtin();
        let cos_headers = parse_lookup_headers(Some("Server:tencent-cos"));
        let cos_web = synthetic_web_from_headers(&cos_headers, 1_000);
        let cos_res = infer_endpoint(
            &EndpointInput {
                ip: Some("203.0.113.10".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &cos_headers,
                web: cos_web.as_ref(),
                ip_reverse_hint: None,
                evaluated_at: 1_000,
            },
            &matcher,
        );
        assert!(cos_res.is_cdn);
        assert_eq!(cos_res.provider.as_deref(), Some("tencent_cos"));

        let cf_headers = parse_lookup_headers(Some("cf-ray: 1234567890abcdef-SIN"));
        let cf_web = synthetic_web_from_headers(&cf_headers, 1_000);
        let cf_res = infer_endpoint(
            &EndpointInput {
                ip: Some("203.0.113.10".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &cf_headers,
                web: cf_web.as_ref(),
                ip_reverse_hint: None,
                evaluated_at: 1_000,
            },
            &matcher,
        );
        assert!(cf_res.is_cdn);
        assert_eq!(cf_res.provider.as_deref(), Some("cloudflare"));
    }

    #[test]
    fn response_markers_distinguish_standalone_and_corroborated_headers() {
        let matcher = super::super::CdnMatcher::builtin();
        for (headers, provider, status) in [
            ("Server:cloudflare", "cloudflare", "suspected"),
            ("Cf-Cache-Status:HIT", "cloudflare", "suspected"),
            ("Cf-Ray:0123456789abcdef-SIN", "cloudflare", "likely"),
            ("X-Amz-Cf-Id:example", "cloudfront", "suspected"),
            (
                "X-Amz-Cf-Id:example;X-Amz-Cf-Pop:SIN50-P1",
                "cloudfront",
                "likely",
            ),
            (
                "X-Amz-Cf-Id:;X-Amz-Cf-Pop:SIN50-P1",
                "cloudfront",
                "suspected",
            ),
            (
                "Via:1.1 example.cloudfront.net (CloudFront)",
                "cloudfront",
                "likely",
            ),
            (
                "Via:1.1 example.cloudfront.net.invalid (CloudFront)",
                "",
                "none",
            ),
        ] {
            let headers = parse_lookup_headers(Some(headers));
            let web = synthetic_web_from_headers(&headers, 1);
            let result = infer_endpoint(
                &EndpointInput {
                    ip: Some("203.0.113.10".parse().unwrap()),
                    asn: None,
                    tls_names: &[],
                    tls_issuer: None,
                    tls_default_cert: None,
                    http_headers: &headers,
                    web: web.as_ref(),
                    ip_reverse_hint: None,
                    evaluated_at: 1,
                },
                &matcher,
            );
            assert_eq!(
                result.provider.as_deref().unwrap_or(""),
                provider,
                "{headers:?}"
            );
            assert_eq!(result.status.as_str(), status, "{headers:?}");
        }
    }

    #[test]
    fn coverage_excludes_expired_and_reuses_the_backfill_candidate_query() {
        let query = coverage_query();
        assert_eq!(
            query.pointer("/aggs/response_only/filter/bool/must_not/0/term/cdn.status"),
            Some(&json!("expired"))
        );
        assert_eq!(
            query.pointer("/aggs/response_only/aggs/by_asn/aggs/distinct_ips/cardinality/field"),
            Some(&json!("ip"))
        );
        assert_eq!(
            query.pointer("/aggs/web_backfill/filter"),
            Some(&crate::cdn::rebuild::missing_web_cdn_query())
        );
    }
}
