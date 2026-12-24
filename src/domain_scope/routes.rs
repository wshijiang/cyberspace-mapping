//! `/api/domain-scopes/*` and `/api/domain-assets/*`.
use super::store::{self, ScopeInput};
use super::{Error, Result, Viewer};
use crate::admin::UserBaseI;
use crate::audit::AuditContext;
use crate::elasticsearch::ElasticsearchService;
use crate::system_maintenance::SystemMaintenanceState;
use actix_web::{HttpRequest, HttpResponse, http::StatusCode, web};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use uuid::Uuid;

const MAX_IMPORT: usize = 10_000;
const MAX_SELECTION: usize = 500;
const MAX_PAGE: usize = 200;

fn respond<T: Serialize>(result: Result<T>) -> HttpResponse {
    match result {
        Ok(data) => HttpResponse::Ok().json(json!({"success": true, "data": data})),
        Err(error) => HttpResponse::build(error.status).json(json!({
            "success": false, "code": error.code,
            "message": error.message.unwrap_or_else(|| error.code.to_owned()),
        })),
    }
}

fn es_error(error: String) -> Error {
    tracing::warn!(event = "DomainAssetStorageFailed", %error);
    Error::unavailable()
}

fn require_es(es: &ElasticsearchService) -> Result<()> {
    if es.enabled() {
        Ok(())
    } else {
        Err(Error::unavailable())
    }
}

async fn list(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        let rows = store::list(&pool, &viewer).await?;
        let ids: Vec<Uuid> = rows.iter().map(|row| row.get("id")).collect();
        // Asset counts are best effort: the scope list stays usable without ES.
        let counts = if es.enabled() && !ids.is_empty() {
            scope_counts(&es, &ids).await.ok()
        } else {
            None
        };
        let scopes: Vec<Value> = rows
            .iter()
            .map(|row| {
                let mut scope = store::scope_json(row);
                let id: Uuid = row.get("id");
                scope["assets"] = counts.as_ref().map_or(Value::Null, |counts| {
                    counts.get(&id.to_string()).cloned().unwrap_or_else(|| json!({"total": 0, "resolved": 0, "new_24h": 0}))
                });
                scope
            })
            .collect();
        Ok(json!({"scopes": scopes, "can_manage": viewer.can_manage, "assets_available": counts.is_some()}))
    }.await)
}

async fn scope_counts(
    es: &ElasticsearchService,
    ids: &[Uuid],
) -> std::result::Result<BTreeMap<String, Value>, String> {
    let result = es
        .domain_asset_search(&json!({
            "size": 0, "track_total_hits": false,
            "query": {"terms": {"scope_id": ids}},
            "aggs": {"scopes": {"terms": {"field": "scope_id", "size": ids.len().max(1)}, "aggs": {
                "resolved": {"filter": {"term": {"status": "resolved"}}},
                "new_24h": {"filter": {"range": {"first_seen_at": {"gte": "now-24h"}}}}
            }}}
        }))
        .await?;
    Ok(result
        .pointer("/aggregations/scopes/buckets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|bucket| {
            Some((
                bucket["key"].as_str()?.to_owned(),
                json!({
                    "total": bucket["doc_count"], "resolved": bucket["resolved"]["doc_count"],
                    "new_24h": bucket["new_24h"]["doc_count"],
                }),
            ))
        })
        .collect())
}

async fn create(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<ScopeInput>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::create(
            &pool,
            &viewer,
            &user,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn detail(
    req: HttpRequest,
    pool: web::Data<Pool>,
    maintenance: web::Data<SystemMaintenanceState>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let client = pool.get().await?;
            let row = store::visible(&client, &viewer, *id).await?;
            let mut scope = store::scope_json(&row);
            scope["can_manage"] = json!(viewer.manages_scope(row.get("owner_id")));
            scope["activity"] = store::activity(&client, *id).await?;
            let policy: Option<Value> = client
                .query_opt(
                    "SELECT document FROM runtime_configuration WHERE namespace='dns_follow_up'",
                    &[],
                )
                .await?
                .map(|row| row.get(0));
            scope["port_follow_up_enabled"] =
                json!(policy.is_some_and(|policy| policy["enabled"] == true));
            if let Ok(config) = store::Scope::from_row(&row) {
                let paused = maintenance.snapshot().await.enabled;
                match super::scheduler::dns_resolution_blocker(&client, &config, paused).await {
                    Ok(blocker) => scope["dns_resolution_blocker"] = json!(blocker),
                    Err(error) => tracing::warn!(event = "DomainScopeDnsStatusFailed", %error),
                }
            }
            Ok(scope)
        }
        .await,
    )
}

async fn update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<ScopeInput>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::update(
            &pool,
            &viewer,
            &user,
            *id,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn delete(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        store::delete(
            &pool,
            &viewer,
            &user,
            *id,
            &AuditContext::from_request(&req),
        )
        .await
        .map(|()| json!({"deleted": true})),
    )
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RunInput {
    #[serde(default)]
    modules: Vec<String>,
}

async fn run(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: Option<web::Json<RunInput>>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    let modules = input
        .map(|input| input.into_inner().modules)
        .unwrap_or_default();
    respond(
        store::run_now(
            &pool,
            &viewer,
            &user,
            *id,
            modules,
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct PageQuery {
    page: Option<u32>,
    page_size: Option<u32>,
}

impl PageQuery {
    fn bounds(&self) -> (i64, i64) {
        let limit = i64::from(self.page_size.unwrap_or(20).clamp(1, 200));
        let offset = i64::from(self.page.unwrap_or(1).max(1) - 1) * limit;
        (limit, offset)
    }
}

async fn runs(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<PageQuery>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    let (limit, offset) = query.bounds();
    respond(store::runs(&pool, &viewer, *id, limit, offset).await)
}

fn buckets(result: &Value, name: &str) -> Value {
    json!(result
        .pointer(&format!("/aggregations/{name}/buckets"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|bucket| json!({"key": bucket.get("key_as_string").unwrap_or(&bucket["key"]), "count": bucket["doc_count"]}))
        .collect::<Vec<_>>())
}

async fn overview(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        store::visible(&pool.get().await?, &viewer, *id).await?;
        require_es(&es)?;
        let result = es
            .domain_asset_search(&json!({
                "size": 0, "track_total_hits": true,
                "query": {"term": {"scope_id": *id}},
                "aggs": {
                    "status": {"terms": {"field": "status", "size": 10}},
                    "sources": {"terms": {"field": "sources", "size": 20}},
                    "suffixes": {"terms": {"field": "suffix", "size": 20}},
                    "authorized": {"filter": {"term": {"in_authorized_network": true}}},
                    "new_24h": {"filter": {"range": {"first_seen_at": {"gte": "now-24h"}}}},
                    "new_7d": {"filter": {"range": {"first_seen_at": {"gte": "now-7d"}}}},
                    "daily": {"filter": {"range": {"first_seen_at": {"gte": "now-30d/d"}}}, "aggs": {
                        "days": {"date_histogram": {"field": "first_seen_at", "calendar_interval": "day", "min_doc_count": 0,
                                 "extended_bounds": {"min": "now-29d/d", "max": "now/d"}}}
                    }}
                }
            }))
            .await
            .map_err(es_error)?;
        Ok(json!({
            "total": result.pointer("/hits/total/value").cloned().unwrap_or(json!(0)),
            "status": buckets(&result, "status"),
            "sources": buckets(&result, "sources"),
            "suffixes": buckets(&result, "suffixes"),
            "authorized": result.pointer("/aggregations/authorized/doc_count"),
            "new_24h": result.pointer("/aggregations/new_24h/doc_count"),
            "new_7d": result.pointer("/aggregations/new_7d/doc_count"),
            "daily": buckets(&result, "daily/days"),
        }))
    }.await)
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    scope: Option<Uuid>,
    sort: Option<String>,
    order: Option<String>,
    /// JSON array of the previous page's last `sort` values.
    after: Option<String>,
    size: Option<usize>,
}

async fn search(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    query: web::Query<SearchQuery>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        require_es(&es)?;
        let filter = super::query::compile(&query.q).map_err(|error| Error {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_query",
            message: Some(error.0),
        })?;
        let scopes = store::list(&pool, &viewer).await?;
        let names: BTreeMap<String, (String, i32)> = scopes
            .iter()
            .map(|row| (row.get::<_, Uuid>("id").to_string(), (row.get("name"), row.get("owner_id"))))
            .collect();
        let ids: Vec<&String> = match query.scope {
            Some(scope) => {
                let key = scope.to_string();
                if !names.contains_key(&key) {
                    return Err(Error::missing());
                }
                names.keys().filter(|id| **id == key).collect()
            }
            None => names.keys().collect(),
        };
        if ids.is_empty() {
            return Ok(json!({"items": [], "total": 0, "next": null}));
        }
        let field = match query.sort.as_deref().unwrap_or("first_seen") {
            "first_seen" => "first_seen_at",
            "last_seen" => "last_seen_at",
            "last_resolved" => "last_resolved_at",
            "confidence" => "confidence",
            "domain" => "domain",
            _ => return Err(Error::bad("invalid_sort")),
        };
        let order = match query.order.as_deref() {
            Some("asc") => "asc",
            Some("desc") | None => if field == "domain" { "asc" } else { "desc" },
            _ => return Err(Error::bad("invalid_order")),
        };
        let size = query.size.unwrap_or(50).clamp(1, MAX_PAGE);
        let mut body = json!({
            "size": size, "track_total_hits": true,
            "query": {"bool": {"filter": [{"terms": {"scope_id": ids}}, filter]}},
            "sort": [{field: {"order": order, "missing": "_last"}}, {"domain": "asc"}, {"scope_id": "asc"}],
            "_source": {"excludes": ["domain_reversed", "labels", "tenant_id"]}
        });
        if let Some(after) = query.after.as_deref().filter(|after| !after.is_empty()) {
            let after: Value = serde_json::from_str(after).map_err(|_| Error::bad("invalid_cursor"))?;
            if after.as_array().is_none_or(|values| values.len() != 3) {
                return Err(Error::bad("invalid_cursor"));
            }
            body["search_after"] = after;
        }
        let started = std::time::Instant::now();
        let es_started = std::time::Instant::now();
        let result = es.domain_asset_search(&body).await.map_err(es_error)?;
        let es_wall_ms = es_started.elapsed().as_millis() as i64;
        let es_took_ms = result.get("took").and_then(Value::as_i64);
        let hits = result.pointer("/hits/hits").and_then(Value::as_array).cloned().unwrap_or_default();
        let next = (hits.len() == size).then(|| hits.last().and_then(|hit| hit.get("sort").cloned())).flatten();
        let items: Vec<Value> = hits
            .into_iter()
            .map(|mut hit| {
                let mut source = hit["_source"].take();
                if let Some((name, owner)) = source["scope_id"].as_str().and_then(|id| names.get(id)) {
                    source["scope_name"] = json!(name);
                    source["detail_allowed"] = json!(viewer.reads_asset_detail(*owner));
                }
                source
            })
            .collect();
        let total = result.pointer("/hits/total/value").and_then(Value::as_i64);
        if query.after.as_deref().is_none_or(str::is_empty) && !query.q.trim().is_empty() {
            let took_ms = started.elapsed().as_millis() as i64;
            crate::handlers::search_history::record_search_history(
                &req,
                pool.get_ref(),
                user.id,
                "domains",
                &query.q,
                total,
                crate::handlers::search_history::SearchTimingDetails {
                    took_ms: Some(took_ms),
                    es_took_ms,
                    es_wall_ms: Some(es_wall_ms),
                    dns_took_ms: None,
                    intel_took_ms: None,
                },
            )
            .await;
        }
        Ok(json!({"items": items, "total": result.pointer("/hits/total/value"), "next": next}))
    }.await)
}

async fn asset_detail(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    path: web::Path<(Uuid, String)>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    let (id, domain) = path.into_inner();
    respond(async {
        let client = pool.get().await?;
        let row = store::visible(&client, &viewer, id).await?;
        if !viewer.reads_asset_detail(row.get("owner_id")) {
            return Err(Error::forbidden());
        }
        require_es(&es)?;
        let domain = crate::dns::canonical_scan_domain(&domain).map_err(|_| Error::bad("invalid_domain"))?;
        let mut asset = es.domain_asset_get(id, &domain).await.map_err(es_error)?
            .ok_or(Error::status(StatusCode::NOT_FOUND, "asset_not_found"))?;
        let tasks = client
            .query(
                "SELECT t.task_id, st.stage, t.task_status, t.task_create_time FROM domain_scope_task st
                 JOIN scan_task t ON t.id = st.task_id WHERE st.scope_id=$1 AND $2 = ANY(st.domains)
                 ORDER BY st.created_at DESC LIMIT 20",
                &[&id, &domain],
            )
            .await?;
        asset["tasks"] = json!(tasks.iter().map(|row| json!({
            "task_id": row.get::<_, String>("task_id"), "stage": row.get::<_, String>("stage"),
            "status": row.get::<_, String>("task_status"), "created_at": row.get::<_, i64>("task_create_time"),
        })).collect::<Vec<_>>());
        if let Ok(relations) = es.discovery_relations(row.get("owner_id"), &domain).await {
            asset["evidence_runs"] = relations.pointer("/hits/total/value").cloned().unwrap_or(Value::Null);
        }
        Ok(asset)
    }.await)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DomainsInput {
    domains: Vec<String>,
}

async fn manageable(pool: &Pool, viewer: &Viewer, id: Uuid) -> Result<store::Scope> {
    let row = store::visible(&pool.get().await?, viewer, id).await?;
    let scope = store::Scope::from_row(&row)?;
    if !viewer.manages_scope(scope.owner_id) {
        return Err(Error::forbidden());
    }
    Ok(scope)
}

async fn import(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<DomainsInput>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        let scope = manageable(&pool, &viewer, *id).await?;
        require_es(&es)?;
        let input = input.into_inner();
        if input.domains.is_empty() || input.domains.len() > MAX_IMPORT {
            return Err(Error::bad("import_1_to_10000_domains"));
        }
        let submitted = input.domains.len();
        let assets = super::modules::to_assets(&scope.config, input.domains, super::SOURCE_MANUAL, 0, false);
        let assets = super::modules::drop_globally_excluded(&pool, assets).await.map_err(es_error)?;
        let outcome = es.upsert_domain_assets(scope.id, scope.owner_id, &assets).await.map_err(es_error)?;
        let mut event = crate::audit::AuditEvent::user("configuration", "domain_scope.import", "success", &user)
            .resource("domain_scope", scope.id.to_string());
        event.metadata = json!({"submitted": submitted, "accepted": assets.len(), "new": outcome.created.len()});
        crate::audit::write_standalone(&pool, &AuditContext::from_request(&req), &event).await;
        Ok(json!({"submitted": submitted, "accepted": assets.len(), "new": outcome.created.len(), "rejected": submitted - assets.len()}))
    }.await)
}

async fn resolve(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<DomainsInput>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let scope = manageable(&pool, &viewer, *id).await?;
            if !scope.config.mode.resolves() {
                return Err(Error::status(StatusCode::CONFLICT, "scope_not_resolving"));
            }
            require_es(&es)?;
            let domains = input.into_inner().domains;
            if domains.is_empty() || domains.len() > MAX_SELECTION {
                return Err(Error::bad("select_1_to_500_domains"));
            }
            let domains = domains
                .iter()
                .map(|domain| {
                    crate::dns::canonical_scan_domain(domain)
                        .map_err(|_| Error::bad("invalid_domain"))
                })
                .collect::<Result<Vec<_>>>()?;
            let queued = es
                .requeue_domain_resolutions(scope.id, &domains)
                .await
                .map_err(es_error)?;
            Ok(json!({"queued": queued}))
        }
        .await,
    )
}

#[derive(Deserialize)]
struct RelatedQuery {
    status: Option<String>,
    page: Option<u32>,
    page_size: Option<u32>,
}

async fn related_roots(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<RelatedQuery>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let client = pool.get().await?;
            let row = store::visible(&client, &viewer, *id).await?;
            let scope = store::Scope::from_row(&row)?;
            let status = query.status.as_deref().filter(|status| {
                matches!(
                    *status,
                    "pending" | "auto_included" | "included" | "ignored" | "revoked"
                )
            });
            let (limit, offset) = PageQuery {
                page: query.page,
                page_size: query.page_size,
            }
            .bounds();
            let mut data = super::related::list(
                &client,
                *id,
                status,
                scope.config.root_inclusion,
                limit,
                offset,
            )
            .await?;
            data["policy"] = json!({
                "root_inclusion": scope.config.root_inclusion,
                "max_auto_roots_per_day": scope.config.max_auto_roots_per_day,
                "max_depth": scope.config.budget.max_depth,
            });
            Ok(data)
        }
        .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RelatedAction {
    action: super::related::Action,
}

async fn related_root_action(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    path: web::Path<(Uuid, String)>,
    input: web::Json<RelatedAction>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    let (id, root) = path.into_inner();
    let action = input.into_inner().action;
    respond(
        async {
            let scope = manageable(&pool, &viewer, id).await?;
            require_es(&es)?;
            let root = crate::dns::canonical_scan_domain(&root)
                .map_err(|_| Error::bad("invalid_domain"))?;
            let mut client = pool.get().await?;
            super::related::decide_manually(&mut client, &es, id, &root, action, viewer.user_id)
                .await?;
            let mut event = crate::audit::AuditEvent::user(
                "configuration",
                action.audit_name(),
                "success",
                &user,
            )
            .resource("domain_scope", scope.id.to_string());
            event.metadata = json!({"root": root});
            crate::audit::write_standalone(&pool, &AuditContext::from_request(&req), &event).await;
            Ok(json!({"root": root, "action": action.audit_name()}))
        }
        .await,
    )
}

/// `24h`, `7d`, `2w` or an RFC 3339 timestamp, at most 90 days back.
fn parse_since(value: Option<&str>) -> Result<chrono::DateTime<chrono::Utc>> {
    let now = chrono::Utc::now();
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(now - chrono::Duration::hours(24));
    };
    let relative = value
        .char_indices()
        .last()
        .and_then(|(index, unit)| {
            let amount: i64 = value[..index].parse().ok()?;
            match unit {
                'h' => Some(chrono::Duration::hours(amount)),
                'd' => Some(chrono::Duration::days(amount)),
                'w' => Some(chrono::Duration::weeks(amount)),
                _ => None,
            }
        })
        .map(|age| now - age);
    let since = relative
        .or_else(|| {
            chrono::DateTime::parse_from_rfc3339(value)
                .ok()
                .map(|time| time.with_timezone(&chrono::Utc))
        })
        .ok_or(Error::bad("invalid_since"))?;
    if since > now || now - since > chrono::Duration::days(90) {
        return Err(Error::bad("invalid_since"));
    }
    Ok(since)
}

#[derive(Deserialize)]
struct DiffQuery {
    since: Option<String>,
}

async fn diff_section(es: &ElasticsearchService, scope: Uuid, filter: Value) -> Result<Value> {
    let result = es
        .domain_asset_search(&json!({
            "size": 200, "track_total_hits": true,
            "query": {"bool": {"filter": [{"term": {"scope_id": scope}}, filter]}},
            "sort": [{"status_changed_at": "desc"}, {"domain": "asc"}],
            "_source": ["domain", "status", "sources", "suffix", "confidence", "first_seen_at", "status_changed_at", "addresses"]
        }))
        .await
        .map_err(es_error)?;
    let items: Vec<Value> = result
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|hit| hit["_source"].clone())
        .collect();
    Ok(json!({"count": result.pointer("/hits/total/value"), "items": items}))
}

/// New assets and status changes since a point in time (plan §10 `diff`).
async fn diff(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<DiffQuery>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(async {
        store::visible(&pool.get().await?, &viewer, *id).await?;
        require_es(&es)?;
        let since = parse_since(query.since.as_deref())?;
        let new = diff_section(&es, *id, json!({"range": {"first_seen_at": {"gte": since}}})).await?;
        let changed = diff_section(&es, *id, json!({"bool": {
            "filter": [{"range": {"status_changed_at": {"gte": since}}}, {"range": {"first_seen_at": {"lt": since}}}]
        }})).await?;
        let disappeared = diff_section(&es, *id, json!({"bool": {
            "filter": [{"range": {"status_changed_at": {"gte": since}}}, {"terms": {"status": ["unresolved", "stale"]}},
                       {"range": {"first_seen_at": {"lt": since}}}]
        }})).await?;
        Ok(json!({"since": since, "new": new, "changed": changed, "disappeared": disappeared}))
    }.await)
}

#[derive(Deserialize)]
struct ExportQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    format: String,
}

const EXPORT_LIMIT: usize = 50_000;
const EXPORT_COLUMNS: [&str; 12] = [
    "domain",
    "status",
    "confidence",
    "sources",
    "depth",
    "suffix",
    "addresses",
    "cname",
    "in_authorized_network",
    "first_seen_at",
    "last_seen_at",
    "last_resolved_at",
];

/// Synchronous export of up to 50,000 matching assets (CSV or JSON lines).
async fn export(
    req: HttpRequest,
    pool: web::Data<Pool>,
    es: web::Data<ElasticsearchService>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<ExportQuery>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    let outcome: Result<(String, &'static str, bool)> = async {
        let row = store::visible(&pool.get().await?, &viewer, *id).await?;
        require_es(&es)?;
        let filter = super::query::compile(&query.q).map_err(|error| Error {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_query",
            message: Some(error.0),
        })?;
        let json_lines = match query.format.as_str() {
            "" | "csv" => false,
            "json" => true,
            _ => return Err(Error::bad("invalid_format")),
        };
        let mut writer = csv::Writer::from_writer(Vec::new());
        if !json_lines {
            writer.write_record(EXPORT_COLUMNS).map_err(|_| Error::unavailable())?;
        }
        let mut lines = String::new();
        let mut after: Option<Value> = None;
        let mut written = 0;
        let mut truncated = false;
        loop {
            let mut body = json!({
                "size": 1000, "track_total_hits": false,
                "query": {"bool": {"filter": [{"term": {"scope_id": *id}}, filter.clone()]}},
                "sort": [{"domain": "asc"}], "_source": EXPORT_COLUMNS
            });
            if let Some(after) = after.take() {
                body["search_after"] = after;
            }
            let result = es.domain_asset_search(&body).await.map_err(es_error)?;
            let hits: Vec<Value> = result
                .pointer("/hits/hits")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let full = hits.len() == 1000;
            after = hits.last().and_then(|hit| hit.get("sort").cloned());
            for hit in hits {
                if written >= EXPORT_LIMIT {
                    truncated = true;
                    break;
                }
                written += 1;
                let source = &hit["_source"];
                if json_lines {
                    lines.push_str(&source.to_string());
                    lines.push('\n');
                } else {
                    let cell = |key: &str| match &source[key] {
                        Value::Null => String::new(),
                        Value::Array(items) => items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(";"),
                        Value::String(text) => text.clone(),
                        other => other.to_string(),
                    };
                    writer
                        .write_record(EXPORT_COLUMNS.iter().map(|key| cell(key)))
                        .map_err(|_| Error::unavailable())?;
                }
            }
            if truncated || !full {
                break;
            }
        }
        let body = if json_lines {
            lines
        } else {
            String::from_utf8(writer.into_inner().map_err(|_| Error::unavailable())?)
                .map_err(|_| Error::unavailable())?
        };
        let mut event = crate::audit::AuditEvent::user("data_access", "domain_scope.export", "success", &user)
            .resource("domain_scope", id.to_string());
        event.metadata = json!({"rows": written, "truncated": truncated, "format": if json_lines { "json" } else { "csv" },
                                "scope_owner": row.get::<_, i32>("owner_id")});
        crate::audit::write_standalone(&pool, &AuditContext::from_request(&req), &event).await;
        Ok((body, if json_lines { "application/x-ndjson" } else { "text/csv; charset=utf-8" }, truncated))
    }
    .await;
    match outcome {
        Ok((body, content_type, truncated)) => HttpResponse::Ok()
            .content_type(content_type)
            .insert_header((
                "Content-Disposition",
                format!(
                    "attachment; filename=\"domain-assets-{id}.{}\"",
                    if content_type.starts_with("text/csv") {
                        "csv"
                    } else {
                        "ndjson"
                    }
                ),
            ))
            .insert_header(("X-Export-Truncated", truncated.to_string()))
            .body(body),
        Err(error) => respond::<Value>(Err(error)),
    }
}

#[derive(Deserialize)]
struct UploadQuery {
    name: String,
}

async fn wordlists(pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    respond(
        async {
            let rows = pool
                .get()
                .await?
                .query(
                    "SELECT w.id, w.name, w.line_count, w.size_bytes, w.created_at, w.uploaded_by,
                            u.username AS uploader,
                            EXISTS(SELECT 1 FROM domain_scope s WHERE s.deleted_at IS NULL
                                   AND s.config #>> '{active,wordlist_id}' = w.id::TEXT) AS in_use
                     FROM discovery_wordlist w LEFT JOIN users u ON u.id = w.uploaded_by
                     ORDER BY w.created_at DESC",
                    &[],
                )
                .await?;
            let builtin = super::enumeration::builtin_words();
            let mut items = vec![json!({
                "id": null, "name": "内置精简字典", "builtin": true, "line_count": builtin.len(),
            })];
            items.extend(rows.iter().map(|row| {
                json!({
                    "id": row.get::<_, Uuid>("id"), "name": row.get::<_, String>("name"),
                    "builtin": false, "line_count": row.get::<_, i32>("line_count"),
                    "size_bytes": row.get::<_, i64>("size_bytes"),
                    "uploader": row.get::<_, Option<String>>("uploader"),
                    "uploaded_by": row.get::<_, Option<i32>>("uploaded_by"),
                    "in_use": row.get::<_, bool>("in_use"),
                    "created_at": row.get::<_, chrono::DateTime<chrono::Utc>>("created_at"),
                })
            }));
            Ok(json!({"items": items}))
        }
        .await,
    )
}

async fn upload_wordlist(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    query: web::Query<UploadQuery>,
    body: web::Bytes,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            if !viewer.can_manage {
                return Err(Error::forbidden());
            }
            let name = query.name.trim().to_owned();
            if name.is_empty() || name.chars().count() > 128 {
                return Err(Error::bad("invalid_wordlist_name"));
            }
            let words = super::enumeration::parse_wordlist(&body).map_err(Error::invalid)?;
            // Normalised content: the hash identifies the list, not its formatting.
            let content = words.join("\n") + "\n";
            let sha256 = {
                use sha2::{Digest, Sha256};
                hex::encode(Sha256::digest(content.as_bytes()))
            };
            let mut client = pool.get().await?;
            let tx = client.transaction().await?;
            super::store::ensure_scan_authorized_for(&tx, viewer.user_id).await?;
            if let Some(row) = tx
                .query_opt("SELECT id FROM discovery_wordlist WHERE sha256=$1", &[&sha256])
                .await?
            {
                return Err(Error {
                    status: StatusCode::CONFLICT,
                    code: "wordlist_exists",
                    message: Some(row.get::<_, Uuid>(0).to_string()),
                });
            }
            let id = Uuid::now_v7();
            tx.execute(
                "INSERT INTO discovery_wordlist (id,name,sha256,line_count,size_bytes,content,uploaded_by)
                 VALUES ($1,$2,$3,$4,$5,$6,$7)",
                &[&id, &name, &sha256, &(words.len() as i32), &(content.len() as i64),
                  &content.as_bytes(), &viewer.user_id],
            )
            .await?;
            let mut event = crate::audit::AuditEvent::user("configuration", "discovery_wordlist.upload", "success", &user)
                .resource("discovery_wordlist", id.to_string());
            event.metadata = json!({"name": name, "lines": words.len()});
            crate::audit::write(&tx, &AuditContext::from_request(&req), &event).await?;
            tx.commit().await?;
            Ok(json!({"id": id, "name": name, "line_count": words.len()}))
        }
        .await,
    )
}

async fn delete_wordlist(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
) -> HttpResponse {
    if user.role != crate::access::ADMIN {
        return respond::<Value>(Err(Error::forbidden()));
    }
    let viewer = Viewer::from_request(&req, &user);
    respond(
        async {
            let mut client = pool.get().await?;
            let tx = client.transaction().await?;
            let row = tx
                .query_opt(
                    "SELECT uploaded_by, name FROM discovery_wordlist WHERE id=$1 FOR UPDATE",
                    &[&*id],
                )
                .await?
                .ok_or(Error::status(StatusCode::NOT_FOUND, "wordlist_not_found"))?;
            if !(viewer.admin || row.get::<_, Option<i32>>("uploaded_by") == Some(viewer.user_id)) {
                return Err(Error::forbidden());
            }
            let in_use: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM domain_scope WHERE deleted_at IS NULL
                                   AND config #>> '{active,wordlist_id}' = $1::UUID::TEXT)",
                    &[&*id],
                )
                .await?
                .get(0);
            if in_use {
                return Err(Error::status(StatusCode::CONFLICT, "wordlist_in_use"));
            }
            tx.execute("DELETE FROM discovery_wordlist WHERE id=$1", &[&*id])
                .await?;
            let mut event = crate::audit::AuditEvent::user(
                "configuration",
                "discovery_wordlist.delete",
                "success",
                &user,
            )
            .resource("discovery_wordlist", id.to_string());
            event.metadata = json!({"name": row.get::<_, String>("name")});
            crate::audit::write(&tx, &AuditContext::from_request(&req), &event).await?;
            tx.commit().await?;
            Ok(json!({"deleted": true}))
        }
        .await,
    )
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/api/domain-scopes", web::get().to(list))
        .route("/api/domain-scopes", web::post().to(create))
        .route("/api/domain-assets/search", web::get().to(search))
        .route("/api/domain-scopes/{id}", web::get().to(detail))
        .route("/api/domain-scopes/{id}", web::put().to(update))
        .route("/api/domain-scopes/{id}", web::delete().to(delete))
        .route("/api/domain-scopes/{id}/runs", web::get().to(runs))
        .route("/api/domain-scopes/{id}/runs", web::post().to(run))
        .route("/api/domain-scopes/{id}/overview", web::get().to(overview))
        .route(
            "/api/domain-scopes/{id}/assets/import",
            web::post().to(import),
        )
        .route(
            "/api/domain-scopes/{id}/assets/resolve",
            web::post().to(resolve),
        )
        .route("/api/discovery-wordlists", web::get().to(wordlists))
        .service(
            web::resource("/api/discovery-wordlists")
                .app_data(web::PayloadConfig::new(
                    super::enumeration::MAX_WORDLIST_BYTES,
                ))
                .route(web::post().to(upload_wordlist)),
        )
        .route(
            "/api/discovery-wordlists/{id}",
            web::delete().to(delete_wordlist),
        )
        .route("/api/domain-scopes/{id}/diff", web::get().to(diff))
        .route("/api/domain-scopes/{id}/export", web::get().to(export))
        .route(
            "/api/domain-scopes/{id}/related-roots",
            web::get().to(related_roots),
        )
        .route(
            "/api/domain-scopes/{id}/related-roots/{root}",
            web::post().to(related_root_action),
        )
        .route(
            "/api/domain-scopes/{id}/assets/{domain}",
            web::get().to(asset_detail),
        );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_bounds_limit_and_offset() {
        assert_eq!(
            PageQuery {
                page: None,
                page_size: None
            }
            .bounds(),
            (20, 0)
        );
        assert_eq!(
            PageQuery {
                page: Some(3),
                page_size: Some(20)
            }
            .bounds(),
            (20, 40)
        );
        assert_eq!(
            PageQuery {
                page: Some(0),
                page_size: Some(1000)
            }
            .bounds(),
            (200, 0)
        );
    }

    #[test]
    fn since_accepts_relative_and_absolute_times_within_90_days() {
        let now = chrono::Utc::now();
        let near = |value: &str, hours: i64| {
            let since = parse_since(Some(value)).unwrap();
            (now - since - chrono::Duration::hours(hours))
                .num_seconds()
                .abs()
                < 5
        };
        assert!(near("", 24) && near("12h", 12) && near("7d", 168) && near("2w", 336));
        let stamp = (now - chrono::Duration::days(3)).to_rfc3339();
        assert!(parse_since(Some(&stamp)).is_ok());
        for bad in ["91d", "0x", "tomorrow", "-5h", "99999h"] {
            assert!(parse_since(Some(bad)).is_err(), "{bad}");
        }
        let future = (now + chrono::Duration::hours(2)).to_rfc3339();
        assert!(parse_since(Some(&future)).is_err());
    }
}
