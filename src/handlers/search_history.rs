use actix_web::{HttpRequest, HttpResponse, Responder, get, web};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_postgres::types::ToSql;
use tracing::{error, warn};

use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write_standalone};
use crate::client_device::{ClientDevice, parse_from_request, parse_from_user_agent};
use crate::client_ip::display_ip;

const DEFAULT_PAGE_SIZE: u32 = 10;
const MAX_PAGE_SIZE: u32 = 100;
const MAX_STORED_QUERY_CHARS: usize = 2000;
const MAX_FILTER_QUERY_CHARS: usize = 200;

const ALLOWED_SEARCH_TYPES: &[&str] = &[
    "advanced",
    "domain_endpoint",
    "statistics",
    "domains",
    "ip",
    "network",
    "port",
    "service",
    "banner",
];

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SearchTimingDetails {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub took_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub es_took_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub es_wall_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_took_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intel_took_ms: Option<i64>,
}

impl SearchTimingDetails {
    fn is_empty(&self) -> bool {
        self.took_ms.is_none()
            && self.es_took_ms.is_none()
            && self.es_wall_ms.is_none()
            && self.dns_took_ms.is_none()
            && self.intel_took_ms.is_none()
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchHistoryQuery {
    page: Option<u32>,
    page_size: Option<u32>,
    search_type: Option<String>,
    query: Option<String>,
}

struct NormalizedSearchHistoryQuery {
    page: u32,
    page_size: u32,
    search_type: Option<String>,
    keyword: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchHistoryItem {
    id: i64,
    query: String,
    search_type: String,
    result_count: Option<i64>,
    took_ms: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timing_details: Option<SearchTimingDetails>,
    device: ClientDevice,
    user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SearchHistoryPagination {
    page: u32,
    page_size: u32,
    total: i64,
    total_pages: u32,
}

fn normalize_query(
    query: &SearchHistoryQuery,
) -> Result<NormalizedSearchHistoryQuery, &'static str> {
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query
        .page_size
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE);
    let search_type = match query
        .search_type
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None => None,
        Some(value) if ALLOWED_SEARCH_TYPES.contains(&value) => Some(value.to_owned()),
        Some(_) => return Err("搜索类型筛选条件不正确"),
    };
    let keyword = query
        .query
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| value.chars().take(MAX_FILTER_QUERY_CHARS).collect());
    Ok(NormalizedSearchHistoryQuery {
        page,
        page_size,
        search_type,
        keyword,
    })
}

fn search_history_filter<'a>(
    user_id: &'a i32,
    search_type: &'a Option<String>,
    keyword: &'a Option<String>,
) -> (String, Vec<&'a (dyn ToSql + Sync)>) {
    let mut conditions = vec!["user_id = $1".to_owned()];
    let mut params: Vec<&(dyn ToSql + Sync)> = vec![user_id];
    if let Some(value) = search_type.as_ref() {
        params.push(value);
        conditions.push(format!("search_type = ${}", params.len()));
    }
    if let Some(value) = keyword.as_ref() {
        params.push(value);
        conditions.push(format!("query ILIKE '%' || ${} || '%'", params.len()));
    }
    (conditions.join(" AND "), params)
}

fn log_search_history_error(
    event: &'static str,
    operation: &'static str,
    error_value: &(dyn std::error::Error + 'static),
    actor_id: i32,
    target_id: i32,
    page: Option<u32>,
) {
    let diagnostics = crate::logs::write::error_diagnostics(error_value);
    error!(
        event,
        operation,
        error_kind = "database",
        error_code = event,
        error_message = %diagnostics.error_message,
        error_chain = %diagnostics.error_chain,
        root_cause = %diagnostics.root_cause,
        error_truncated = diagnostics.error_truncated,
        retryable = false,
        outcome = "request_failed",
        actor_id,
        target_id,
        page,
    );
}

/// Record a completed user search into `user_search_history`.
/// Errors are logged and never fail the search response.
pub(crate) async fn record_search_history(
    req: &HttpRequest,
    pool: &Pool,
    user_id: i32,
    search_type: &str,
    query: &str,
    result_count: Option<i64>,
    timing: SearchTimingDetails,
) {
    let trimmed = query.trim();
    if trimmed.is_empty() || user_id <= 0 {
        return;
    }
    let stored_query: String = trimmed.chars().take(MAX_STORED_QUERY_CHARS).collect();
    let normalized_type = if ALLOWED_SEARCH_TYPES.contains(&search_type) {
        search_type
    } else {
        "advanced"
    };
    let took_ms = timing
        .took_ms
        .and_then(|value| i32::try_from(value.max(0)).ok());
    let timing_json = (!timing.is_empty())
        .then(|| serde_json::to_value(&timing).ok())
        .flatten();
    let context = AuditContext::from_request(req);
    let request_id = context.request_id.to_string();
    let device_json = serde_json::to_value(parse_from_request(req)).ok();
    let client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            warn!(
                event = "SearchHistoryRecordPoolError",
                user_id,
                search_type = normalized_type,
                error = %error_value,
                "无法获取数据库连接以记录搜索历史"
            );
            return;
        }
    };
    if let Err(error_value) = client
        .execute(
            "INSERT INTO user_search_history \
             (user_id, query, search_type, result_count, took_ms, source_ip, request_id, user_agent, client_device, timing_details) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);",
            &[
                &user_id,
                &stored_query,
                &normalized_type,
                &result_count,
                &took_ms,
                &context.source_ip,
                &request_id,
                &context.user_agent,
                &device_json,
                &timing_json,
            ],
        )
        .await
    {
        warn!(
            event = "SearchHistoryRecordInsertError",
            user_id,
            search_type = normalized_type,
            error = %error_value,
            "记录搜索历史失败"
        );
    }
}

async fn list_search_history(
    req: &HttpRequest,
    pool: &Pool,
    actor: &UserBaseI,
    target_id: i32,
    query: &SearchHistoryQuery,
    audit_admin_read: bool,
) -> HttpResponse {
    let NormalizedSearchHistoryQuery {
        page,
        page_size,
        search_type,
        keyword,
    } = match normalize_query(query) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let client = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => {
            log_search_history_error(
                "SearchHistoryPoolError",
                "acquire_search_history_connection",
                &error_value,
                actor.id,
                target_id,
                Some(page),
            );
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "搜索历史服务暂时不可用"}));
        }
    };
    let (filter_sql, filter_params) = search_history_filter(&target_id, &search_type, &keyword);
    let total = match client
        .query_one(
            &format!("SELECT COUNT(*) AS total FROM user_search_history WHERE {filter_sql};"),
            &filter_params,
        )
        .await
    {
        Ok(row) => row.get::<_, i64>("total"),
        Err(error_value) => {
            log_search_history_error(
                "SearchHistoryCountError",
                "count_search_history",
                &error_value,
                actor.id,
                target_id,
                Some(page),
            );
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "搜索历史服务暂时不可用"}));
        }
    };
    let limit = i64::from(page_size);
    let offset = i64::from((page - 1) * page_size);
    let list_sql = format!(
        "SELECT id, query, search_type, result_count, took_ms, timing_details, \
         source_ip, request_id, user_agent, client_device, created_at \
         FROM user_search_history WHERE {filter_sql} \
         ORDER BY created_at DESC, id DESC \
         LIMIT ${} OFFSET ${};",
        filter_params.len() + 1,
        filter_params.len() + 2,
    );
    let mut list_params = filter_params;
    list_params.push(&limit);
    list_params.push(&offset);
    let rows = match client.query(&list_sql, &list_params).await {
        Ok(value) => value,
        Err(error_value) => {
            log_search_history_error(
                "SearchHistoryQueryError",
                "list_search_history",
                &error_value,
                actor.id,
                target_id,
                Some(page),
            );
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "搜索历史服务暂时不可用"}));
        }
    };
    let include_admin_fields = actor.role == crate::access::ADMIN;
    let records = rows
        .into_iter()
        .map(|row| {
            let user_agent: Option<String> = row.get("user_agent");
            let stored_device: Option<serde_json::Value> = row.get("client_device");
            let device = stored_device
                .and_then(|value| serde_json::from_value::<ClientDevice>(value).ok())
                .unwrap_or_else(|| parse_from_user_agent(user_agent.as_deref()));
            let timing_details = row
                .get::<_, Option<serde_json::Value>>("timing_details")
                .and_then(|value| serde_json::from_value::<SearchTimingDetails>(value).ok());
            SearchHistoryItem {
                id: row.get("id"),
                query: row.get("query"),
                search_type: row.get("search_type"),
                result_count: row.get("result_count"),
                took_ms: row.get("took_ms"),
                timing_details,
                device,
                user_agent,
                source_ip: include_admin_fields
                    .then(|| display_ip(row.get("source_ip")))
                    .flatten(),
                request_id: include_admin_fields
                    .then(|| row.get::<_, Option<String>>("request_id"))
                    .flatten(),
                created_at: row.get("created_at"),
            }
        })
        .collect::<Vec<_>>();
    let total_pages = if total == 0 {
        1
    } else {
        (total as u64).div_ceil(u64::from(page_size)) as u32
    };

    if audit_admin_read {
        let mut audit_event =
            AuditEvent::user("audit", "user.search_history.query", "success", actor)
                .resource("user", target_id.to_string());
        audit_event.response_status = Some(200);
        audit_event.metadata = json!({"result_count": records.len()});
        write_standalone(pool, &AuditContext::from_request(req), &audit_event).await;
    }

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": records,
        "pagination": SearchHistoryPagination { page, page_size, total, total_pages }
    }))
}

#[get("/api/user/search-history")]
pub async fn self_search_history(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    query: web::Query<SearchHistoryQuery>,
) -> impl Responder {
    list_search_history(&req, pool.get_ref(), &user, user.id, &query, false).await
}

#[get("/api/admin/users/{user_id}/search-history")]
pub async fn admin_search_history(
    req: HttpRequest,
    path: web::Path<i32>,
    pool: web::Data<Pool>,
    user: UserBaseI,
    query: web::Query<SearchHistoryQuery>,
) -> impl Responder {
    if user.role != 1 {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看用户搜索历史"}));
    }
    let target_id = path.into_inner();
    let client = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => {
            log_search_history_error(
                "AdminSearchHistoryPoolError",
                "acquire_admin_search_history_connection",
                &error_value,
                user.id,
                target_id,
                None,
            );
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "搜索历史服务暂时不可用"}));
        }
    };
    let exists = match client
        .query_opt(
            "SELECT id FROM users WHERE id = $1 AND role IN (1, 2, 3, 4);",
            &[&target_id],
        )
        .await
    {
        Ok(row) => row.is_some(),
        Err(error_value) => {
            log_search_history_error(
                "AdminSearchHistoryUserLookupError",
                "lookup_search_history_user",
                &error_value,
                user.id,
                target_id,
                None,
            );
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "搜索历史服务暂时不可用"}));
        }
    };
    if !exists {
        return HttpResponse::NotFound().json(json!({"success": false, "message": "用户不存在"}));
    }
    list_search_history(&req, pool.get_ref(), &user, target_id, &query, true).await
}

#[cfg(test)]
mod tests {
    use super::{SearchHistoryQuery, normalize_query, search_history_filter};

    #[test]
    fn normalize_query_applies_defaults_and_clamps_page_size() {
        let query = SearchHistoryQuery {
            page: Some(0),
            page_size: Some(500),
            search_type: Some("  advanced ".to_owned()),
            query: Some("  port = 443  ".to_owned()),
        };
        let normalized = normalize_query(&query).unwrap();
        assert_eq!(normalized.page, 1);
        assert_eq!(normalized.page_size, 100);
        assert_eq!(normalized.search_type.as_deref(), Some("advanced"));
        assert_eq!(normalized.keyword.as_deref(), Some("port = 443"));
    }

    #[test]
    fn normalize_query_rejects_unknown_search_type() {
        let query = SearchHistoryQuery {
            page: None,
            page_size: None,
            search_type: Some("unknown".to_owned()),
            query: None,
        };
        assert!(normalize_query(&query).is_err());
    }

    #[test]
    fn search_history_filter_builds_parameterized_clauses() {
        let user_id = 42;
        let search_type = Some("statistics".to_owned());
        let keyword = Some("nginx".to_owned());
        let (sql, params) = search_history_filter(&user_id, &search_type, &keyword);
        assert_eq!(
            sql,
            "user_id = $1 AND search_type = $2 AND query ILIKE '%' || $3 || '%'"
        );
        assert_eq!(params.len(), 3);
    }
}
