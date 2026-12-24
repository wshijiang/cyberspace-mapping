use std::net::IpAddr;

use actix_web::{HttpRequest, HttpResponse, Responder, delete, get, patch, post, web};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write as write_audit, write_standalone};
use crate::logs::write::error_logs_error;

use super::matcher::{
    AutoTagTarget, MatchKind, RuleOptions, invalidate_cache, parse_asn_str, parse_options,
    validate_and_normalize_values,
};
use super::storage::load_policy_from_pool;

#[derive(Serialize)]
struct TagRuleResponse {
    id: i64,
    name: String,
    description: Option<String>,
    enabled: bool,
    priority: i32,
    match_kind: String,
    match_values: Vec<String>,
    options: RuleOptions,
    tag_id: i64,
    tag_name: String,
    tag_kind: String,
    category_name: String,
    ttl_months: i32,
    revision: i64,
    created_at: chrono::DateTime<chrono::Utc>,
    updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Deserialize)]
pub(crate) struct CreateTagRuleRequest {
    name: String,
    description: Option<String>,
    enabled: Option<bool>,
    priority: Option<i32>,
    match_kind: String,
    match_values: Vec<String>,
    options: Option<Value>,
    tag_id: i64,
    ttl_months: Option<i32>,
}

#[derive(Deserialize)]
pub(crate) struct UpdateTagRuleRequest {
    name: String,
    description: Option<String>,
    enabled: bool,
    priority: i32,
    match_kind: String,
    match_values: Vec<String>,
    options: Option<Value>,
    tag_id: i64,
    ttl_months: i32,
}

#[derive(Deserialize)]
pub(crate) struct PreviewTagRuleRequest {
    ip: String,
    asn: Option<String>,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    is_cdn: bool,
}

fn rule_from_row(row: &tokio_postgres::Row) -> TagRuleResponse {
    let raw_values: Value = row.get("match_values");
    let match_values = serde_json::from_value::<Vec<String>>(raw_values).unwrap_or_default();
    let options = parse_options(row.try_get::<_, Value>("options").ok());
    TagRuleResponse {
        id: row.get("id"),
        name: row.get("name"),
        description: row.get("description"),
        enabled: row.get("enabled"),
        priority: row.get("priority"),
        match_kind: row.get("match_kind"),
        match_values,
        options,
        tag_id: row.get("tag_id"),
        tag_name: row.get("tag_name"),
        tag_kind: row.get("tag_kind"),
        category_name: row.get("category_name"),
        ttl_months: row.get("ttl_months"),
        revision: row.get("revision"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn validate_rule_fields(
    name: &str,
    description: Option<&str>,
    priority: i32,
    match_kind: &str,
    match_values: &[String],
    ttl_months: i32,
) -> Result<(String, Option<String>, MatchKind, Vec<String>), String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err("策略名称长度必须在 1 到 64 个字符之间".to_owned());
    }
    let description = description
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if let Some(ref desc) = description
        && desc.chars().count() > 256
    {
        return Err("策略描述不能超过 256 个字符".to_owned());
    }
    if !(-10_000..=10_000).contains(&priority) {
        return Err("优先级必须在 -10000 到 10000 之间".to_owned());
    }
    if !(0..=120).contains(&ttl_months) {
        return Err("过期月数必须在 0 到 120 之间（0 表示永不过期）".to_owned());
    }
    let kind = MatchKind::parse(match_kind).map_err(str::to_owned)?;
    let normalized = validate_and_normalize_values(&kind, match_values)?;
    Ok((name.to_owned(), description, kind, normalized))
}

async fn deny_non_admin(
    req: &HttpRequest,
    pool: &Pool,
    user: &UserBaseI,
    action: &str,
) -> Option<HttpResponse> {
    if user.role == 1 {
        return None;
    }
    let mut event = AuditEvent::user("authorization", action, "denied", user);
    event.response_status = Some(403);
    event.reason_code = Some("insufficient_role".to_owned());
    write_standalone(pool, &AuditContext::from_request(req), &event).await;
    Some(HttpResponse::Forbidden().json(json!({
        "success": false,
        "message": "仅管理员可以管理自动标签策略"
    })))
}

fn database_error(
    req: &HttpRequest,
    event: &str,
    error_value: &(dyn std::error::Error + 'static),
) -> HttpResponse {
    error_logs_error(req, event, "auto_tag_database_operation", error_value);
    HttpResponse::InternalServerError()
        .json(json!({"success": false, "message": "自动标签策略服务暂时不可用"}))
}

#[get("/api/tag-rules")]
pub(crate) async fn list_tag_rules(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
) -> impl Responder {
    if let Some(response) = deny_non_admin(&req, pool.get_ref(), &user, "asset.tag_rule.list").await
    {
        return response;
    }
    let connection = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "ListTagRulesPoolError", &error_value),
    };
    let rows = match connection
        .query(
            "SELECT r.id, r.name, r.description, r.enabled, r.priority, r.match_kind, \
                    r.match_values, r.options, r.tag_id, t.name AS tag_name, t.kind AS tag_kind, \
                    c.name AS category_name, r.ttl_months, r.revision, r.created_at, r.updated_at \
             FROM asset_tag_rule r \
             JOIN asset_tag t ON t.id = r.tag_id \
             JOIN asset_tag_category c ON c.id = t.category_id \
             ORDER BY r.priority ASC, r.id ASC;",
            &[],
        )
        .await
    {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "ListTagRulesQueryError", &error_value),
    };
    let rules = rows.iter().map(rule_from_row).collect::<Vec<_>>();
    HttpResponse::Ok().json(json!({"success": true, "data": rules}))
}

#[post("/api/tag-rules")]
pub(crate) async fn create_tag_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    payload: web::Json<CreateTagRuleRequest>,
) -> impl Responder {
    if let Some(response) =
        deny_non_admin(&req, pool.get_ref(), &user, "asset.tag_rule.create").await
    {
        return response;
    }
    let enabled = payload.enabled.unwrap_or(true);
    let priority = payload.priority.unwrap_or(100);
    let ttl_months = payload.ttl_months.unwrap_or(6);
    let (name, description, kind, values) = match validate_rule_fields(
        &payload.name,
        payload.description.as_deref(),
        priority,
        &payload.match_kind,
        &payload.match_values,
        ttl_months,
    ) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let options = parse_options(payload.options.clone());
    let options_json = json!(options);
    let values_json = json!(values);

    let mut connection = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "CreateTagRulePoolError", &error_value),
    };
    let transaction = match connection.transaction().await {
        Ok(value) => value,
        Err(error_value) => {
            return database_error(&req, "CreateTagRuleTransactionError", &error_value);
        }
    };

    let tag_exists: bool = match transaction
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM asset_tag t JOIN asset_tag_category c ON c.id = t.category_id \
             WHERE t.id = $1 AND t.is_active AND c.is_active);",
            &[&payload.tag_id],
        )
        .await
    {
        Ok(row) => row.get(0),
        Err(error_value) => return database_error(&req, "CreateTagRuleTagCheckError", &error_value),
    };
    if !tag_exists {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "目标标签不存在或已停用"}));
    }

    let inserted_id: i64 = match transaction
        .query_one(
            "INSERT INTO asset_tag_rule \
                (name, description, enabled, priority, match_kind, match_values, options, tag_id, ttl_months, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             RETURNING id;",
            &[
                &name,
                &description,
                &enabled,
                &priority,
                &kind.as_str(),
                &values_json,
                &options_json,
                &payload.tag_id,
                &ttl_months,
                &user.id,
            ],
        )
        .await
    {
        Ok(row) => row.get(0),
        Err(error_value) => return database_error(&req, "CreateTagRuleInsertError", &error_value),
    };

    let row = match transaction
        .query_one(
            "SELECT r.id, r.name, r.description, r.enabled, r.priority, r.match_kind, \
                    r.match_values, r.options, r.tag_id, t.name AS tag_name, t.kind AS tag_kind, \
                    c.name AS category_name, r.ttl_months, r.revision, r.created_at, r.updated_at \
             FROM asset_tag_rule r \
             JOIN asset_tag t ON t.id = r.tag_id \
             JOIN asset_tag_category c ON c.id = t.category_id \
             WHERE r.id = $1;",
            &[&inserted_id],
        )
        .await
    {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "CreateTagRuleSelectError", &error_value),
    };

    let mut event = AuditEvent::user("configuration", "asset.tag_rule.create", "success", &user)
        .resource("asset_tag_rule", &inserted_id.to_string());
    event.changes = Some(json!({
        "name": name,
        "match_kind": kind.as_str(),
        "count": values.len(),
        "tag_id": payload.tag_id,
        "ttl_months": ttl_months,
        "enabled": enabled,
    }));
    if let Err(error_value) =
        write_audit(&transaction, &AuditContext::from_request(&req), &event).await
    {
        return database_error(&req, "CreateTagRuleAuditError", &error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return database_error(&req, "CreateTagRuleCommitError", &error_value);
    }
    invalidate_cache();
    HttpResponse::Created().json(json!({"success": true, "data": rule_from_row(&row)}))
}

#[patch("/api/tag-rules/{rule_id}")]
pub(crate) async fn update_tag_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    rule_id: web::Path<i64>,
    payload: web::Json<UpdateTagRuleRequest>,
) -> impl Responder {
    if let Some(response) =
        deny_non_admin(&req, pool.get_ref(), &user, "asset.tag_rule.update").await
    {
        return response;
    }
    let rule_id = rule_id.into_inner();
    let (name, description, kind, values) = match validate_rule_fields(
        &payload.name,
        payload.description.as_deref(),
        payload.priority,
        &payload.match_kind,
        &payload.match_values,
        payload.ttl_months,
    ) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let options = parse_options(payload.options.clone());
    let options_json = json!(options);
    let values_json = json!(values);

    let mut connection = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "UpdateTagRulePoolError", &error_value),
    };
    let transaction = match connection.transaction().await {
        Ok(value) => value,
        Err(error_value) => {
            return database_error(&req, "UpdateTagRuleTransactionError", &error_value);
        }
    };

    let tag_exists: bool = match transaction
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM asset_tag t JOIN asset_tag_category c ON c.id = t.category_id \
             WHERE t.id = $1 AND t.is_active AND c.is_active);",
            &[&payload.tag_id],
        )
        .await
    {
        Ok(row) => row.get(0),
        Err(error_value) => return database_error(&req, "UpdateTagRuleTagCheckError", &error_value),
    };
    if !tag_exists {
        return HttpResponse::BadRequest()
            .json(json!({"success": false, "message": "目标标签不存在或已停用"}));
    }

    let updated = match transaction
        .execute(
            "UPDATE asset_tag_rule \
             SET name = $2, description = $3, enabled = $4, priority = $5, match_kind = $6, \
                 match_values = $7, options = $8, tag_id = $9, ttl_months = $10, \
                 revision = revision + 1, updated_at = NOW() \
             WHERE id = $1;",
            &[
                &rule_id,
                &name,
                &description,
                &payload.enabled,
                &payload.priority,
                &kind.as_str(),
                &values_json,
                &options_json,
                &payload.tag_id,
                &payload.ttl_months,
            ],
        )
        .await
    {
        Ok(count) => count,
        Err(error_value) => return database_error(&req, "UpdateTagRuleUpdateError", &error_value),
    };
    if updated == 0 {
        return HttpResponse::NotFound()
            .json(json!({"success": false, "message": "自动标签策略不存在"}));
    }

    let row = match transaction
        .query_one(
            "SELECT r.id, r.name, r.description, r.enabled, r.priority, r.match_kind, \
                    r.match_values, r.options, r.tag_id, t.name AS tag_name, t.kind AS tag_kind, \
                    c.name AS category_name, r.ttl_months, r.revision, r.created_at, r.updated_at \
             FROM asset_tag_rule r \
             JOIN asset_tag t ON t.id = r.tag_id \
             JOIN asset_tag_category c ON c.id = t.category_id \
             WHERE r.id = $1;",
            &[&rule_id],
        )
        .await
    {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "UpdateTagRuleSelectError", &error_value),
    };

    let mut event = AuditEvent::user("configuration", "asset.tag_rule.update", "success", &user)
        .resource("asset_tag_rule", &rule_id.to_string());
    event.changes = Some(json!({
        "name": name,
        "match_kind": kind.as_str(),
        "count": values.len(),
        "tag_id": payload.tag_id,
        "ttl_months": payload.ttl_months,
        "enabled": payload.enabled,
    }));
    if let Err(error_value) =
        write_audit(&transaction, &AuditContext::from_request(&req), &event).await
    {
        return database_error(&req, "UpdateTagRuleAuditError", &error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return database_error(&req, "UpdateTagRuleCommitError", &error_value);
    }
    invalidate_cache();
    HttpResponse::Ok().json(json!({"success": true, "data": rule_from_row(&row)}))
}

#[delete("/api/tag-rules/{rule_id}")]
pub(crate) async fn delete_tag_rule(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    rule_id: web::Path<i64>,
) -> impl Responder {
    if let Some(response) =
        deny_non_admin(&req, pool.get_ref(), &user, "asset.tag_rule.delete").await
    {
        return response;
    }
    let rule_id = rule_id.into_inner();
    let mut connection = match pool.get().await {
        Ok(value) => value,
        Err(error_value) => return database_error(&req, "DeleteTagRulePoolError", &error_value),
    };
    let transaction = match connection.transaction().await {
        Ok(value) => value,
        Err(error_value) => {
            return database_error(&req, "DeleteTagRuleTransactionError", &error_value);
        }
    };
    let deleted = match transaction
        .execute("DELETE FROM asset_tag_rule WHERE id = $1;", &[&rule_id])
        .await
    {
        Ok(count) => count,
        Err(error_value) => return database_error(&req, "DeleteTagRuleDeleteError", &error_value),
    };
    if deleted == 0 {
        return HttpResponse::NotFound()
            .json(json!({"success": false, "message": "自动标签策略不存在"}));
    }
    let event = AuditEvent::user("configuration", "asset.tag_rule.delete", "success", &user)
        .resource("asset_tag_rule", &rule_id.to_string());
    if let Err(error_value) =
        write_audit(&transaction, &AuditContext::from_request(&req), &event).await
    {
        return database_error(&req, "DeleteTagRuleAuditError", &error_value);
    }
    if let Err(error_value) = transaction.commit().await {
        return database_error(&req, "DeleteTagRuleCommitError", &error_value);
    }
    invalidate_cache();
    HttpResponse::Ok().json(json!({"success": true}))
}

#[post("/api/tag-rules/preview")]
pub(crate) async fn preview_tag_rules(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    payload: web::Json<PreviewTagRuleRequest>,
) -> impl Responder {
    if let Some(response) =
        deny_non_admin(&req, pool.get_ref(), &user, "asset.tag_rule.preview").await
    {
        return response;
    }
    let ip: IpAddr = match payload.ip.trim().parse() {
        Ok(value) => value,
        Err(_) => {
            return HttpResponse::BadRequest()
                .json(json!({"success": false, "message": "请输入有效的 IPv4 或 IPv6 地址"}));
        }
    };
    let asn = match payload
        .asn
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match parse_asn_str(raw) {
            Some(num) => Some(num),
            None => {
                return HttpResponse::BadRequest().json(
                    json!({"success": false, "message": "ASN 格式无效（示例：AS4134 或 4134）"}),
                );
            }
        },
        None => None,
    };
    let policy = match load_policy_from_pool(pool.get_ref()).await {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": message}));
        }
    };
    let target = AutoTagTarget {
        ip,
        asn,
        domains: payload.domains.clone(),
        is_cdn: payload.is_cdn,
    };
    let matches = policy.evaluate(&target);
    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "ip": ip.to_string(),
            "asn": asn.map(|n| format!("AS{n}")),
            "matches": matches,
        }
    }))
}
