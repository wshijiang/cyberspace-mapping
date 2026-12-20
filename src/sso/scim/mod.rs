//! Optional SCIM v2 provisioning, profile sync, and non-admin access sync endpoints.
mod access;
pub(crate) mod config;
mod filter;
mod groups;
mod patch;

use std::collections::HashMap;

use actix_web::{
    HttpRequest, HttpResponse,
    http::{StatusCode, header},
    web,
};
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool, Transaction};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::Row;
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;

use super::{lifecycle, provider::Identity, registration, valid_text};
use crate::access::{ADMIN, Policy, apply_scim_access};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::client_ip::request_ip;
use crate::login_allowlist::login_ip_is_allowed;
use crate::open_api::Result as AppResult;
use crate::request_log::set_reason;
use patch::FieldChange;

pub(crate) const BASE_PATH: &str = "/api/scim/v2";
const SCIM_CONTENT_TYPE: &str = "application/scim+json; charset=utf-8";
const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
const LIST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";
const SERVICE_PROVIDER_CONFIG_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
const RESOURCE_TYPE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
const SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
const MAX_BODY_BYTES: usize = 64 * 1024;
const DEFAULT_PAGE_SIZE: i64 = 100;
const MAX_PAGE_SIZE: i64 = 200;

pub(crate) fn is_request(path: &str) -> bool {
    path == BASE_PATH || path.starts_with("/api/scim/v2/")
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope(BASE_PATH)
            .app_data(web::PayloadConfig::new(MAX_BODY_BYTES))
            .route(
                "/ServiceProviderConfig",
                web::get().to(service_provider_config),
            )
            .route("/ResourceTypes", web::get().to(resource_types))
            .route("/ResourceTypes/{id}", web::get().to(resource_type))
            .route("/Schemas", web::get().to(schemas))
            .route("/Schemas/{id}", web::get().to(schema))
            .route("/Users", web::get().to(list_users))
            .route("/Users", web::post().to(create_user))
            .route("/Users/.search", web::post().to(search_users))
            .route("/Users/{id}", web::get().to(get_user))
            .route("/Users/{id}", web::put().to(replace_user))
            .route("/Users/{id}", web::patch().to(patch_user))
            .route("/Users/{id}", web::delete().to(delete_user))
            .configure(groups::configure),
    );
}

struct ScimError {
    status: StatusCode,
    scim_type: Option<&'static str>,
    detail: String,
    reason_code: &'static str,
}

impl ScimError {
    fn new(
        status: StatusCode,
        scim_type: Option<&'static str>,
        reason_code: &'static str,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            status,
            scim_type,
            detail: detail.into(),
            reason_code,
        }
    }

    fn bad(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            Some("invalidValue"),
            "scim_invalid_value",
            detail,
        )
    }

    fn invalid_filter(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            Some("invalidFilter"),
            "scim_invalid_filter",
            detail,
        )
    }

    fn conflict(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::CONFLICT,
            Some("uniqueness"),
            "scim_uniqueness_conflict",
            detail,
        )
    }

    fn not_found(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, None, "scim_not_found", detail)
    }

    fn unavailable(detail: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "scim_unavailable",
            detail,
        )
    }
}

impl From<tokio_postgres::Error> for ScimError {
    fn from(error: tokio_postgres::Error) -> Self {
        tracing::error!(event = "ScimDatabaseError", error = %error);
        Self::unavailable("SCIM database temporarily unavailable")
    }
}

impl From<deadpool_postgres::PoolError> for ScimError {
    fn from(error: deadpool_postgres::PoolError) -> Self {
        tracing::error!(event = "ScimPoolError", error = %error);
        Self::unavailable("SCIM database pool temporarily unavailable")
    }
}

fn scim_json(status: StatusCode, body: Value) -> HttpResponse {
    HttpResponse::build(status)
        .insert_header((header::CONTENT_TYPE, SCIM_CONTENT_TYPE))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(body)
}

fn scim_error_response(req: &HttpRequest, error: ScimError) -> HttpResponse {
    set_reason(req, error.reason_code);
    let mut payload = json!({
        "schemas": [ERROR_SCHEMA],
        "status": error.status.as_u16().to_string(),
        "detail": error.detail,
    });
    if let Some(scim_type) = error.scim_type {
        payload["scimType"] = json!(scim_type);
    }
    let mut response = HttpResponse::build(error.status);
    response
        .insert_header((header::CONTENT_TYPE, SCIM_CONTENT_TYPE))
        .insert_header((header::CACHE_CONTROL, "no-store"));
    if error.status == StatusCode::UNAUTHORIZED {
        response.insert_header((header::WWW_AUTHENTICATE, "Bearer"));
    }
    response.json(payload)
}

fn check_content_type(req: &HttpRequest) -> Result<(), ScimError> {
    let media_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim());
    match media_type {
        Some(mt)
            if mt.eq_ignore_ascii_case("application/scim+json")
                || mt.eq_ignore_ascii_case("application/json") =>
        {
            Ok(())
        }
        _ => Err(ScimError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            None,
            "scim_unsupported_media_type",
            "Content-Type must be application/scim+json or application/json",
        )),
    }
}

struct ScimContext {
    issuer: String,
    base_url: String,
}

fn scim_base_url(redirect_uri: &str) -> String {
    if let Ok(url) = Url::parse(redirect_uri) {
        let origin = url.origin().ascii_serialization();
        if origin != "null" {
            return format!("{origin}{BASE_PATH}");
        }
    }
    BASE_PATH.to_owned()
}

async fn authenticate(req: &HttpRequest, pool: &Pool) -> Result<ScimContext, ScimError> {
    let context = AuditContext::from_request(req);
    let client = pool.get().await?;
    let settings = config::load(&client)
        .await
        .map_err(|_| ScimError::unavailable("SCIM configuration unavailable"))?;
    if !settings.enabled {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "scim_disabled",
            "SCIM v2 provisioning is disabled",
        ));
    }
    let effective_allowlist = match settings.ip_policy.effective() {
        Ok(allowlist) => allowlist,
        Err(_) => {
            let mut event =
                AuditEvent::anonymous("authentication", "scim.source_rejected", "denied");
            event.reason_code = Some("scim_ip_allowlist_invalid".to_owned());
            event.response_status = Some(403);
            audit::write_standalone(pool, &context, &event).await;
            return Err(ScimError::new(
                StatusCode::FORBIDDEN,
                None,
                "scim_ip_allowlist_invalid",
                "SCIM IP allowlist group configuration is invalid",
            ));
        }
    };
    let source_ip = request_ip(req);
    if !login_ip_is_allowed(&effective_allowlist, source_ip) {
        let mut event = AuditEvent::anonymous("authentication", "scim.source_rejected", "denied");
        event.reason_code = Some("scim_ip_not_allowlisted".to_owned());
        event.response_status = Some(403);
        audit::write_standalone(pool, &context, &event).await;
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "scim_ip_not_allowlisted",
            "SCIM request source IP is not allowlisted",
        ));
    }
    let mut values = req.headers().get_all(header::AUTHORIZATION);
    let token = values
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let valid = values.next().is_none()
        && token.is_some_and(|t| config::verify_token(settings.token_hash.as_deref(), t));
    if !valid {
        let mut event = AuditEvent::anonymous("authentication", "scim.auth_rejected", "denied");
        event.reason_code = Some("scim_invalid_token".to_owned());
        event.response_status = Some(401);
        audit::write_standalone(pool, &context, &event).await;
        return Err(ScimError::new(
            StatusCode::UNAUTHORIZED,
            None,
            "scim_invalid_token",
            "Invalid or missing SCIM bearer token",
        ));
    }
    let active = lifecycle::active(&client)
        .await
        .map_err(|_| ScimError::unavailable("SSO configuration unavailable"))?
        .ok_or_else(|| {
            ScimError::unavailable(
                "SSO is not active; SCIM v2 provisioning requires an active SSO configuration",
            )
        })?;
    let _ = client
        .execute(
            "UPDATE sso_scim_settings SET token_last_used_at=NOW()
             WHERE singleton AND (token_last_used_at IS NULL OR token_last_used_at < NOW() - INTERVAL '60 seconds')",
            &[],
        )
        .await;
    Ok(ScimContext {
        issuer: active.candidate.settings.issuer.clone(),
        base_url: scim_base_url(&active.candidate.settings.redirect_uri),
    })
}

async fn load_user_groups_batch(
    client: &impl GenericClient,
    issuer: &str,
    user_ids: &[i32],
    base_url: &str,
) -> Result<HashMap<i32, Vec<Value>>, ScimError> {
    let mut map: HashMap<i32, Vec<Value>> = HashMap::new();
    if user_ids.is_empty() {
        return Ok(map);
    }
    let rows = client
        .query(
            "SELECT m.user_id, g.id, g.display_name
             FROM scim_group_member m
             JOIN scim_group g ON g.id = m.group_id
             WHERE g.issuer = $1 AND m.user_id = ANY($2)
             ORDER BY g.display_name ASC, g.id ASC",
            &[&issuer, &user_ids],
        )
        .await?;
    for row in rows {
        let uid: i32 = row.get("user_id");
        let gid: uuid::Uuid = row.get("id");
        let display_name: String = row.get("display_name");
        map.entry(uid).or_default().push(json!({
            "value": gid.to_string(),
            "display": display_name,
            "$ref": format!("{base_url}/Groups/{gid}"),
        }));
    }
    Ok(map)
}

fn access_json(role: i32, policy: Option<&Policy>) -> (Value, Value) {
    let roles = json!([{ "value": access::role_label(role), "primary": true }]);
    let entitlements = match policy {
        Some(p) => json!(
            p.permissions
                .iter()
                .map(|perm| json!({ "value": access::permission_label(*perm) }))
                .collect::<Vec<_>>()
        ),
        None => json!([]),
    };
    (roles, entitlements)
}

fn user_resource(row: &Row, base_url: &str, groups: Vec<Value>) -> Value {
    let id: i32 = row.get("id");
    let username: String = row.get("username");
    let email: Option<String> = row.get("email");
    let role: i32 = row.get("role");
    let policy: Option<Policy> = row
        .get::<_, Option<Value>>("access_policy")
        .and_then(|v| serde_json::from_value(v).ok());
    let external_id: Option<String> = row.get("external_id");
    let active: bool = row.get("active");
    let create_time_ms: Option<i64> = row.get("create_time");
    let update_at: Option<DateTime<Utc>> = row.get("update_at");
    let created = create_time_ms.and_then(DateTime::<Utc>::from_timestamp_millis);
    user_resource_from_values(
        id,
        &username,
        email.as_deref(),
        external_id.as_deref(),
        role,
        policy.as_ref(),
        groups,
        active,
        created,
        update_at,
        base_url,
    )
}

#[allow(clippy::too_many_arguments)]
fn user_resource_from_values(
    id: i32,
    username: &str,
    email: Option<&str>,
    external_id: Option<&str>,
    role: i32,
    policy: Option<&Policy>,
    groups: Vec<Value>,
    active: bool,
    created: Option<DateTime<Utc>>,
    last_modified: Option<DateTime<Utc>>,
    base_url: &str,
) -> Value {
    let created_str = created.map(|dt| dt.to_rfc3339());
    let modified_str = last_modified
        .map(|dt| dt.to_rfc3339())
        .or_else(|| created_str.clone());
    let emails = match email.filter(|e| !e.trim().is_empty()) {
        Some(value) => json!([{ "value": value, "type": "work", "primary": true }]),
        None => json!([]),
    };
    let (roles, entitlements) = access_json(role, policy);
    let mut resource = json!({
        "schemas": [USER_SCHEMA],
        "id": id.to_string(),
        "userName": username,
        "active": active,
        "emails": emails,
        "roles": roles,
        "entitlements": entitlements,
        "groups": groups,
        "meta": {
            "resourceType": "User",
            "location": format!("{base_url}/Users/{id}"),
            "created": created_str,
            "lastModified": modified_str,
        }
    });
    if let Some(ext) = external_id.filter(|v| !v.is_empty()) {
        resource["externalId"] = json!(ext);
    }
    resource
}

async fn service_provider_config(req: HttpRequest, pool: web::Data<Pool>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
            "patch": { "supported": true },
            "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
            "filter": { "supported": true, "maxResults": MAX_PAGE_SIZE },
            "changePassword": { "supported": false },
            "sort": { "supported": false },
            "etag": { "supported": false },
            "authenticationSchemes": [
                {
                    "type": "oauthbearertoken",
                    "name": "OAuth Bearer Token",
                    "description": "Authentication using the SCIM Bearer token configured in SSO settings",
                    "primary": true
                }
            ],
            "meta": {
                "resourceType": "ServiceProviderConfig",
                "location": format!("{}/ServiceProviderConfig", ctx.base_url),
            }
        }),
    )
}

fn user_resource_type(base_url: &str) -> Value {
    json!({
        "schemas": [RESOURCE_TYPE_SCHEMA],
        "id": "User",
        "name": "User",
        "endpoint": "/Users",
        "description": "User Account",
        "schema": USER_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": format!("{base_url}/ResourceTypes/User"),
        }
    })
}

fn user_schema_doc(base_url: &str) -> Value {
    json!({
        "schemas": [SCHEMA_SCHEMA],
        "id": USER_SCHEMA,
        "name": "User",
        "description": "User Account",
        "attributes": [
            { "name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "server" },
            { "name": "externalId", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readWrite", "returned": "default", "uniqueness": "server" },
            { "name": "active", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
            {
                "name": "emails", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
                "subAttributes": [
                    { "name": "value", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                    { "name": "type", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                    { "name": "primary", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" }
                ]
            },
            {
                "name": "roles", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
                "subAttributes": [
                    { "name": "value", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" },
                    { "name": "primary", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" }
                ]
            },
            {
                "name": "entitlements", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
                "subAttributes": [
                    { "name": "value", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none" }
                ]
            },
            {
                "name": "groups", "type": "complex", "multiValued": true, "required": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none",
                "subAttributes": [
                    { "name": "value", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readOnly", "returned": "default", "uniqueness": "none" },
                    { "name": "display", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none" }
                ]
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("{base_url}/Schemas/{USER_SCHEMA}"),
        }
    })
}

async fn resource_types(req: HttpRequest, pool: web::Data<Pool>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": 2,
            "startIndex": 1,
            "itemsPerPage": 2,
            "Resources": [
                user_resource_type(&ctx.base_url),
                groups::group_resource_type(&ctx.base_url)
            ],
        }),
    )
}

async fn resource_type(
    req: HttpRequest,
    pool: web::Data<Pool>,
    id: web::Path<String>,
) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    match id.as_str() {
        "User" => scim_json(StatusCode::OK, user_resource_type(&ctx.base_url)),
        "Group" => scim_json(StatusCode::OK, groups::group_resource_type(&ctx.base_url)),
        _ => scim_error_response(&req, ScimError::not_found("ResourceType not found")),
    }
}

async fn schemas(req: HttpRequest, pool: web::Data<Pool>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    scim_json(
        StatusCode::OK,
        json!({
            "schemas": [LIST_SCHEMA],
            "totalResults": 2,
            "startIndex": 1,
            "itemsPerPage": 2,
            "Resources": [
                user_schema_doc(&ctx.base_url),
                groups::group_schema_doc(&ctx.base_url)
            ],
        }),
    )
}

async fn schema(req: HttpRequest, pool: web::Data<Pool>, id: web::Path<String>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    match id.as_str() {
        USER_SCHEMA => scim_json(StatusCode::OK, user_schema_doc(&ctx.base_url)),
        groups::GROUP_SCHEMA => scim_json(StatusCode::OK, groups::group_schema_doc(&ctx.base_url)),
        _ => scim_error_response(&req, ScimError::not_found("Schema not found")),
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
}

async fn query_users(
    pool: &Pool,
    ctx: &ScimContext,
    params: &ListParams,
) -> Result<Value, ScimError> {
    let start_index = params.start_index.unwrap_or(1).max(1);
    let count = params
        .count
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(0, MAX_PAGE_SIZE);
    let (filter_sql, filter_params) = match params.filter.as_deref() {
        Some(expr) => filter::parse(expr, 2).map_err(ScimError::invalid_filter)?,
        None => ("TRUE".to_owned(), Vec::new()),
    };
    let client = pool.get().await?;
    let mut count_args: Vec<&(dyn ToSql + Sync)> = vec![&ctx.issuer];
    for p in &filter_params {
        count_args.push(p.as_sql());
    }
    let count_sql = format!(
        "SELECT COUNT(*) AS total
         FROM users u
         LEFT JOIN scim_user s ON s.user_id = u.id AND s.issuer = $1
         LEFT JOIN oidc_identity i ON i.user_id = u.id AND i.issuer = $1 AND i.revoked_at IS NULL
         WHERE u.role BETWEEN 1 AND 4 AND u.deleted_at IS NULL AND ({filter_sql})"
    );
    let total: i64 = client
        .query_one(&count_sql, &count_args)
        .await?
        .get("total");
    let resources = if count == 0 {
        Vec::new()
    } else {
        let offset = start_index.saturating_sub(1);
        let limit_idx = filter_params.len() + 2;
        let offset_idx = filter_params.len() + 3;
        let list_sql = format!(
            "SELECT u.id, u.username, u.email, u.role, u.access_policy,
                    (u.disabled_at IS NULL) AS active,
                    u.create_time, u.update_at,
                    COALESCE(s.external_id, i.subject) AS external_id
             FROM users u
             LEFT JOIN scim_user s ON s.user_id = u.id AND s.issuer = $1
             LEFT JOIN oidc_identity i ON i.user_id = u.id AND i.issuer = $1 AND i.revoked_at IS NULL
             WHERE u.role BETWEEN 1 AND 4 AND u.deleted_at IS NULL AND ({filter_sql})
             ORDER BY u.id ASC
             LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let mut list_args = count_args;
        list_args.push(&count);
        list_args.push(&offset);
        let rows = client.query(&list_sql, &list_args).await?;
        let user_ids: Vec<i32> = rows.iter().map(|r| r.get("id")).collect();
        let mut groups_map =
            load_user_groups_batch(&client, &ctx.issuer, &user_ids, &ctx.base_url).await?;
        rows.iter()
            .map(|row| {
                let uid: i32 = row.get("id");
                user_resource(
                    row,
                    &ctx.base_url,
                    groups_map.remove(&uid).unwrap_or_default(),
                )
            })
            .collect::<Vec<_>>()
    };
    Ok(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    }))
}

async fn list_users(
    req: HttpRequest,
    pool: web::Data<Pool>,
    query: web::Query<ListParams>,
) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    match query_users(&pool, &ctx, &query).await {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn search_users(req: HttpRequest, pool: web::Data<Pool>, body: web::Bytes) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    if let Err(error) = check_content_type(&req) {
        return scim_error_response(&req, error);
    }
    let params: ListParams = if body.is_empty() {
        ListParams::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(params) => params,
            Err(_) => {
                return scim_error_response(&req, ScimError::bad("Invalid SCIM search request"));
            }
        }
    };
    match query_users(&pool, &ctx, &params).await {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn get_user(req: HttpRequest, pool: web::Data<Pool>, id: web::Path<String>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    let Ok(user_id) = id.parse::<i32>() else {
        return scim_error_response(&req, ScimError::not_found("User not found"));
    };
    let result = async {
        let client = pool.get().await?;
        let row = client
            .query_opt(
                "SELECT u.id, u.username, u.email, u.role, u.access_policy,
                        (u.disabled_at IS NULL) AS active,
                        u.create_time, u.update_at,
                        COALESCE(s.external_id, i.subject) AS external_id
                 FROM users u
                 LEFT JOIN scim_user s ON s.user_id = u.id AND s.issuer = $2
                 LEFT JOIN oidc_identity i ON i.user_id = u.id AND i.issuer = $2 AND i.revoked_at IS NULL
                 WHERE u.id = $1 AND u.role BETWEEN 1 AND 4 AND u.deleted_at IS NULL",
                &[&user_id, &ctx.issuer],
            )
            .await?
            .ok_or_else(|| ScimError::not_found("User not found"))?;
        let mut groups_map =
            load_user_groups_batch(&client, &ctx.issuer, &[user_id], &ctx.base_url).await?;
        Ok::<_, ScimError>(user_resource(
            &row,
            &ctx.base_url,
            groups_map.remove(&user_id).unwrap_or_default(),
        ))
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

fn validate_scim_username(value: &str) -> Result<String, ScimError> {
    let trimmed = value.trim();
    if !valid_text(trimmed, 200) || trimmed.chars().any(char::is_whitespace) {
        return Err(ScimError::bad("Invalid userName"));
    }
    Ok(trimmed.to_owned())
}

fn validate_scim_email(value: &str) -> Result<String, ScimError> {
    let trimmed = value.trim();
    if !valid_text(trimmed, 320) || trimmed.parse::<lettre::Address>().is_err() {
        return Err(ScimError::bad("Invalid email address"));
    }
    Ok(trimmed.to_owned())
}

fn validate_scim_external_id(value: &str) -> Result<String, ScimError> {
    let trimmed = value.trim();
    if !valid_text(trimmed, 255) {
        return Err(ScimError::bad("Invalid externalId"));
    }
    Ok(trimmed.to_owned())
}

struct ActiveScim {
    issuer: String,
    allow_profile_sync: bool,
    allow_access_sync: bool,
    role_mappings: Vec<config::RoleMapping>,
}

async fn recheck_scim_active(tx: &Transaction<'_>) -> Result<ActiveScim, ScimError> {
    let settings = config::load(tx)
        .await
        .map_err(|_| ScimError::unavailable("SCIM configuration unavailable"))?;
    if !settings.enabled {
        return Err(ScimError::new(
            StatusCode::FORBIDDEN,
            None,
            "scim_disabled",
            "SCIM v2 provisioning is disabled",
        ));
    }
    let active = lifecycle::active(tx)
        .await
        .map_err(|_| ScimError::unavailable("SSO configuration unavailable"))?
        .ok_or_else(|| ScimError::unavailable("SSO is not active"))?;
    Ok(ActiveScim {
        issuer: active.candidate.settings.issuer,
        allow_profile_sync: settings.allow_profile_sync,
        allow_access_sync: settings.allow_access_sync,
        role_mappings: settings.role_mappings,
    })
}

struct LockedUser {
    id: i32,
    username: String,
    email: Option<String>,
    role: i32,
    policy: Option<Policy>,
    active: bool,
    create_time: Option<i64>,
    update_at: Option<DateTime<Utc>>,
    external_id: Option<String>,
    scim_external_id: Option<String>,
    has_active_oidc: bool,
}

async fn lock_scim_user(
    tx: &Transaction<'_>,
    user_id: i32,
    issuer: &str,
) -> Result<LockedUser, ScimError> {
    let row = tx
        .query_opt(
            "SELECT u.id, u.username, u.email, u.role, u.access_policy, (u.disabled_at IS NULL) AS active,
                    u.create_time, u.update_at
             FROM users u
             WHERE u.id = $1 AND u.role BETWEEN 1 AND 4 AND u.deleted_at IS NULL
             FOR UPDATE OF u",
            &[&user_id],
        )
        .await?
        .ok_or_else(|| ScimError::not_found("User not found"))?;
    let policy: Option<Policy> = row
        .get::<_, Option<Value>>("access_policy")
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| ScimError::unavailable("Invalid stored access policy"))?;
    let scim_external_id: Option<String> = tx
        .query_opt(
            "SELECT external_id FROM scim_user WHERE user_id = $1 AND issuer = $2",
            &[&user_id, &issuer],
        )
        .await?
        .and_then(|r| r.get("external_id"));
    let oidc_subject: Option<String> = tx
        .query_opt(
            "SELECT subject FROM oidc_identity
             WHERE user_id = $1 AND issuer = $2 AND revoked_at IS NULL",
            &[&user_id, &issuer],
        )
        .await?
        .map(|r| r.get("subject"));
    let has_active_oidc = oidc_subject.is_some();
    let external_id = scim_external_id.clone().or(oidc_subject);
    Ok(LockedUser {
        id: row.get("id"),
        username: row.get("username"),
        email: row.get("email"),
        role: row.get("role"),
        policy,
        active: row.get("active"),
        create_time: row.get("create_time"),
        update_at: row.get("update_at"),
        external_id,
        scim_external_id,
        has_active_oidc,
    })
}

async fn write_admin_ignored_audit(
    tx: &Transaction<'_>,
    context: &AuditContext,
    user_id: i32,
    reason_code: &str,
    operation: &str,
) -> Result<(), ScimError> {
    let mut event = AuditEvent::system("user_security", "scim.user_ignored", "denied")
        .resource("user", user_id.to_string());
    event.reason_code = Some(reason_code.to_owned());
    event.metadata = json!({ "operation": operation });
    audit::write(tx, context, &event)
        .await
        .map_err(|_| ScimError::unavailable("Failed to write audit log"))
}

async fn create_user(req: HttpRequest, pool: web::Data<Pool>, body: web::Bytes) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    if let Err(error) = check_content_type(&req) {
        return scim_error_response(&req, error);
    }
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|_| ScimError::bad("Invalid SCIM User request body"))?;
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad("SCIM User request body must be a JSON object"))?;
        let raw_username = obj
            .get("userName")
            .and_then(Value::as_str)
            .ok_or_else(|| ScimError::bad("userName is required"))?;
        let username = validate_scim_username(raw_username)?;
        let email = match obj.get("emails") {
            Some(v) => patch::extract_email(v).map_err(ScimError::bad)?,
            None => None,
        }
        .ok_or_else(|| ScimError::bad("email is required when provisioning a user"))?;
        let email = validate_scim_email(&email)?;
        let external_id = match obj.get("externalId") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(validate_scim_external_id(s)?),
            Some(Value::String(_)) | Some(Value::Null) | None => None,
            _ => return Err(ScimError::bad("Invalid externalId")),
        };
        let active = match obj.get("active") {
            Some(v) => patch::parse_bool(v).map_err(ScimError::bad)?,
            None => true,
        };
        let requested_roles = match obj.get("roles") {
            Some(v) => Some(access::extract_string_values(v).map_err(ScimError::bad)?),
            None => None,
        };
        let requested_entitlements = match obj.get("entitlements") {
            Some(v) => Some(access::extract_string_values(v).map_err(ScimError::bad)?),
            None => None,
        };

        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active_scim = recheck_scim_active(&tx).await?;
        let issuer = active_scim.issuer.as_str();

        let username_exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM users WHERE username = $1)",
                &[&username],
            )
            .await?
            .get(0);
        if username_exists {
            return Err(ScimError::conflict("userName is already in use"));
        }
        let email_exists: bool = tx
            .query_one(
                "SELECT EXISTS(SELECT 1 FROM users WHERE lower(email) = lower($1))",
                &[&email],
            )
            .await?
            .get(0);
        if email_exists {
            return Err(ScimError::conflict("email is already in use"));
        }
        if let Some(ext) = external_id.as_deref() {
            let ext_exists: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM scim_user WHERE issuer = $1 AND external_id = $2)
                         OR EXISTS(SELECT 1 FROM oidc_identity WHERE issuer = $1 AND subject = $2)",
                    &[&issuer, &ext],
                )
                .await?
                .get(0);
            if ext_exists {
                return Err(ScimError::conflict("externalId is already in use"));
            }
        }

        let (initial_role, initial_policy) = access::resolve_new_user_access(
            active_scim.allow_access_sync,
            requested_roles.as_deref(),
            requested_entitlements.as_deref(),
            &active_scim.role_mappings,
        )
        .map_err(ScimError::bad)?;
        let policy_json = serde_json::to_value(&initial_policy)
            .map_err(|_| ScimError::unavailable("Failed to build user access policy"))?;
        let row = tx
            .query_one(
                "INSERT INTO users(username, email, password, role, sso_only, access_policy, login_error_count, disabled_at)
                 VALUES($1, $2, '1', $3, TRUE, $4, 0, CASE WHEN $5 THEN NULL ELSE NOW() END)
                 RETURNING id, create_time, update_at",
                &[&username, &email, &initial_role, &policy_json, &active],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("User already exists")
                } else {
                    error.into()
                }
            })?;
        let user_id: i32 = row.get("id");
        let create_time: Option<i64> = row.get("create_time");
        let update_at: Option<DateTime<Utc>> = row.get("update_at");
        tx.execute(
            "INSERT INTO scim_user(user_id, issuer, external_id, provisioned_by_scim)
             VALUES($1, $2, $3, TRUE)",
            &[&user_id, &issuer, &external_id],
        )
        .await
        .map_err(|error| {
            if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                ScimError::conflict("externalId is already in use")
            } else {
                error.into()
            }
        })?;
        if let Some(ext) = external_id.as_deref() {
            tx.execute(
                "INSERT INTO oidc_identity(user_id, issuer, subject) VALUES($1, $2, $3)",
                &[&user_id, &issuer, &ext],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("externalId is already in use")
                } else {
                    error.into()
                }
            })?;
        }
        let mut event = AuditEvent::system("authentication", "auth.oidc_provision", "success")
            .resource("user", user_id.to_string());
        event.metadata = json!({
            "role": initial_role,
            "registration_mode": "automatic",
            "provisioning": "scim",
            "active": active,
        });
        audit::write(&tx, &audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
        tx.commit().await?;

        let resource = user_resource_from_values(
            user_id,
            &username,
            Some(&email),
            external_id.as_deref(),
            initial_role,
            Some(&initial_policy),
            Vec::new(),
            active,
            create_time.and_then(DateTime::<Utc>::from_timestamp_millis),
            update_at,
            &ctx.base_url,
        );
        Ok::<_, ScimError>((user_id, resource))
    }
    .await;
    match result {
        Ok((user_id, resource)) => HttpResponse::Created()
            .insert_header((header::CONTENT_TYPE, SCIM_CONTENT_TYPE))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .insert_header((
                header::LOCATION,
                format!("{}/Users/{user_id}", ctx.base_url),
            ))
            .json(resource),
        Err(error) => scim_error_response(&req, error),
    }
}

#[allow(clippy::too_many_arguments)]
async fn apply_user_update(
    tx: &Transaction<'_>,
    user: &LockedUser,
    active_scim: &ActiveScim,
    changes: patch::PatchChanges,
    audit_ctx: &AuditContext,
    base_url: &str,
    operation: &str,
) -> Result<Value, ScimError> {
    let issuer = active_scim.issuer.as_str();
    let is_admin = user.role == ADMIN;
    let mut new_username = user.username.clone();
    let mut username_changed = false;
    if active_scim.allow_profile_sync
        && let FieldChange::Set(raw) = changes.username
    {
        let validated = validate_scim_username(&raw)?;
        if validated != user.username {
            let taken: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM users WHERE id <> $1 AND username = $2)",
                    &[&user.id, &validated],
                )
                .await?
                .get(0);
            if taken {
                return Err(ScimError::conflict("userName is already in use"));
            }
            new_username = validated;
            username_changed = true;
        }
    }

    let mut new_email = user.email.clone();
    let mut email_changed = false;
    if active_scim.allow_profile_sync {
        match changes.email {
            FieldChange::Set(raw) => {
                let validated = validate_scim_email(&raw)?;
                if user.email.as_deref() != Some(validated.as_str()) {
                    let taken: bool = tx
                        .query_one(
                            "SELECT EXISTS(SELECT 1 FROM users WHERE id <> $1 AND lower(email) = lower($2))",
                            &[&user.id, &validated],
                        )
                        .await?
                        .get(0);
                    if taken {
                        return Err(ScimError::conflict("email is already in use"));
                    }
                    new_email = Some(validated);
                    email_changed = true;
                }
            }
            FieldChange::Clear => {
                if user.email.is_some() {
                    new_email = None;
                    email_changed = true;
                }
            }
            FieldChange::Unchanged => {}
        }
    }

    let mut new_active = user.active;
    let mut active_changed = false;
    let mut admin_ignored = false;
    if let FieldChange::Set(active) = changes.active {
        if is_admin {
            if !active {
                admin_ignored = true;
            }
        } else if active != user.active {
            new_active = active;
            active_changed = true;
        }
    }
    if is_admin
        && (!matches!(changes.roles, FieldChange::Unchanged)
            || !matches!(changes.entitlements, FieldChange::Unchanged))
    {
        admin_ignored = true;
    }

    let mut new_scim_ext = user.scim_external_id.clone();
    let mut ext_changed = false;
    match changes.external_id {
        FieldChange::Set(raw) => {
            let validated = validate_scim_external_id(&raw)?;
            if user.scim_external_id.as_deref() != Some(validated.as_str()) {
                let taken: bool = tx
                    .query_one(
                        "SELECT EXISTS(SELECT 1 FROM scim_user WHERE issuer = $1 AND external_id = $2 AND user_id <> $3)",
                        &[&issuer, &validated, &user.id],
                    )
                    .await?
                    .get(0);
                if taken {
                    return Err(ScimError::conflict("externalId is already in use"));
                }
                new_scim_ext = Some(validated);
                ext_changed = true;
            }
        }
        FieldChange::Clear => {
            if user.scim_external_id.is_some() {
                new_scim_ext = None;
                ext_changed = true;
            }
        }
        FieldChange::Unchanged => {}
    }

    let mut updated_at = user.update_at;
    if username_changed || email_changed || active_changed {
        updated_at = Some(
            tx.query_one(
                "UPDATE users
                 SET username = $1,
                     email = $2,
                     disabled_at = CASE WHEN $3 THEN NULL ELSE COALESCE(disabled_at, NOW()) END,
                     oidc_email_issued_at = CASE WHEN $5 AND sso_only THEN
                         GREATEST(oidc_email_issued_at, FLOOR(EXTRACT(EPOCH FROM clock_timestamp()))::BIGINT)
                         ELSE oidc_email_issued_at END,
                     update_at = NOW()
                 WHERE id = $4
                 RETURNING update_at",
                &[&new_username, &new_email, &new_active, &user.id, &email_changed],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("userName or email is already in use")
                } else {
                    error.into()
                }
            })?
            .get("update_at"),
        );
    }

    if active_changed && !new_active {
        tx.execute(
            "UPDATE session SET is_enable = FALSE, deleted_at = NOW(), deletion_reason = 'scim_deactivated'
             WHERE user_id = $1 AND is_enable = TRUE AND deleted_at IS NULL",
            &[&user.id],
        )
        .await?;
    }

    if ext_changed {
        tx.execute(
            "INSERT INTO scim_user(user_id, issuer, external_id, provisioned_by_scim, updated_at)
             VALUES($1, $2, $3, FALSE, NOW())
             ON CONFLICT(user_id, issuer) DO UPDATE SET external_id = EXCLUDED.external_id, updated_at = NOW()",
            &[&user.id, &issuer, &new_scim_ext],
        )
        .await
        .map_err(|error| {
            if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                ScimError::conflict("externalId is already in use")
            } else {
                error.into()
            }
        })?;
        if let Some(ext) = new_scim_ext.as_deref()
            && !user.has_active_oidc
        {
            let oidc_taken: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM oidc_identity WHERE issuer = $1 AND subject = $2 AND user_id <> $3)",
                    &[&issuer, &ext, &user.id],
                )
                .await?
                .get(0);
            if !oidc_taken {
                tx.execute(
                    "INSERT INTO oidc_identity(user_id, issuer, subject)
                     VALUES($1, $2, $3)
                     ON CONFLICT(issuer, subject) DO NOTHING",
                    &[&user.id, &issuer, &ext],
                )
                .await?;
            }
        }
    }

    if username_changed || email_changed || active_changed || ext_changed {
        let mut event = AuditEvent::system("user_security", "scim.user_update", "success")
            .resource("user", user.id.to_string());
        event.metadata = json!({
            "operation": operation,
            "username_changed": username_changed,
            "email_changed": email_changed,
            "active_changed": active_changed,
            "active": new_active,
            "external_id_changed": ext_changed,
        });
        audit::write(tx, audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
    }

    let mut result_role = user.role;
    let mut result_policy = user.policy.clone();
    if is_admin {
        if admin_ignored {
            write_admin_ignored_audit(
                tx,
                audit_ctx,
                user.id,
                "scim_admin_access_or_status_ignored",
                operation,
            )
            .await?;
        }
    } else if active_scim.allow_access_sync
        && let Some((target_role, target_policy)) = access::resolve_user_access(
            user.role,
            user.policy.as_ref(),
            &changes.roles,
            &changes.entitlements,
            &active_scim.role_mappings,
        )
        .map_err(ScimError::bad)?
        && let Some(updated_access) = apply_scim_access(
            tx,
            user.id,
            target_role,
            target_policy,
            "SCIM 权限同步",
            audit_ctx,
        )
        .await
        .map_err(|error| ScimError::bad(error.to_string()))?
    {
        result_role = updated_access.role;
        result_policy = updated_access.policy;
    }

    let mut groups_map = load_user_groups_batch(tx, issuer, &[user.id], base_url).await?;
    let response_external_id = new_scim_ext.as_deref().or(if !ext_changed {
        user.external_id.as_deref()
    } else {
        None
    });

    Ok(user_resource_from_values(
        user.id,
        &new_username,
        new_email.as_deref(),
        response_external_id,
        result_role,
        result_policy.as_ref(),
        groups_map.remove(&user.id).unwrap_or_default(),
        new_active,
        user.create_time
            .and_then(DateTime::<Utc>::from_timestamp_millis),
        updated_at,
        base_url,
    ))
}

async fn replace_user(
    req: HttpRequest,
    pool: web::Data<Pool>,
    id: web::Path<String>,
    body: web::Bytes,
) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    if let Err(error) = check_content_type(&req) {
        return scim_error_response(&req, error);
    }
    let Ok(user_id) = id.parse::<i32>() else {
        return scim_error_response(&req, ScimError::not_found("User not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|_| ScimError::bad("Invalid SCIM User request body"))?;
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad("SCIM User request body must be a JSON object"))?;
        let mut changes = patch::PatchChanges::default();
        if let Some(v) = obj.get("userName") {
            let raw = v
                .as_str()
                .ok_or_else(|| ScimError::bad("userName must be a string"))?;
            changes.username = FieldChange::Set(raw.to_owned());
        }
        if let Some(v) = obj.get("emails") {
            changes.email = match patch::extract_email(v).map_err(ScimError::bad)? {
                Some(email) => FieldChange::Set(email),
                None => FieldChange::Clear,
            };
        }
        if let Some(v) = obj.get("externalId") {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    changes.external_id = FieldChange::Set(s.to_owned());
                }
                Value::String(_) | Value::Null => {
                    changes.external_id = FieldChange::Clear;
                }
                _ => return Err(ScimError::bad("Invalid externalId")),
            }
        }
        if let Some(v) = obj.get("active") {
            changes.active = FieldChange::Set(patch::parse_bool(v).map_err(ScimError::bad)?);
        }
        if let Some(v) = obj.get("roles") {
            changes.roles = patch::replace_roles(v).map_err(ScimError::bad)?;
        }
        if let Some(v) = obj.get("entitlements") {
            changes.entitlements =
                FieldChange::Set(access::extract_string_values(v).map_err(ScimError::bad)?);
        }

        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active_scim = recheck_scim_active(&tx).await?;
        let user = lock_scim_user(&tx, user_id, &active_scim.issuer).await?;
        let resource = apply_user_update(
            &tx,
            &user,
            &active_scim,
            changes,
            &audit_ctx,
            &ctx.base_url,
            "put",
        )
        .await?;
        tx.commit().await?;
        Ok::<_, ScimError>(resource)
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn patch_user(
    req: HttpRequest,
    pool: web::Data<Pool>,
    id: web::Path<String>,
    body: web::Bytes,
) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    if let Err(error) = check_content_type(&req) {
        return scim_error_response(&req, error);
    }
    let Ok(user_id) = id.parse::<i32>() else {
        return scim_error_response(&req, ScimError::not_found("User not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let changes = patch::parse(&body).map_err(ScimError::bad)?;
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active_scim = recheck_scim_active(&tx).await?;
        let user = lock_scim_user(&tx, user_id, &active_scim.issuer).await?;
        let resource = apply_user_update(
            &tx,
            &user,
            &active_scim,
            changes,
            &audit_ctx,
            &ctx.base_url,
            "patch",
        )
        .await?;
        tx.commit().await?;
        Ok::<_, ScimError>(resource)
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn delete_user(
    req: HttpRequest,
    pool: web::Data<Pool>,
    id: web::Path<String>,
) -> HttpResponse {
    if let Err(error) = authenticate(&req, &pool).await {
        return scim_error_response(&req, error);
    }
    let Ok(user_id) = id.parse::<i32>() else {
        return scim_error_response(&req, ScimError::not_found("User not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active_scim = recheck_scim_active(&tx).await?;
        let user = lock_scim_user(&tx, user_id, &active_scim.issuer).await?;
        if user.role == ADMIN {
            write_admin_ignored_audit(&tx, &audit_ctx, user.id, "scim_admin_ignored", "delete")
                .await?;
            tx.commit().await?;
            return Ok(());
        }
        tx.execute(
            "UPDATE users SET deleted_at = NOW(), disabled_at = COALESCE(disabled_at, NOW()), update_at = NOW()
             WHERE id = $1",
            &[&user.id],
        )
        .await?;
        tx.execute(
            "UPDATE oidc_identity SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL",
            &[&user.id],
        )
        .await?;
        tx.execute(
            "UPDATE session SET is_enable = FALSE, deleted_at = NOW(), deletion_reason = 'scim_deleted'
             WHERE user_id = $1 AND is_enable = TRUE AND deleted_at IS NULL",
            &[&user.id],
        )
        .await?;
        let mut event = AuditEvent::system("user_security", "scim.user_delete", "success")
            .resource("user", user.id.to_string());
        event.metadata = json!({ "soft_deleted": true });
        audit::write(&tx, &audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
        tx.commit().await?;
        Ok::<_, ScimError>(())
    }
    .await;
    match result {
        Ok(()) => HttpResponse::NoContent()
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .finish(),
        Err(error) => scim_error_response(&req, error),
    }
}

/// Bridges SCIM-provisioned accounts created without `externalId` on their first OIDC login.
pub(super) async fn claim_unlinked_account(
    tx: &Transaction<'_>,
    issuer: &str,
    identity: &Identity,
    context: &AuditContext,
) -> AppResult<Option<registration::Account>> {
    if let Some(email) = identity.email.as_deref() {
        let row = tx
            .query_opt(
                "SELECT u.id, u.username, COALESCE(u.enable_2fa, FALSE) AS enable_2fa
                 FROM scim_user s
                 JOIN users u ON u.id = s.user_id
                 WHERE s.issuer = $1 AND s.provisioned_by_scim = TRUE AND s.external_id IS NULL
                   AND lower(u.email) = lower($2)
                   AND u.sso_only = TRUE AND u.role IN (2, 3, 4)
                   AND NOT u.limit_login AND u.disabled_at IS NULL AND u.deleted_at IS NULL
                   AND NOT EXISTS (
                       SELECT 1 FROM oidc_identity i
                       WHERE i.user_id = u.id AND i.issuer = $1 AND i.revoked_at IS NULL
                   )
                 FOR UPDATE OF u",
                &[&issuer, &email],
            )
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let user_id: i32 = row.get("id");
        let username: String = row.get("username");
        let totp: bool = row.get("enable_2fa");
        let identity_row = tx
            .query_opt(
                "INSERT INTO oidc_identity(user_id, issuer, subject)
                 VALUES($1, $2, $3)
                 ON CONFLICT(issuer, subject) DO NOTHING
                 RETURNING id",
                &[&user_id, &issuer, &identity.subject],
            )
            .await?;
        let Some(identity_row) = identity_row else {
            return Err(crate::open_api::ApiError::new(
                StatusCode::CONFLICT,
                "oidc_account_conflict",
                "企业身份无法自动创建账户，请先绑定已有账户或联系管理员",
            ));
        };
        let identity_id: i64 = identity_row.get("id");
        let mut event = AuditEvent::anonymous("authentication", "auth.oidc_bind", "success")
            .resource("user", user_id.to_string());
        event.actor_type = "user".into();
        event.actor_id = Some(user_id.to_string());
        event.metadata = json!({ "source": "scim_first_login" });
        audit::write(tx, context, &event).await?;
        Ok(Some(registration::Account {
            id: user_id,
            identity_id,
            username,
            totp,
            sso_only: true,
        }))
    } else {
        let exists: bool = tx
            .query_one(
                "SELECT EXISTS(
                     SELECT 1 FROM scim_user s
                     JOIN users u ON u.id = s.user_id
                     WHERE s.issuer = $1 AND s.provisioned_by_scim = TRUE AND s.external_id IS NULL
                       AND u.username = $2
                       AND u.sso_only = TRUE AND u.role IN (2, 3, 4)
                       AND NOT u.limit_login AND u.disabled_at IS NULL AND u.deleted_at IS NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM oidc_identity i
                           WHERE i.user_id = u.id AND i.issuer = $1 AND i.revoked_at IS NULL
                       )
                 )",
                &[&issuer, &identity.username],
            )
            .await?
            .get(0);
        if exists {
            Err(super::provider::email_required())
        } else {
            Ok(None)
        }
    }
}
