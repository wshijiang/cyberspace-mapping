//! SCIM v2 `/Groups` provisioning endpoints with automatic non-admin access reconciliation.
use std::collections::{BTreeSet, HashMap};

use actix_web::{
    HttpRequest, HttpResponse,
    http::{StatusCode, header},
    web,
};
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use uuid::Uuid;

use super::super::{lifecycle, valid_text};
use super::{
    LIST_SCHEMA, ScimContext, ScimError, authenticate, check_content_type, scim_error_response,
    scim_json,
};
use crate::audit::{self, AuditContext, AuditEvent};

pub(super) const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
const PATCH_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
const DEFAULT_PAGE_SIZE: i64 = 100;
const MAX_PAGE_SIZE: i64 = 200;
const MAX_GROUP_MEMBERS: usize = 2000;

pub(super) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route("/Groups", web::get().to(list_groups))
        .route("/Groups", web::post().to(create_group))
        .route("/Groups/.search", web::post().to(search_groups))
        .route("/Groups/{id}", web::get().to(get_group))
        .route("/Groups/{id}", web::put().to(replace_group))
        .route("/Groups/{id}", web::patch().to(patch_group))
        .route("/Groups/{id}", web::delete().to(delete_group));
}

pub(super) fn group_resource_type(base_url: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "Group",
        "name": "Group",
        "endpoint": "/Groups",
        "description": "Group for role and permission synchronization",
        "schema": GROUP_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": format!("{base_url}/ResourceTypes/Group"),
        }
    })
}

pub(super) fn group_schema_doc(base_url: &str) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
        "id": GROUP_SCHEMA,
        "name": "Group",
        "description": "Group",
        "attributes": [
            { "name": "displayName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "server" },
            { "name": "externalId", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readWrite", "returned": "default", "uniqueness": "server" },
            {
                "name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readWrite", "returned": "default", "uniqueness": "none",
                "subAttributes": [
                    { "name": "value", "type": "string", "multiValued": false, "required": true, "caseExact": true, "mutability": "immutable", "returned": "default", "uniqueness": "none" },
                    { "name": "display", "type": "string", "multiValued": false, "required": false, "caseExact": false, "mutability": "readOnly", "returned": "default", "uniqueness": "none" }
                ]
            }
        ],
        "meta": {
            "resourceType": "Schema",
            "location": format!("{base_url}/Schemas/{GROUP_SCHEMA}"),
        }
    })
}

fn validate_display_name(value: &str) -> Result<String, ScimError> {
    let trimmed = value.trim();
    if !valid_text(trimmed, 128) {
        return Err(ScimError::bad("Invalid group displayName"));
    }
    Ok(trimmed.to_owned())
}

fn validate_external_id(value: &str) -> Result<String, ScimError> {
    let trimmed = value.trim();
    if !valid_text(trimmed, 255) {
        return Err(ScimError::bad("Invalid group externalId"));
    }
    Ok(trimmed.to_owned())
}

fn extract_member_ids(value: &Value) -> Result<Vec<i32>, ScimError> {
    let items = value
        .as_array()
        .ok_or_else(|| ScimError::bad("members must be an array"))?;
    if items.len() > MAX_GROUP_MEMBERS {
        return Err(ScimError::bad("Group exceeds maximum member limit (2000)"));
    }
    let mut ids = BTreeSet::new();
    for item in items {
        let obj = item
            .as_object()
            .ok_or_else(|| ScimError::bad("Each member entry must be an object"))?;
        let raw = obj
            .get("value")
            .and_then(Value::as_str)
            .ok_or_else(|| ScimError::bad("Each member must include a string value"))?;
        let id = raw
            .trim()
            .parse::<i32>()
            .map_err(|_| ScimError::bad("Invalid member user id"))?;
        ids.insert(id);
    }
    Ok(ids.into_iter().collect())
}

async fn verify_members_exist(tx: &Transaction<'_>, member_ids: &[i32]) -> Result<(), ScimError> {
    if member_ids.is_empty() {
        return Ok(());
    }
    let found: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM users
             WHERE id = ANY($1) AND role BETWEEN 1 AND 4 AND deleted_at IS NULL",
            &[&member_ids],
        )
        .await?
        .get(0);
    if found as usize != member_ids.len() {
        return Err(ScimError::bad(
            "One or more group members do not exist or are deleted",
        ));
    }
    Ok(())
}

async fn load_group_members_batch(
    client: &impl GenericClient,
    group_ids: &[Uuid],
    base_url: &str,
) -> Result<HashMap<Uuid, Vec<Value>>, ScimError> {
    let mut map: HashMap<Uuid, Vec<Value>> = HashMap::new();
    if group_ids.is_empty() {
        return Ok(map);
    }
    let rows = client
        .query(
            "SELECT m.group_id, u.id, u.username
             FROM scim_group_member m
             JOIN users u ON u.id = m.user_id
             WHERE m.group_id = ANY($1) AND u.deleted_at IS NULL
             ORDER BY u.id ASC",
            &[&group_ids],
        )
        .await?;
    for row in rows {
        let gid: Uuid = row.get("group_id");
        let uid: i32 = row.get("id");
        let username: String = row.get("username");
        map.entry(gid).or_default().push(json!({
            "value": uid.to_string(),
            "display": username,
            "$ref": format!("{base_url}/Users/{uid}"),
        }));
    }
    Ok(map)
}

fn group_json(
    id: Uuid,
    display_name: &str,
    external_id: Option<&str>,
    members: Vec<Value>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    base_url: &str,
) -> Value {
    let mut doc = json!({
        "schemas": [GROUP_SCHEMA],
        "id": id.to_string(),
        "displayName": display_name,
        "members": members,
        "meta": {
            "resourceType": "Group",
            "location": format!("{base_url}/Groups/{id}"),
            "created": created_at.to_rfc3339(),
            "lastModified": updated_at.to_rfc3339(),
        }
    });
    if let Some(ext) = external_id.filter(|v| !v.is_empty()) {
        doc["externalId"] = json!(ext);
    }
    doc
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ListParams {
    filter: Option<String>,
    start_index: Option<i64>,
    count: Option<i64>,
}

fn parse_group_filter(expr: &str) -> Result<(String, Option<String>, Option<Uuid>), ScimError> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Ok(("TRUE".to_owned(), None, None));
    }
    let parts: Vec<&str> = trimmed.splitn(3, char::is_whitespace).collect();
    if parts.len() != 3 || !parts[1].eq_ignore_ascii_case("eq") {
        return Err(ScimError::invalid_filter(
            "Group filter supports '<displayName|externalId|id> eq \"value\"'",
        ));
    }
    let raw_value = parts[2].trim();
    let value = raw_value
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| ScimError::invalid_filter("Group filter value must be a quoted string"))?;
    match parts[0].to_ascii_lowercase().as_str() {
        "displayname" => Ok((
            "lower(g.display_name) = lower($2)".to_owned(),
            Some(value.to_owned()),
            None,
        )),
        "externalid" => Ok((
            "g.external_id = $2".to_owned(),
            Some(value.to_owned()),
            None,
        )),
        "id" => match Uuid::parse_str(value) {
            Ok(uuid) => Ok(("g.id = $2".to_owned(), None, Some(uuid))),
            Err(_) => Ok(("FALSE".to_owned(), None, None)),
        },
        _ => Err(ScimError::invalid_filter(
            "Unsupported group filter attribute",
        )),
    }
}

async fn query_groups(
    pool: &Pool,
    ctx: &ScimContext,
    params: &ListParams,
) -> Result<Value, ScimError> {
    let start_index = params.start_index.unwrap_or(1).max(1);
    let count = params
        .count
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(0, MAX_PAGE_SIZE);
    let (filter_sql, text_param, uuid_param) = match params.filter.as_deref() {
        Some(expr) => parse_group_filter(expr)?,
        None => ("TRUE".to_owned(), None, None),
    };
    let client = pool.get().await?;
    let mut args: Vec<&(dyn ToSql + Sync)> = vec![&ctx.issuer];
    if let Some(ref text) = text_param {
        args.push(text);
    } else if let Some(ref uuid) = uuid_param {
        args.push(uuid);
    }
    let count_sql = format!(
        "SELECT COUNT(*) AS total FROM scim_group g WHERE g.issuer = $1 AND ({filter_sql})"
    );
    let total: i64 = client.query_one(&count_sql, &args).await?.get("total");
    let resources = if count == 0 {
        Vec::new()
    } else {
        let offset = start_index.saturating_sub(1);
        let limit_idx = args.len() + 1;
        let offset_idx = args.len() + 2;
        let list_sql = format!(
            "SELECT g.id, g.display_name, g.external_id, g.created_at, g.updated_at
             FROM scim_group g
             WHERE g.issuer = $1 AND ({filter_sql})
             ORDER BY g.display_name ASC, g.id ASC
             LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let mut list_args = args;
        list_args.push(&count);
        list_args.push(&offset);
        let rows = client.query(&list_sql, &list_args).await?;
        let group_ids: Vec<Uuid> = rows.iter().map(|r| r.get("id")).collect();
        let mut members_map = load_group_members_batch(&client, &group_ids, &ctx.base_url).await?;
        rows.into_iter()
            .map(|r| {
                let gid: Uuid = r.get("id");
                group_json(
                    gid,
                    &r.get::<_, String>("display_name"),
                    r.get::<_, Option<String>>("external_id").as_deref(),
                    members_map.remove(&gid).unwrap_or_default(),
                    r.get("created_at"),
                    r.get("updated_at"),
                    &ctx.base_url,
                )
            })
            .collect()
    };
    Ok(json!({
        "schemas": [LIST_SCHEMA],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    }))
}

async fn list_groups(
    req: HttpRequest,
    pool: web::Data<Pool>,
    query: web::Query<ListParams>,
) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    match query_groups(&pool, &ctx, &query).await {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn search_groups(req: HttpRequest, pool: web::Data<Pool>, body: web::Bytes) -> HttpResponse {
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
    match query_groups(&pool, &ctx, &params).await {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn get_group(req: HttpRequest, pool: web::Data<Pool>, id: web::Path<String>) -> HttpResponse {
    let ctx = match authenticate(&req, &pool).await {
        Ok(ctx) => ctx,
        Err(error) => return scim_error_response(&req, error),
    };
    let Ok(group_id) = Uuid::parse_str(&id) else {
        return scim_error_response(&req, ScimError::not_found("Group not found"));
    };
    let result = async {
        let client = pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, display_name, external_id, created_at, updated_at
                 FROM scim_group WHERE id = $1 AND issuer = $2",
                &[&group_id, &ctx.issuer],
            )
            .await?
            .ok_or_else(|| ScimError::not_found("Group not found"))?;
        let mut members_map = load_group_members_batch(&client, &[group_id], &ctx.base_url).await?;
        Ok::<_, ScimError>(group_json(
            group_id,
            &row.get::<_, String>("display_name"),
            row.get::<_, Option<String>>("external_id").as_deref(),
            members_map.remove(&group_id).unwrap_or_default(),
            row.get("created_at"),
            row.get("updated_at"),
            &ctx.base_url,
        ))
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn create_group(req: HttpRequest, pool: web::Data<Pool>, body: web::Bytes) -> HttpResponse {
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
            .map_err(|_| ScimError::bad("Invalid SCIM Group request body"))?;
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad("SCIM Group body must be a JSON object"))?;
        let display_name = obj
            .get("displayName")
            .and_then(Value::as_str)
            .ok_or_else(|| ScimError::bad("displayName is required"))?;
        let display_name = validate_display_name(display_name)?;
        let external_id = match obj.get("externalId") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(validate_external_id(s)?),
            Some(Value::String(_)) | Some(Value::Null) | None => None,
            _ => return Err(ScimError::bad("Invalid externalId")),
        };
        let member_ids = match obj.get("members") {
            Some(v) => extract_member_ids(v)?,
            None => Vec::new(),
        };

        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active = super::recheck_scim_active(&tx).await?;
        verify_members_exist(&tx, &member_ids).await?;
        let group_id = Uuid::new_v4();
        let row = tx
            .query_one(
                "INSERT INTO scim_group(id, issuer, external_id, display_name)
                 VALUES($1, $2, $3, $4)
                 RETURNING created_at, updated_at",
                &[&group_id, &active.issuer, &external_id, &display_name],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("Group displayName or externalId is already in use")
                } else {
                    error.into()
                }
            })?;
        if !member_ids.is_empty() {
            tx.execute(
                "INSERT INTO scim_group_member(group_id, user_id)
                 SELECT $1, unnest($2::INT[])",
                &[&group_id, &member_ids],
            )
            .await?;
        }
        if active.allow_access_sync && !member_ids.is_empty() {
            super::access::reconcile_group_access(
                &tx,
                &active.issuer,
                &member_ids,
                &active.role_mappings,
                &audit_ctx,
            )
            .await?;
        }
        let mut event = AuditEvent::system("user_security", "scim.group_create", "success")
            .resource("scim_group", group_id.to_string());
        event.metadata = json!({
            "display_name": display_name,
            "member_count": member_ids.len(),
        });
        audit::write(&tx, &audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
        let mut members_map = load_group_members_batch(&tx, &[group_id], &ctx.base_url).await?;
        tx.commit().await?;
        Ok::<_, ScimError>((
            group_id,
            group_json(
                group_id,
                &display_name,
                external_id.as_deref(),
                members_map.remove(&group_id).unwrap_or_default(),
                row.get("created_at"),
                row.get("updated_at"),
                &ctx.base_url,
            ),
        ))
    }
    .await;
    match result {
        Ok((group_id, body)) => HttpResponse::Created()
            .insert_header((header::CONTENT_TYPE, super::SCIM_CONTENT_TYPE))
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .insert_header((
                header::LOCATION,
                format!("{}/Groups/{group_id}", ctx.base_url),
            ))
            .json(body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn replace_group(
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
    let Ok(group_id) = Uuid::parse_str(&id) else {
        return scim_error_response(&req, ScimError::not_found("Group not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let payload: Value = serde_json::from_slice(&body)
            .map_err(|_| ScimError::bad("Invalid SCIM Group request body"))?;
        let obj = payload
            .as_object()
            .ok_or_else(|| ScimError::bad("SCIM Group body must be a JSON object"))?;
        let display_name = match obj.get("displayName").and_then(Value::as_str) {
            Some(v) => Some(validate_display_name(v)?),
            None => None,
        };
        let external_id = match obj.get("externalId") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(Some(validate_external_id(s)?)),
            Some(Value::String(_)) | Some(Value::Null) => Some(None),
            None => None,
            _ => return Err(ScimError::bad("Invalid externalId")),
        };
        let members = match obj.get("members") {
            Some(v) => Some(extract_member_ids(v)?),
            None => None,
        };

        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active = super::recheck_scim_active(&tx).await?;
        let existing = tx
            .query_opt(
                "SELECT display_name, external_id, created_at FROM scim_group
                 WHERE id = $1 AND issuer = $2 FOR UPDATE",
                &[&group_id, &active.issuer],
            )
            .await?
            .ok_or_else(|| ScimError::not_found("Group not found"))?;
        let old_members: Vec<i32> = tx
            .query(
                "SELECT user_id FROM scim_group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        let next_name = display_name.unwrap_or_else(|| existing.get("display_name"));
        let next_ext = external_id.unwrap_or_else(|| existing.get("external_id"));
        let created_at: DateTime<Utc> = existing.get("created_at");
        let updated_at: DateTime<Utc> = tx
            .query_one(
                "UPDATE scim_group SET display_name = $2, external_id = $3, updated_at = NOW()
                 WHERE id = $1 RETURNING updated_at",
                &[&group_id, &next_name, &next_ext],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("Group displayName or externalId is already in use")
                } else {
                    error.into()
                }
            })?
            .get(0);
        let mut affected: BTreeSet<i32> = old_members.iter().copied().collect();
        if let Some(new_members) = members {
            verify_members_exist(&tx, &new_members).await?;
            tx.execute(
                "DELETE FROM scim_group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?;
            if !new_members.is_empty() {
                tx.execute(
                    "INSERT INTO scim_group_member(group_id, user_id)
                     SELECT $1, unnest($2::INT[])",
                    &[&group_id, &new_members],
                )
                .await?;
            }
            affected.extend(new_members);
        }
        if active.allow_access_sync && !affected.is_empty() {
            let ids: Vec<i32> = affected.into_iter().collect();
            super::access::reconcile_group_access(
                &tx,
                &active.issuer,
                &ids,
                &active.role_mappings,
                &audit_ctx,
            )
            .await?;
        }
        let mut event = AuditEvent::system("user_security", "scim.group_update", "success")
            .resource("scim_group", group_id.to_string());
        event.metadata = json!({ "operation": "put", "display_name": next_name });
        audit::write(&tx, &audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
        let mut members_map = load_group_members_batch(&tx, &[group_id], &ctx.base_url).await?;
        tx.commit().await?;
        Ok::<_, ScimError>(group_json(
            group_id,
            &next_name,
            next_ext.as_deref(),
            members_map.remove(&group_id).unwrap_or_default(),
            created_at,
            updated_at,
            &ctx.base_url,
        ))
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

#[derive(Deserialize)]
struct GroupPatchRequest {
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(rename = "Operations")]
    operations: Vec<GroupPatchOp>,
}

#[derive(Deserialize)]
struct GroupPatchOp {
    op: String,
    path: Option<String>,
    value: Option<Value>,
}

fn parse_member_remove_filter(path_lower: &str) -> Option<i32> {
    let rest = path_lower.strip_prefix("members[")?;
    let inner = rest.strip_suffix(']')?.trim();
    let val_part = inner.strip_prefix("value")?.trim();
    let val_part = val_part.strip_prefix("eq")?.trim();
    let unquoted = val_part
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(val_part);
    unquoted.parse::<i32>().ok()
}

async fn patch_group(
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
    let Ok(group_id) = Uuid::parse_str(&id) else {
        return scim_error_response(&req, ScimError::not_found("Group not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let patch: GroupPatchRequest = serde_json::from_slice(&body)
            .map_err(|_| ScimError::bad("Invalid SCIM Group PatchOp body"))?;
        if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == PATCH_SCHEMA) {
            return Err(ScimError::bad("Missing SCIM PatchOp schema URI"));
        }
        if patch.operations.is_empty() || patch.operations.len() > 64 {
            return Err(ScimError::bad("PatchOp Operations must contain 1-64 items"));
        }

        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active = super::recheck_scim_active(&tx).await?;
        let existing = tx
            .query_opt(
                "SELECT display_name, external_id, created_at FROM scim_group
                 WHERE id = $1 AND issuer = $2 FOR UPDATE",
                &[&group_id, &active.issuer],
            )
            .await?
            .ok_or_else(|| ScimError::not_found("Group not found"))?;
        let mut next_name: String = existing.get("display_name");
        let mut next_ext: Option<String> = existing.get("external_id");
        let created_at: DateTime<Utc> = existing.get("created_at");
        let current_members: BTreeSet<i32> = tx
            .query(
                "SELECT user_id FROM scim_group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        let mut next_members = current_members.clone();
        let mut affected = BTreeSet::new();

        for operation in &patch.operations {
            let op = operation.op.to_ascii_lowercase();
            if !matches!(op.as_str(), "add" | "replace" | "remove") {
                return Err(ScimError::bad("Unsupported SCIM patch operation"));
            }
            match operation.path.as_deref().map(str::trim) {
                None | Some("") => {
                    if op == "remove" {
                        return Err(ScimError::bad("remove requires a path"));
                    }
                    let obj = operation
                        .value
                        .as_ref()
                        .and_then(Value::as_object)
                        .ok_or_else(|| ScimError::bad("Pathless patch requires an object"))?;
                    for (k, v) in obj {
                        match k.to_ascii_lowercase().as_str() {
                            "displayname" => {
                                let raw = v
                                    .as_str()
                                    .ok_or_else(|| ScimError::bad("displayName must be string"))?;
                                next_name = validate_display_name(raw)?;
                            }
                            "externalid" => match v {
                                Value::String(s) if !s.trim().is_empty() => {
                                    next_ext = Some(validate_external_id(s)?);
                                }
                                Value::String(_) | Value::Null => next_ext = None,
                                _ => return Err(ScimError::bad("Invalid externalId")),
                            },
                            "members" => {
                                let ids = extract_member_ids(v)?;
                                if op == "replace" {
                                    affected.extend(next_members.iter().copied());
                                    next_members = ids.into_iter().collect();
                                    affected.extend(next_members.iter().copied());
                                } else {
                                    affected.extend(ids.iter().copied());
                                    next_members.extend(ids);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                Some(path) => {
                    let lower = path.to_ascii_lowercase();
                    if lower == "displayname" {
                        if op == "remove" {
                            return Err(ScimError::bad("displayName cannot be removed"));
                        }
                        let raw = operation
                            .value
                            .as_ref()
                            .and_then(Value::as_str)
                            .ok_or_else(|| ScimError::bad("displayName must be string"))?;
                        next_name = validate_display_name(raw)?;
                    } else if lower == "externalid" {
                        if op == "remove" {
                            next_ext = None;
                        } else {
                            match operation.value.as_ref() {
                                Some(Value::String(s)) if !s.trim().is_empty() => {
                                    next_ext = Some(validate_external_id(s)?);
                                }
                                Some(Value::String(_)) | Some(Value::Null) => next_ext = None,
                                _ => return Err(ScimError::bad("Invalid externalId")),
                            }
                        }
                    } else if lower == "members" {
                        if op == "remove" {
                            if let Some(val) = operation.value.as_ref() {
                                let ids = extract_member_ids(val)?;
                                for id in ids {
                                    next_members.remove(&id);
                                    affected.insert(id);
                                }
                            } else {
                                affected.extend(next_members.iter().copied());
                                next_members.clear();
                            }
                        } else {
                            let val = operation
                                .value
                                .as_ref()
                                .ok_or_else(|| ScimError::bad("members value is required"))?;
                            let ids = extract_member_ids(val)?;
                            if op == "replace" {
                                affected.extend(next_members.iter().copied());
                                next_members = ids.into_iter().collect();
                                affected.extend(next_members.iter().copied());
                            } else {
                                affected.extend(ids.iter().copied());
                                next_members.extend(ids);
                            }
                        }
                    } else if let Some(member_id) = parse_member_remove_filter(&lower)
                        && op == "remove"
                    {
                        next_members.remove(&member_id);
                        affected.insert(member_id);
                    }
                }
            }
        }

        if next_members.len() > MAX_GROUP_MEMBERS {
            return Err(ScimError::bad("Group exceeds maximum member limit (2000)"));
        }
        let added: Vec<i32> = next_members.difference(&current_members).copied().collect();
        verify_members_exist(&tx, &added).await?;

        let updated_at: DateTime<Utc> = tx
            .query_one(
                "UPDATE scim_group SET display_name = $2, external_id = $3, updated_at = NOW()
                 WHERE id = $1 RETURNING updated_at",
                &[&group_id, &next_name, &next_ext],
            )
            .await
            .map_err(|error| {
                if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
                    ScimError::conflict("Group displayName or externalId is already in use")
                } else {
                    error.into()
                }
            })?
            .get(0);
        if next_members != current_members {
            let member_vec: Vec<i32> = next_members.iter().copied().collect();
            tx.execute(
                "DELETE FROM scim_group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?;
            if !member_vec.is_empty() {
                tx.execute(
                    "INSERT INTO scim_group_member(group_id, user_id)
                     SELECT $1, unnest($2::INT[])",
                    &[&group_id, &member_vec],
                )
                .await?;
            }
        }
        // Reconcile affected members AND all current members in case displayName/externalId changed.
        affected.extend(current_members);
        affected.extend(next_members);
        if active.allow_access_sync && !affected.is_empty() {
            let ids: Vec<i32> = affected.into_iter().collect();
            super::access::reconcile_group_access(
                &tx,
                &active.issuer,
                &ids,
                &active.role_mappings,
                &audit_ctx,
            )
            .await?;
        }
        let mut event = AuditEvent::system("user_security", "scim.group_update", "success")
            .resource("scim_group", group_id.to_string());
        event.metadata = json!({ "operation": "patch", "display_name": next_name });
        audit::write(&tx, &audit_ctx, &event)
            .await
            .map_err(|_| ScimError::unavailable("Failed to write audit log"))?;
        let mut members_map = load_group_members_batch(&tx, &[group_id], &ctx.base_url).await?;
        tx.commit().await?;
        Ok::<_, ScimError>(group_json(
            group_id,
            &next_name,
            next_ext.as_deref(),
            members_map.remove(&group_id).unwrap_or_default(),
            created_at,
            updated_at,
            &ctx.base_url,
        ))
    }
    .await;
    match result {
        Ok(body) => scim_json(StatusCode::OK, body),
        Err(error) => scim_error_response(&req, error),
    }
}

async fn delete_group(
    req: HttpRequest,
    pool: web::Data<Pool>,
    id: web::Path<String>,
) -> HttpResponse {
    if let Err(error) = authenticate(&req, &pool).await {
        return scim_error_response(&req, error);
    }
    let Ok(group_id) = Uuid::parse_str(&id) else {
        return scim_error_response(&req, ScimError::not_found("Group not found"));
    };
    let audit_ctx = AuditContext::from_request(&req);
    let result = async {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        lifecycle::config_lock(&tx)
            .await
            .map_err(|_| ScimError::unavailable("SSO configuration lock unavailable"))?;
        let active = super::recheck_scim_active(&tx).await?;
        let exists = tx
            .query_opt(
                "SELECT id FROM scim_group WHERE id = $1 AND issuer = $2 FOR UPDATE",
                &[&group_id, &active.issuer],
            )
            .await?;
        if exists.is_none() {
            return Err(ScimError::not_found("Group not found"));
        }
        let former_members: Vec<i32> = tx
            .query(
                "SELECT user_id FROM scim_group_member WHERE group_id = $1",
                &[&group_id],
            )
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        tx.execute("DELETE FROM scim_group WHERE id = $1", &[&group_id])
            .await?;
        if active.allow_access_sync && !former_members.is_empty() {
            super::access::reconcile_group_access(
                &tx,
                &active.issuer,
                &former_members,
                &active.role_mappings,
                &audit_ctx,
            )
            .await?;
        }
        let mut event = AuditEvent::system("user_security", "scim.group_delete", "success")
            .resource("scim_group", group_id.to_string());
        event.metadata = json!({ "former_member_count": former_members.len() });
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
