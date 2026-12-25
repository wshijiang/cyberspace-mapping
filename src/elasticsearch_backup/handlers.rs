//! Admin HTTP handlers for Elasticsearch backup management, snapshot details, SLM policies, and restore mode.
//! Deletion of Elasticsearch repositories, snapshots, or SLM policies is intentionally prohibited.

use actix_web::{HttpRequest, HttpResponse, Responder, get, post, put, web};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::access::ADMIN;
use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write_standalone};
use crate::elasticsearch::ElasticsearchService;
use crate::elasticsearch_backup::{
    ES_RESTORE_MODE_MESSAGE, ES_RESTORE_MODE_REQUIRED_CODE, ES_RESTORE_MODE_REQUIRED_MESSAGE,
    OnlineRestoreMode, compute_renamed_indices, generate_snapshot_name, is_managed_index,
    normalize_remark, parse_cluster_indices, parse_recovery_status, parse_repositories,
    parse_running_snapshots, parse_slm_policies, parse_slm_stats, parse_slm_status,
    parse_snapshot_detail, parse_snapshot_list,
    restore_mode::{
        ElasticsearchRestoreModeState, RestoreModeTransitionError, enter_runtime_restore_mode,
        exit_runtime_restore_mode, load_restore_mode_history, restore_mode_response,
    },
    validate_es_duration, validate_index_name, validate_index_or_pattern, validate_repository_name,
    validate_slm_policy_id, validate_slm_schedule, validate_slm_snapshot_name_pattern,
    validate_snapshot_name,
};
use crate::logs::write::error_logs_error;

const DEFAULT_HISTORY_LIMIT: i64 = 20;
const MAX_HISTORY_LIMIT: i64 = 100;

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/admin/backups/elasticsearch")
            .service(es_backup_summary)
            .service(list_es_cluster_indices)
            .service(list_es_snapshots)
            .service(get_es_snapshot_detail)
            .service(verify_es_repository)
            .service(create_es_snapshot)
            .service(restore_es_snapshot)
            .service(get_es_recovery_status)
            .service(list_es_slm_policies)
            .service(upsert_es_slm_policy)
            .service(execute_es_slm_policy)
            .service(start_es_slm)
            .service(stop_es_slm)
            .service(execute_es_slm_retention)
            .service(list_es_backup_jobs)
            .service(get_es_restore_mode)
            .service(enter_es_restore_mode)
            .service(exit_es_restore_mode)
            .service(list_es_restore_mode_history),
    );
}

fn require_admin(req: &HttpRequest, pool: &Pool, user: &UserBaseI, action: &str) -> bool {
    if user.role == ADMIN {
        return true;
    }
    let mut event = AuditEvent::user("authorization", action, "denied", user);
    event.response_status = Some(403);
    event.reason_code = Some("administrator_required".to_owned());
    let context = AuditContext::from_request(req);
    let pool = pool.clone();
    tokio::spawn(async move {
        write_standalone(&pool, &context, &event).await;
    });
    false
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CreateEsSnapshotRequest {
    #[serde(default)]
    snapshot_name: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    indices: Vec<String>,
    #[serde(default)]
    include_global_state: Option<bool>,
    #[serde(default)]
    remark: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpsertSlmPolicyRequest {
    repository: String,
    snapshot_name: String,
    schedule: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    indices: Vec<String>,
    #[serde(default)]
    ignore_unavailable: Option<bool>,
    #[serde(default)]
    include_global_state: Option<bool>,
    #[serde(default)]
    partial: Option<bool>,
    #[serde(default)]
    retention_enabled: Option<bool>,
    #[serde(default)]
    expire_after: Option<String>,
    #[serde(default)]
    min_count: Option<i64>,
    #[serde(default)]
    max_count: Option<i64>,
    #[serde(default)]
    remark: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RestoreEsSnapshotRequest {
    mode: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    indices: Vec<String>,
    #[serde(default)]
    rename_pattern: Option<String>,
    #[serde(default)]
    rename_replacement: Option<String>,
    #[serde(default)]
    include_aliases: Option<bool>,
    #[serde(default)]
    remark: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct RecoveryStatusQuery {
    indices: Option<String>,
    snapshot_only: Option<bool>,
    active_only: Option<bool>,
}

#[derive(Deserialize)]
pub(crate) struct JobListQuery {
    page: Option<i64>,
    page_size: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EnterRestoreModeRequest {
    reason: String,
}

#[derive(Deserialize)]
pub(crate) struct ExitRestoreModeRequest {
    revision: i64,
}

#[derive(Deserialize)]
pub(crate) struct HistoryQuery {
    limit: Option<i64>,
    offset: Option<i64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EsBackupJobResponse {
    id: Uuid,
    operation: String,
    repository: String,
    snapshot_name: Option<String>,
    scope: String,
    status: String,
    requested_by: Option<i32>,
    requested_by_name: Option<String>,
    remark: Option<String>,
    detail: Value,
    error_message: String,
    created_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

#[get("/summary")]
pub(crate) async fn es_backup_summary(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以管理 Elasticsearch 备份"}));
    }

    let restore_snapshot = restore_mode
        .refresh_from_database(pool.get_ref())
        .await
        .unwrap_or(restore_mode.snapshot().await);
    let runtime = elasticsearch.runtime();
    let config = elasticsearch.config_summary();
    let es_info = json!({
        "url": config.url,
        "expectedVersion": config.expected_version,
        "serverVersion": runtime.server_version,
        "connected": runtime.connected,
        "readReady": runtime.read_ready,
        "managedIndices": elasticsearch.managed_index_patterns(),
    });

    match elasticsearch.list_snapshot_repositories_admin().await {
        Ok(raw_repos) => {
            let repositories = parse_repositories(&raw_repos);
            let running_snapshots = elasticsearch
                .get_running_snapshots_status_admin()
                .await
                .map(|raw| parse_running_snapshots(&raw))
                .unwrap_or_default();
            let (slm_policies, slm_available, slm_status, slm_stats) =
                match elasticsearch.list_slm_policies_admin().await {
                    Ok(raw_policies) => {
                        let slm_status = elasticsearch
                            .get_slm_status_admin()
                            .await
                            .ok()
                            .map(|raw| parse_slm_status(&raw));
                        let (slm_stats, by_policy) = match elasticsearch.get_slm_stats_admin().await
                        {
                            Ok(raw_stats) => {
                                let (summary, map) = parse_slm_stats(&raw_stats);
                                (Some(summary), Some(map))
                            }
                            Err(_) => (None, None),
                        };
                        let policies = parse_slm_policies(&raw_policies, by_policy.as_ref());
                        (policies, true, slm_status, slm_stats)
                    }
                    Err(_) => (Vec::new(), false, None, None),
                };
            HttpResponse::Ok().json(json!({
                "success": true,
                "available": true,
                "blockedByRestoreMode": restore_snapshot.active,
                "canOnlineRestore": restore_snapshot.active,
                "canCreateSnapshot": !restore_snapshot.active,
                "deleteAllowed": false,
                "slmDeleteAllowed": false,
                "message": if restore_snapshot.active { Some(ES_RESTORE_MODE_MESSAGE) } else { None },
                "restoreMode": restore_snapshot,
                "elasticsearch": es_info,
                "repositories": repositories,
                "runningSnapshots": running_snapshots,
                "slmAvailable": slm_available,
                "slmStatus": slm_status,
                "slmStats": slm_stats,
                "slmPolicies": slm_policies,
            }))
        }
        Err(message) => HttpResponse::Ok().json(json!({
            "success": true,
            "available": false,
            "blockedByRestoreMode": restore_snapshot.active,
            "canOnlineRestore": restore_snapshot.active,
            "canCreateSnapshot": false,
            "deleteAllowed": false,
            "slmDeleteAllowed": false,
            "message": message,
            "restoreMode": restore_snapshot,
            "elasticsearch": es_info,
            "repositories": [],
            "runningSnapshots": [],
            "slmAvailable": false,
            "slmStatus": null,
            "slmStats": null,
            "slmPolicies": [],
        })),
    }
}

#[get("/indices")]
pub(crate) async fn list_es_cluster_indices(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看 Elasticsearch 索引列表"}));
    }
    let raw_indices = match elasticsearch.list_cluster_indices_admin().await {
        Ok(value) => value,
        Err(error) => {
            return HttpResponse::BadGateway().json(json!({
                "success": false,
                "message": format!("读取 Elasticsearch 索引列表失败：{error}")
            }));
        }
    };
    let raw_data_streams = elasticsearch.list_data_streams_admin().await.ok();
    let items = parse_cluster_indices(
        elasticsearch.config_summary(),
        &raw_indices,
        raw_data_streams.as_ref(),
    );
    HttpResponse::Ok().json(json!({
        "success": true,
        "items": items,
    }))
}

#[get("/repositories/{repository}/snapshots")]
pub(crate) async fn list_es_snapshots(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    repository: web::Path<String>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看 Elasticsearch 快照"}));
    }
    let repo_raw = repository.into_inner();
    let repo = match validate_repository_name(&repo_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    match elasticsearch.list_snapshots_admin(repo).await {
        Ok(raw) => {
            let items = parse_snapshot_list(repo, &raw);
            HttpResponse::Ok().json(json!({
                "success": true,
                "repository": repo,
                "deleteAllowed": false,
                "items": items,
            }))
        }
        Err(message) => HttpResponse::BadGateway().json(json!({
            "success": false,
            "message": format!("读取仓库 {repo} 的快照列表失败：{message}")
        })),
    }
}

#[get("/repositories/{repository}/snapshots/{snapshot}")]
pub(crate) async fn get_es_snapshot_detail(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    path: web::Path<(String, String)>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看 Elasticsearch 快照明细"}));
    }
    let (repo_raw, snap_raw) = path.into_inner();
    let repo = match validate_repository_name(&repo_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let snap = match validate_snapshot_name(&snap_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };

    let raw = match elasticsearch.get_snapshot_admin(repo, snap).await {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadGateway().json(json!({
                "success": false,
                "message": format!("读取快照 {snap} 明细失败：{message}")
            }));
        }
    };
    let status_raw = elasticsearch
        .get_snapshot_status_admin(repo, snap)
        .await
        .ok();
    let Some(detail) = parse_snapshot_detail(
        elasticsearch.config_summary(),
        repo,
        &raw,
        status_raw.as_ref(),
    ) else {
        return HttpResponse::NotFound()
            .json(json!({"success": false, "message": "快照不存在或未返回有效明细"}));
    };

    HttpResponse::Ok().json(json!({
        "success": true,
        "deleteAllowed": false,
        "data": detail,
    }))
}

#[post("/repositories/{repository}/verify")]
pub(crate) async fn verify_es_repository(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    repository: web::Path<String>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.repository.verify") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以校验 Elasticsearch 快照仓库"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let repo_raw = repository.into_inner();
    let repo = match validate_repository_name(&repo_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };

    let job_id = Uuid::now_v7();
    let result = elasticsearch.verify_snapshot_repository(repo).await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let nodes: Vec<Value> = value
                .get("nodes")
                .and_then(Value::as_object)
                .map(|map| {
                    map.iter()
                        .map(|(node_id, info)| {
                            json!({
                                "id": node_id,
                                "name": info.get("name").and_then(Value::as_str).unwrap_or(node_id),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let detail = json!({"nodes": nodes});
            let resp = HttpResponse::Ok().json(json!({
                "success": true,
                "jobId": job_id,
                "repository": repo,
                "nodes": detail["nodes"],
                "message": "快照仓库校验通过",
            }));
            ("succeeded", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("快照仓库校验失败：{error}")
            }));
            ("failed", json!({}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "verify",
        repo,
        None,
        "managed",
        status,
        user.id,
        None,
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.repository.verify",
        if status == "succeeded" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_snapshot_repository", repo.to_owned());
    event.response_status = Some(response.status().as_u16());
    event.metadata = json!({"job_id": job_id, "repository": repo});
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/repositories/{repository}/snapshots")]
pub(crate) async fn create_es_snapshot(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    repository: web::Path<String>,
    body: web::Json<CreateEsSnapshotRequest>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.snapshot.create") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以创建 Elasticsearch 快照"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let repo_raw = repository.into_inner();
    let repo = match validate_repository_name(&repo_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let generated_name;
    let snapshot_name = match body
        .snapshot_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => match validate_snapshot_name(value) {
            Ok(valid) => valid,
            Err(message) => {
                return HttpResponse::BadRequest()
                    .json(json!({"success": false, "message": message}));
            }
        },
        None => {
            generated_name = generate_snapshot_name();
            generated_name.as_str()
        }
    };
    let scope = match body.scope.as_deref().unwrap_or("managed") {
        "managed" => "managed",
        "all" => "all",
        "selected" => "selected",
        _ => {
            return HttpResponse::BadRequest().json(
                json!({"success": false, "message": "scope 必须是 managed、all 或 selected"}),
            );
        }
    };
    let selected_indices: Vec<String> = if scope == "selected" {
        if body.indices.is_empty() {
            return HttpResponse::BadRequest()
                .json(json!({"success": false, "message": "请选择至少一个要备份的索引或数据流"}));
        }
        let mut selected = Vec::with_capacity(body.indices.len());
        let mut seen = std::collections::HashSet::with_capacity(body.indices.len());
        for raw_idx in &body.indices {
            let valid = match validate_index_or_pattern(raw_idx) {
                Ok(value) => value,
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success": false, "message": message}));
                }
            };
            if seen.insert(valid.to_owned()) {
                selected.push(valid.to_owned());
            }
        }
        selected
    } else {
        Vec::new()
    };
    let remark = match normalize_remark(body.remark.as_deref()) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let include_global_state = body.include_global_state.unwrap_or(false);

    let mut payload = json!({
        "ignore_unavailable": true,
        "include_global_state": include_global_state,
        "partial": false,
        "metadata": {
            "source": "cyberspace-mapping",
            "scope": scope,
            "requested_by": user.username,
            "remark": remark,
        }
    });
    if scope == "managed" {
        let indices = elasticsearch.managed_index_patterns().join(",");
        payload["indices"] = Value::String(indices);
    } else if scope == "selected" {
        payload["indices"] = Value::String(selected_indices.join(","));
    }

    let job_id = Uuid::now_v7();
    let result = elasticsearch
        .create_snapshot(repo, snapshot_name, &payload)
        .await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let detail = json!({
                "accepted": value.get("accepted").and_then(Value::as_bool).unwrap_or(true),
                "includeGlobalState": include_global_state,
                "indices": payload.get("indices").cloned().unwrap_or(Value::String("*".to_owned())),
            });
            let resp = HttpResponse::Accepted().json(json!({
                "success": true,
                "jobId": job_id,
                "repository": repo,
                "snapshotName": snapshot_name,
                "message": "Elasticsearch 快照任务已提交",
            }));
            ("submitted", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("创建 Elasticsearch 快照失败：{error}")
            }));
            ("failed", json!({}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "snapshot",
        repo,
        Some(snapshot_name),
        scope,
        status,
        user.id,
        remark.as_deref(),
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.snapshot.create",
        if status == "submitted" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_snapshot", format!("{repo}/{snapshot_name}"));
    event.response_status = Some(response.status().as_u16());
    event.changes = Some(json!({
        "repository": repo,
        "snapshot": snapshot_name,
        "scope": scope,
        "include_global_state": include_global_state,
        "remark": remark,
    }));
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/repositories/{repository}/snapshots/{snapshot}/restore")]
pub(crate) async fn restore_es_snapshot(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    path: web::Path<(String, String)>,
    body: web::Json<RestoreEsSnapshotRequest>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.snapshot.restore") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以执行 Elasticsearch 在线恢复"}));
    }
    let restore_snapshot = restore_mode
        .refresh_from_database(pool.get_ref())
        .await
        .unwrap_or(restore_mode.snapshot().await);
    if !restore_snapshot.active {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "code": ES_RESTORE_MODE_REQUIRED_CODE,
            "message": ES_RESTORE_MODE_REQUIRED_MESSAGE,
        }));
    }

    let (repo_raw, snap_raw) = path.into_inner();
    let repo = match validate_repository_name(&repo_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let snap = match validate_snapshot_name(&snap_raw) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let mode = match OnlineRestoreMode::parse(&body.mode) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let scope = match body.scope.as_deref().unwrap_or("managed") {
        "managed" => "managed",
        "selected" => "selected",
        _ => {
            return HttpResponse::BadRequest()
                .json(json!({"success": false, "message": "scope 必须是 managed 或 selected"}));
        }
    };
    let remark = match normalize_remark(body.remark.as_deref()) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let include_aliases = body.include_aliases.unwrap_or(false);

    // Load actual snapshot metadata from ES to validate state and exact index list.
    let raw_snapshot = match elasticsearch.get_snapshot_admin(repo, snap).await {
        Ok(value) => value,
        Err(error) => {
            return HttpResponse::BadGateway().json(json!({
                "success": false,
                "message": format!("读取快照 {snap} 信息失败：{error}")
            }));
        }
    };
    let Some(detail) =
        parse_snapshot_detail(elasticsearch.config_summary(), repo, &raw_snapshot, None)
    else {
        return HttpResponse::NotFound()
            .json(json!({"success": false, "message": "快照不存在或未返回有效元数据"}));
    };
    if !matches!(detail.state.as_str(), "SUCCESS" | "PARTIAL") {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "message": format!("快照状态为 {}，仅允许恢复 SUCCESS 或 PARTIAL 状态的快照", detail.state)
        }));
    }

    let snapshot_indices_set: std::collections::HashSet<&str> =
        detail.indices.iter().map(String::as_str).collect();
    let mut skipped_data_stream_indices = Vec::new();
    let target_indices: Vec<String> = if scope == "selected" {
        if body.indices.is_empty() {
            return HttpResponse::BadRequest()
                .json(json!({"success": false, "message": "请至少选择一个要恢复的索引"}));
        }
        let mut selected = Vec::with_capacity(body.indices.len());
        let mut seen = std::collections::HashSet::with_capacity(body.indices.len());
        for raw_idx in &body.indices {
            let idx = match validate_index_name(raw_idx) {
                Ok(value) => value,
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success": false, "message": message}));
                }
            };
            if !snapshot_indices_set.contains(idx) {
                return HttpResponse::BadRequest().json(json!({
                    "success": false,
                    "message": format!("索引 {idx} 不在快照 {snap} 中")
                }));
            }
            if mode == OnlineRestoreMode::CloseAndRestore && idx.starts_with(".ds-") {
                return HttpResponse::BadRequest().json(json!({
                    "success": false,
                    "message": format!("索引 {idx} 是数据流底层索引，Elasticsearch 不支持关闭后原位恢复；请改用「重命名恢复」")
                }));
            }
            if seen.insert(idx.to_owned()) {
                selected.push(idx.to_owned());
            }
        }
        selected
    } else {
        let mut managed = Vec::new();
        for idx in &detail.indices {
            if !is_managed_index(elasticsearch.config_summary(), idx) {
                continue;
            }
            if idx.starts_with(".ds-") {
                skipped_data_stream_indices.push(idx.clone());
                continue;
            }
            managed.push(idx.clone());
        }
        managed
    };

    if target_indices.is_empty() {
        return HttpResponse::BadRequest().json(json!({
            "success": false,
            "message": "快照中未找到可恢复的目标常规索引（数据流底层索引请使用「重命名恢复」并手动勾选）"
        }));
    }

    let mut closed_indices = Vec::new();
    let mut restored_indices = target_indices.clone();
    let mut restore_payload = json!({
        "indices": target_indices.join(","),
        "ignore_unavailable": true,
        "include_global_state": false,
        "include_aliases": include_aliases,
    });

    match mode {
        OnlineRestoreMode::CloseAndRestore => {
            let existing = match elasticsearch
                .list_existing_indices_admin(&target_indices)
                .await
            {
                Ok(list) => list,
                Err(error) => {
                    return HttpResponse::BadGateway().json(json!({
                        "success": false,
                        "message": format!("检查目标索引当前状态失败：{error}")
                    }));
                }
            };
            let open_indices: Vec<String> = existing
                .into_iter()
                .filter(|(_, status)| status.eq_ignore_ascii_case("open"))
                .map(|(index, _)| index)
                .collect();
            if !open_indices.is_empty() {
                if let Err(error) = elasticsearch.close_indices_for_restore(&open_indices).await {
                    return HttpResponse::BadGateway().json(json!({
                        "success": false,
                        "message": format!("关闭现有索引失败，已中止恢复：{error}")
                    }));
                }
                closed_indices = open_indices;
            }
        }
        OnlineRestoreMode::RenameRestore => {
            let pattern = body.rename_pattern.as_deref().unwrap_or("");
            let replacement = body.rename_replacement.as_deref().unwrap_or("");
            let pairs = match compute_renamed_indices(&target_indices, pattern, replacement) {
                Ok(pairs) => pairs,
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success": false, "message": message}));
                }
            };
            let renamed_targets: Vec<String> =
                pairs.iter().map(|(_, renamed)| renamed.clone()).collect();
            let existing = match elasticsearch
                .list_existing_indices_admin(&renamed_targets)
                .await
            {
                Ok(list) => list,
                Err(error) => {
                    return HttpResponse::BadGateway().json(json!({
                        "success": false,
                        "message": format!("检查重命名目标索引是否存在失败：{error}")
                    }));
                }
            };
            if !existing.is_empty() {
                let conflicts: Vec<String> = existing.into_iter().map(|(name, _)| name).collect();
                return HttpResponse::Conflict().json(json!({
                    "success": false,
                    "message": format!("重命名目标索引已存在，为避免覆盖已中止恢复：{}", conflicts.join(", "))
                }));
            }
            restored_indices = renamed_targets;
            restore_payload["rename_pattern"] = Value::String(pattern.trim().to_owned());
            restore_payload["rename_replacement"] = Value::String(replacement.trim().to_owned());
        }
    }

    let job_id = Uuid::now_v7();
    let result = elasticsearch
        .restore_snapshot_in_restore_mode(repo, snap, &restore_payload)
        .await;
    let (status, job_detail, error_message, response) = match result {
        Ok(value) => {
            let detail_json = json!({
                "mode": mode.as_str(),
                "accepted": value.get("accepted").and_then(Value::as_bool).unwrap_or(true),
                "targetIndices": target_indices,
                "restoredIndices": restored_indices,
                "closedIndices": closed_indices,
                "skippedDataStreamIndices": skipped_data_stream_indices,
                "renamePattern": restore_payload.get("rename_pattern"),
                "renameReplacement": restore_payload.get("rename_replacement"),
                "includeAliases": include_aliases,
            });
            let resp = HttpResponse::Accepted().json(json!({
                "success": true,
                "jobId": job_id,
                "repository": repo,
                "snapshot": snap,
                "mode": mode.as_str(),
                "targetIndices": detail_json["targetIndices"],
                "restoredIndices": detail_json["restoredIndices"],
                "closedIndices": detail_json["closedIndices"],
                "skippedDataStreamIndices": detail_json["skippedDataStreamIndices"],
                "message": "Elasticsearch 在线恢复任务已提交，请在「恢复状态明细」中跟踪分片恢复进度",
            }));
            ("submitted", detail_json, String::new(), resp)
        }
        Err(error) => {
            let detail_json = json!({
                "mode": mode.as_str(),
                "targetIndices": target_indices,
                "restoredIndices": restored_indices,
                "closedIndices": closed_indices,
                "skippedDataStreamIndices": skipped_data_stream_indices,
            });
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("提交 Elasticsearch 在线恢复失败：{error}")
            }));
            ("failed", detail_json, error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "restore",
        repo,
        Some(snap),
        scope,
        status,
        user.id,
        remark.as_deref(),
        &job_detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.snapshot.restore",
        if status == "submitted" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_snapshot", format!("{repo}/{snap}"));
    event.response_status = Some(response.status().as_u16());
    event.changes = Some(job_detail);
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[get("/recovery")]
pub(crate) async fn get_es_recovery_status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    query: web::Query<RecoveryStatusQuery>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden().json(
            json!({"success": false, "message": "仅管理员可以查看 Elasticsearch 恢复状态明细"}),
        );
    }
    let snapshot_only = query.snapshot_only.unwrap_or(true);
    let active_only = query.active_only.unwrap_or(false);
    let mut parsed_indices = Vec::new();
    if let Some(raw_indices) = query.indices.as_deref() {
        for item in raw_indices
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match validate_index_name(item) {
                Ok(valid) => parsed_indices.push(valid.to_owned()),
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success": false, "message": message}));
                }
            }
        }
    }
    let filter_slice = (!parsed_indices.is_empty()).then_some(parsed_indices.as_slice());
    let raw_recovery = match elasticsearch
        .get_recovery_status_admin(filter_slice, active_only)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            return HttpResponse::BadGateway().json(json!({
                "success": false,
                "message": format!("读取 Elasticsearch 恢复状态明细失败：{error}")
            }));
        }
    };
    let raw_health = elasticsearch
        .get_indices_health_admin(filter_slice)
        .await
        .ok();
    let data = parse_recovery_status(&raw_recovery, raw_health.as_ref(), snapshot_only);
    HttpResponse::Ok().json(json!({
        "success": true,
        "data": data,
    }))
}

#[get("/slm/policies")]
pub(crate) async fn list_es_slm_policies(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看 SLM 定时快照策略"}));
    }
    let raw_policies = match elasticsearch.list_slm_policies_admin().await {
        Ok(value) => value,
        Err(error) => {
            return HttpResponse::BadGateway().json(json!({
                "success": false,
                "message": format!("读取 SLM 策略列表失败：{error}")
            }));
        }
    };
    let slm_status = elasticsearch
        .get_slm_status_admin()
        .await
        .ok()
        .map(|raw| parse_slm_status(&raw));
    let (slm_stats, by_policy) = match elasticsearch.get_slm_stats_admin().await {
        Ok(raw_stats) => {
            let (summary, map) = parse_slm_stats(&raw_stats);
            (Some(summary), Some(map))
        }
        Err(_) => (None, None),
    };
    let items = parse_slm_policies(&raw_policies, by_policy.as_ref());
    HttpResponse::Ok().json(json!({
        "success": true,
        "slmDeleteAllowed": false,
        "slmStatus": slm_status,
        "slmStats": slm_stats,
        "items": items,
    }))
}

#[put("/slm/policies/{policy_id}")]
pub(crate) async fn upsert_es_slm_policy(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    policy_id: web::Path<String>,
    body: web::Json<UpsertSlmPolicyRequest>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.slm.upsert") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以管理 SLM 定时快照策略"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }

    let raw_id = policy_id.into_inner();
    let policy_name = match validate_slm_policy_id(&raw_id) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let repository = match validate_repository_name(&body.repository) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let snapshot_name = match validate_slm_snapshot_name_pattern(&body.snapshot_name) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let schedule = match validate_slm_schedule(&body.schedule) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let scope = match body.scope.as_deref().unwrap_or("managed") {
        "managed" => "managed",
        "all" => "all",
        "selected" => "selected",
        _ => {
            return HttpResponse::BadRequest().json(
                json!({"success": false, "message": "scope 必须是 managed、all 或 selected"}),
            );
        }
    };
    let config_indices: Vec<String> = match scope {
        "managed" => elasticsearch.managed_index_patterns(),
        "all" => vec!["*".to_owned()],
        "selected" => {
            if body.indices.is_empty() {
                return HttpResponse::BadRequest().json(
                    json!({"success": false, "message": "请选择或填写至少一个索引或通配符模式"}),
                );
            }
            let mut selected = Vec::with_capacity(body.indices.len());
            let mut seen = std::collections::HashSet::with_capacity(body.indices.len());
            for raw_idx in &body.indices {
                let valid = match validate_index_or_pattern(raw_idx) {
                    Ok(value) => value,
                    Err(message) => {
                        return HttpResponse::BadRequest()
                            .json(json!({"success": false, "message": message}));
                    }
                };
                if seen.insert(valid.to_owned()) {
                    selected.push(valid.to_owned());
                }
            }
            selected
        }
        _ => unreachable!(),
    };
    let remark = match normalize_remark(body.remark.as_deref()) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };
    let ignore_unavailable = body.ignore_unavailable.unwrap_or(true);
    let include_global_state = body.include_global_state.unwrap_or(false);
    let partial = body.partial.unwrap_or(false);
    let retention_enabled = body.retention_enabled.unwrap_or(false);

    let retention_obj = if retention_enabled {
        let mut map = serde_json::Map::new();
        if let Some(raw_expire) = body
            .expire_after
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match validate_es_duration(raw_expire) {
                Ok(valid) => {
                    map.insert("expire_after".to_owned(), Value::String(valid.to_owned()));
                }
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success": false, "message": message}));
                }
            }
        }
        if let Some(min_count) = body.min_count {
            if !(1..=100_000).contains(&min_count) {
                return HttpResponse::BadRequest().json(
                    json!({"success": false, "message": "min_count 必须在 1 到 100000 之间"}),
                );
            }
            map.insert("min_count".to_owned(), json!(min_count));
        }
        if let Some(max_count) = body.max_count {
            if !(1..=100_000).contains(&max_count) {
                return HttpResponse::BadRequest().json(
                    json!({"success": false, "message": "max_count 必须在 1 到 100000 之间"}),
                );
            }
            if let Some(min_count) = body.min_count
                && max_count < min_count
            {
                return HttpResponse::BadRequest()
                    .json(json!({"success": false, "message": "max_count 不能小于 min_count"}));
            }
            map.insert("max_count".to_owned(), json!(max_count));
        }
        if map.is_empty() {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "message": "启用保留期清理策略时，至少需配置 expire_after、min_count 或 max_count 中的一项"
            }));
        }
        Some(Value::Object(map))
    } else {
        None
    };

    let mut payload = json!({
        "name": snapshot_name,
        "schedule": schedule,
        "repository": repository,
        "config": {
            "indices": config_indices,
            "ignore_unavailable": ignore_unavailable,
            "include_global_state": include_global_state,
            "partial": partial,
            "metadata": {
                "source": "cyberspace-mapping",
                "scope": scope,
                "updated_by": user.username,
                "remark": remark,
            }
        }
    });
    if let Some(retention) = &retention_obj {
        payload["retention"] = retention.clone();
    }

    let job_id = Uuid::now_v7();
    let result = elasticsearch.put_slm_policy(policy_name, &payload).await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let detail = json!({
                "policyId": policy_name,
                "schedule": schedule,
                "snapshotName": snapshot_name,
                "indices": config_indices,
                "ignoreUnavailable": ignore_unavailable,
                "includeGlobalState": include_global_state,
                "partial": partial,
                "retention": retention_obj,
                "acknowledged": value.get("acknowledged").and_then(Value::as_bool).unwrap_or(true),
            });
            let resp = HttpResponse::Ok().json(json!({
                "success": true,
                "jobId": job_id,
                "policyId": policy_name,
                "message": format!("SLM 策略 {policy_name} 已保存"),
            }));
            ("succeeded", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("保存 SLM 策略失败：{error}")
            }));
            ("failed", json!({"policyId": policy_name}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "slm_upsert",
        repository,
        Some(policy_name),
        scope,
        status,
        user.id,
        remark.as_deref(),
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.slm.upsert",
        if status == "succeeded" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_slm_policy", policy_name.to_owned());
    event.response_status = Some(response.status().as_u16());
    event.changes = Some(detail);
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/slm/policies/{policy_id}/execute")]
pub(crate) async fn execute_es_slm_policy(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    policy_id: web::Path<String>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.slm.execute") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以执行 SLM 策略"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let raw_id = policy_id.into_inner();
    let policy_name = match validate_slm_policy_id(&raw_id) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({"success": false, "message": message}));
        }
    };

    let job_id = Uuid::now_v7();
    let result = elasticsearch.execute_slm_policy(policy_name).await;
    let (status, snapshot_name, detail, error_message, response) = match result {
        Ok(value) => {
            let snap = value
                .get("snapshot_name")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let detail = json!({
                "policyId": policy_name,
                "snapshotName": snap,
            });
            let resp = HttpResponse::Accepted().json(json!({
                "success": true,
                "jobId": job_id,
                "policyId": policy_name,
                "snapshotName": detail["snapshotName"],
                "message": format!("SLM 策略 {policy_name} 已触发执行"),
            }));
            ("submitted", snap, detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("执行 SLM 策略失败：{error}")
            }));
            (
                "failed",
                None,
                json!({"policyId": policy_name}),
                error,
                resp,
            )
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "slm_execute",
        policy_name,
        snapshot_name.as_deref(),
        "slm",
        status,
        user.id,
        None,
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.slm.execute",
        if status == "submitted" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_slm_policy", policy_name.to_owned());
    event.response_status = Some(response.status().as_u16());
    event.changes = Some(detail);
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/slm/start")]
pub(crate) async fn start_es_slm(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.slm.start") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以启动 SLM 服务"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let job_id = Uuid::now_v7();
    let result = elasticsearch.start_slm().await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let detail = json!({"acknowledged": value.get("acknowledged").and_then(Value::as_bool).unwrap_or(true)});
            let resp = HttpResponse::Ok().json(json!({
                "success": true,
                "jobId": job_id,
                "message": "SLM 定时快照服务已启动",
            }));
            ("succeeded", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("启动 SLM 服务失败：{error}")
            }));
            ("failed", json!({}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "slm_start",
        "_slm",
        None,
        "slm",
        status,
        user.id,
        None,
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.slm.start",
        if status == "succeeded" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_slm", "service".to_owned());
    event.response_status = Some(response.status().as_u16());
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/slm/stop")]
pub(crate) async fn stop_es_slm(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.slm.stop") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以暂停 SLM 服务"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let job_id = Uuid::now_v7();
    let result = elasticsearch.stop_slm().await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let detail = json!({"acknowledged": value.get("acknowledged").and_then(Value::as_bool).unwrap_or(true)});
            let resp = HttpResponse::Ok().json(json!({
                "success": true,
                "jobId": job_id,
                "message": "SLM 定时快照服务已暂停",
            }));
            ("succeeded", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("暂停 SLM 服务失败：{error}")
            }));
            ("failed", json!({}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "slm_stop",
        "_slm",
        None,
        "slm",
        status,
        user.id,
        None,
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.slm.stop",
        if status == "succeeded" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_slm", "service".to_owned());
    event.response_status = Some(response.status().as_u16());
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[post("/slm/execute-retention")]
pub(crate) async fn execute_es_slm_retention(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(
        &req,
        pool.get_ref(),
        &user,
        "backup.es.slm.execute_retention",
    ) {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以触发 SLM 保留期清理"}));
    }
    if restore_mode.is_active() {
        let snapshot = restore_mode.snapshot().await;
        return restore_mode_response(Some(&snapshot));
    }
    let job_id = Uuid::now_v7();
    let result = elasticsearch.execute_slm_retention().await;
    let (status, detail, error_message, response) = match result {
        Ok(value) => {
            let detail = json!({"acknowledged": value.get("acknowledged").and_then(Value::as_bool).unwrap_or(true)});
            let resp = HttpResponse::Accepted().json(json!({
                "success": true,
                "jobId": job_id,
                "message": "已提交 SLM 保留期清理任务，Elasticsearch 将按各策略 retention 规则清理过期快照",
            }));
            ("submitted", detail, String::new(), resp)
        }
        Err(error) => {
            let resp = HttpResponse::BadGateway().json(json!({
                "success": false,
                "jobId": job_id,
                "message": format!("触发 SLM 保留期清理失败：{error}")
            }));
            ("failed", json!({}), error, resp)
        }
    };

    record_es_backup_job(
        pool.get_ref(),
        job_id,
        "slm_execute_retention",
        "_slm",
        None,
        "slm",
        status,
        user.id,
        None,
        &detail,
        &error_message,
    )
    .await;

    let context = AuditContext::from_request(&req);
    let mut event = AuditEvent::user(
        "backup",
        "backup.es.slm.execute_retention",
        if status == "submitted" {
            "success"
        } else {
            "failure"
        },
        &user,
    )
    .resource("es_slm", "retention".to_owned());
    event.response_status = Some(response.status().as_u16());
    write_standalone(pool.get_ref(), &context, &event).await;

    response
}

#[get("/jobs")]
pub(crate) async fn list_es_backup_jobs(
    req: HttpRequest,
    pool: web::Data<Pool>,
    query: web::Query<JobListQuery>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.query") {
        return HttpResponse::Forbidden().finish();
    }
    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = (page - 1) * page_size;
    let client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error_logs_error(
                &req,
                "EsBackupJobPoolError",
                "database_operation",
                &error_value,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let total: i64 = match client
        .query_one("SELECT COUNT(*) FROM elasticsearch_backup_job", &[])
        .await
    {
        Ok(row) => row.get(0),
        Err(error_value) => {
            error_logs_error(
                &req,
                "EsBackupJobQueryError",
                "database_operation",
                &error_value,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let rows = match client
        .query(
            "SELECT j.id, j.operation, j.repository, j.snapshot_name, j.scope, j.status, \
                    j.requested_by, u.username AS requested_by_name, j.remark, j.detail, \
                    j.error_message, j.created_at, j.finished_at \
             FROM elasticsearch_backup_job j LEFT JOIN users u ON u.id = j.requested_by \
             ORDER BY j.created_at DESC LIMIT $1 OFFSET $2",
            &[&page_size, &offset],
        )
        .await
    {
        Ok(rows) => rows,
        Err(error_value) => {
            error_logs_error(
                &req,
                "EsBackupJobQueryError",
                "database_operation",
                &error_value,
            );
            return HttpResponse::InternalServerError().finish();
        }
    };
    let items: Vec<_> = rows
        .into_iter()
        .map(|row| EsBackupJobResponse {
            id: row.get("id"),
            operation: row.get("operation"),
            repository: row.get("repository"),
            snapshot_name: row.get("snapshot_name"),
            scope: row.get("scope"),
            status: row.get("status"),
            requested_by: row.get("requested_by"),
            requested_by_name: row.get("requested_by_name"),
            remark: row.get("remark"),
            detail: row.get("detail"),
            error_message: row.get("error_message"),
            created_at: row.get("created_at"),
            finished_at: row.get("finished_at"),
        })
        .collect();
    HttpResponse::Ok().json(json!({
        "success": true,
        "items": items,
        "pagination": {"page": page, "pageSize": page_size, "total": total},
    }))
}

#[get("/restore-mode")]
pub(crate) async fn get_es_restore_mode(
    req: HttpRequest,
    pool: web::Data<Pool>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.restore_mode.query") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以查看备份恢复模式状态"}));
    }
    match restore_mode.refresh_from_database(pool.get_ref()).await {
        Ok(snapshot) => HttpResponse::Ok().json(json!({
            "success": true,
            "data": snapshot,
        })),
        Err(error_value) => {
            tracing::error!(event = "EsRestoreModeReadError", error = %error_value);
            HttpResponse::ServiceUnavailable()
                .json(json!({"success": false, "message": "读取备份恢复模式状态失败"}))
        }
    }
}

#[post("/restore-mode/enter")]
pub(crate) async fn enter_es_restore_mode(
    req: HttpRequest,
    pool: web::Data<Pool>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    body: web::Json<EnterRestoreModeRequest>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.restore_mode.enter") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以进入 ES 备份恢复模式"}));
    }
    let context = AuditContext::from_request(&req);
    match enter_runtime_restore_mode(
        pool.get_ref(),
        "web",
        &body.reason,
        Some(user.id),
        &user.username,
        &context,
        "backup.es.restore_mode.enter",
        Some(&user),
    )
    .await
    {
        Ok(record) => {
            restore_mode.replace_runtime(record).await;
            let snapshot = restore_mode.snapshot().await;
            HttpResponse::Ok().json(json!({
                "success": true,
                "message": "已进入 Elasticsearch 备份恢复模式，所有与 ES 相关的操作均已禁止",
                "data": snapshot,
            }))
        }
        Err(RestoreModeTransitionError::InvalidReason(message)) => {
            HttpResponse::BadRequest().json(json!({"success": false, "message": message}))
        }
        Err(RestoreModeTransitionError::AlreadyActive) => HttpResponse::Conflict().json(json!({
            "success": false,
            "message": "Elasticsearch 备份恢复模式（运行时开关）已经开启"
        })),
        Err(RestoreModeTransitionError::Database(message)) => {
            tracing::error!(event = "EsRestoreModeEnterError", %message);
            HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "进入备份恢复模式失败"}))
        }
        Err(RestoreModeTransitionError::NotActive | RestoreModeTransitionError::Conflict) => {
            HttpResponse::Conflict()
                .json(json!({"success": false, "message": "状态已变更，请刷新后重试"}))
        }
    }
}

#[post("/restore-mode/exit")]
pub(crate) async fn exit_es_restore_mode(
    req: HttpRequest,
    pool: web::Data<Pool>,
    elasticsearch: web::Data<ElasticsearchService>,
    restore_mode: web::Data<ElasticsearchRestoreModeState>,
    body: web::Json<ExitRestoreModeRequest>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.restore_mode.exit") {
        return HttpResponse::Forbidden()
            .json(json!({"success": false, "message": "仅管理员可以退出 ES 备份恢复模式"}));
    }
    let context = AuditContext::from_request(&req);
    match exit_runtime_restore_mode(
        pool.get_ref(),
        "web",
        Some(body.revision),
        Some(user.id),
        &user.username,
        &context,
        "backup.es.restore_mode.exit",
        Some(&user),
    )
    .await
    {
        Ok(record) => {
            restore_mode.replace_runtime(record).await;
            let snapshot = restore_mode.snapshot().await;
            if snapshot.startup_locked {
                return HttpResponse::Ok().json(json!({
                    "success": true,
                    "reinitialized": false,
                    "message": "已关闭 Web/CLI 运行时开关，但当前仍被启动参数/配置文件/环境变量锁定；请移除对应配置后重启服务",
                    "data": snapshot,
                }));
            }
            let (reinitialized, reinit_warning) = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                elasticsearch.validate_scan_cutover(pool.get_ref()),
            )
            .await
            {
                Ok(Ok(())) => (true, None),
                Ok(Err(error)) => (false, Some(error)),
                Err(_) => (
                    false,
                    Some("重新校验 Elasticsearch 超时，后台将继续自动重试".to_owned()),
                ),
            };
            HttpResponse::Ok().json(json!({
                "success": true,
                "reinitialized": reinitialized,
                "warning": reinit_warning,
                "message": if reinitialized {
                    "已退出 Elasticsearch 备份恢复模式并完成索引校验，系统已恢复正常"
                } else {
                    "已退出 Elasticsearch 备份恢复模式，后台正在重新连接并校验索引"
                },
                "data": snapshot,
            }))
        }
        Err(RestoreModeTransitionError::NotActive) => {
            let snapshot = restore_mode.snapshot().await;
            if snapshot.startup_locked {
                HttpResponse::Conflict().json(json!({
                    "success": false,
                    "message": "当前备份恢复模式由启动参数/配置文件/环境变量锁定，无法在页面中关闭；请移除对应启动配置后重启服务",
                    "data": snapshot,
                }))
            } else {
                HttpResponse::Conflict().json(json!({
                    "success": false,
                    "message": "当前未处于 Elasticsearch 备份恢复模式",
                    "data": snapshot,
                }))
            }
        }
        Err(RestoreModeTransitionError::Conflict) => HttpResponse::Conflict().json(json!({
            "success": false,
            "message": "备份恢复模式状态已变化，请刷新后重试"
        })),
        Err(RestoreModeTransitionError::Database(message)) => {
            tracing::error!(event = "EsRestoreModeExitError", %message);
            HttpResponse::InternalServerError()
                .json(json!({"success": false, "message": "退出备份恢复模式失败"}))
        }
        Err(
            RestoreModeTransitionError::AlreadyActive
            | RestoreModeTransitionError::InvalidReason(_),
        ) => HttpResponse::Conflict()
            .json(json!({"success": false, "message": "状态已变更，请刷新后重试"})),
    }
}

#[get("/restore-mode/history")]
pub(crate) async fn list_es_restore_mode_history(
    req: HttpRequest,
    pool: web::Data<Pool>,
    query: web::Query<HistoryQuery>,
    user: UserBaseI,
) -> impl Responder {
    if !require_admin(&req, pool.get_ref(), &user, "backup.es.restore_mode.query") {
        return HttpResponse::Forbidden().finish();
    }
    let limit = query
        .limit
        .unwrap_or(DEFAULT_HISTORY_LIMIT)
        .clamp(1, MAX_HISTORY_LIMIT);
    let offset = query.offset.unwrap_or(0).max(0);
    match load_restore_mode_history(pool.get_ref(), limit, offset).await {
        Ok((items, total)) => HttpResponse::Ok().json(json!({
            "success": true,
            "data": {"items": items, "total": total},
        })),
        Err(error_value) => {
            tracing::error!(event = "EsRestoreModeHistoryError", error = %error_value);
            HttpResponse::InternalServerError().finish()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn record_es_backup_job(
    pool: &Pool,
    job_id: Uuid,
    operation: &str,
    repository: &str,
    snapshot_name: Option<&str>,
    scope: &str,
    status: &str,
    requested_by: i32,
    remark: Option<&str>,
    detail: &Value,
    error_message: &str,
) {
    let Ok(client) = pool.get().await else {
        tracing::error!(event = "EsBackupJobPoolError", %job_id);
        return;
    };
    if let Err(error) = client
        .execute(
            "INSERT INTO elasticsearch_backup_job \
             (id, operation, repository, snapshot_name, scope, status, requested_by, remark, detail, error_message, finished_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, NOW())",
            &[
                &job_id,
                &operation,
                &repository,
                &snapshot_name,
                &scope,
                &status,
                &requested_by,
                &remark,
                &detail,
                &error_message,
            ],
        )
        .await
    {
        tracing::error!(event = "EsBackupJobInsertError", %job_id, %error);
    }
}

#[cfg(test)]
mod tests {
    use super::configure;
    use actix_web::{App, http::StatusCode, test};

    #[actix_web::test]
    async fn delete_snapshot_repository_or_slm_policy_routes_do_not_exist() {
        let app = test::init_service(App::new().configure(configure)).await;
        for path in [
            "/api/admin/backups/elasticsearch/repositories/repo1",
            "/api/admin/backups/elasticsearch/repositories/repo1/snapshots/snap-1",
            "/api/admin/backups/elasticsearch/slm/policies/daily-policy",
            "/api/admin/backups/elasticsearch/jobs/00000000-0000-0000-0000-000000000001",
        ] {
            let response =
                test::call_service(&app, test::TestRequest::delete().uri(path).to_request()).await;
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                ),
                "DELETE {path} unexpectedly returned {}",
                response.status()
            );
        }
    }

    #[actix_web::test]
    async fn es_backup_scope_is_not_shadowed_by_pg_backup_scope_in_full_router() {
        use crate::backup::BackupManager;
        use crate::config::BackupConfig;
        use actix_web::{HttpMessage, dev::Service, web};

        let manager = BackupManager::new(
            BackupConfig {
                enabled: true,
                ..BackupConfig::default()
            },
            false,
        );
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(manager))
                .wrap_fn(|req, service| {
                    // Non-admin user triggers 403 inside ES backup handlers (proving routing reached
                    // the handler without needing a live PG pool or hitting PG backup middleware).
                    req.extensions_mut().insert(crate::admin::UserBaseI {
                        id: 2,
                        username: "viewer".into(),
                        role: crate::access::USER,
                        email: None,
                        limit_login: false,
                        enable_2fa: false,
                    });
                    service.call(req)
                })
                .configure(crate::http::configure),
        )
        .await;

        // PG backup scope must still reject when management_allowed=false.
        let pg_resp = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/admin/backups/summary")
                .to_request(),
        )
        .await;
        assert_eq!(pg_resp.status(), StatusCode::FORBIDDEN);
        let pg_body: serde_json::Value = test::read_body_json(pg_resp).await;
        assert_eq!(pg_body["code"], "backup_management_unavailable");

        // ES backup routes must be matched by the ES scope (not 404, not PG backup_management_unavailable).
        for path in [
            "/api/admin/backups/elasticsearch/summary",
            "/api/admin/backups/elasticsearch/indices",
            "/api/admin/backups/elasticsearch/slm/policies",
            "/api/admin/backups/elasticsearch/recovery",
            "/api/admin/backups/elasticsearch/restore-mode",
            "/api/admin/backups/elasticsearch/restore-mode/history",
            "/api/admin/backups/elasticsearch/jobs",
            "/api/admin/backups/elasticsearch/repositories/repo1/snapshots",
        ] {
            let resp =
                test::call_service(&app, test::TestRequest::get().uri(path).to_request()).await;
            assert_ne!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "GET {path} was shadowed and returned 404"
            );
            // Without Pool app_data, Actix returns 500 on missing extractor rather than 404 or PG 403;
            // either way it proves the ES handler route matched instead of the PG backup scope.
            if resp.status() == StatusCode::FORBIDDEN {
                let body: serde_json::Value = test::read_body_json(resp).await;
                assert_ne!(
                    body["code"], "backup_management_unavailable",
                    "GET {path} hit PG backup middleware"
                );
            }
        }
    }
}
