//! Elasticsearch backup/restore mode state, persistence, reconciler, and HTTP guard middleware.

use std::future::{Ready, ready};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use actix_web::{
    Error, HttpResponse,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::{Method, header},
    web,
};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use futures_util::future::LocalBoxFuture;
use serde::Serialize;
use serde_json::json;
use tokio::sync::RwLock;
use tokio_postgres::Row;
use tracing::{error, info};
use uuid::Uuid;

use crate::audit::{AuditContext, AuditEvent, write as write_audit};
use crate::elasticsearch::ElasticsearchService;
use crate::elasticsearch_backup::{
    ES_RESTORE_MODE_CODE, ES_RESTORE_MODE_HEADER, ES_RESTORE_MODE_MESSAGE,
};
use crate::logs::write::error_diagnostics;

pub const ENV_ES_RESTORE_MODE: &str = "NM__ELASTICSEARCH__RESTORE_MODE";
const RESTORE_MODE_RETRY_AFTER_SECONDS: u32 = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupRestoreSource {
    Cli,
    Env,
    Config,
}

impl StartupRestoreSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cli => "CLI 启动参数 (--elasticsearch-restore-mode)",
            Self::Env => "环境变量 (NM__ELASTICSEARCH__RESTORE_MODE=true)",
            Self::Config => "配置文件 (elasticsearch.restore_mode = true)",
        }
    }
}

/// Parses `NM__ELASTICSEARCH__RESTORE_MODE` when present in the process environment.
pub fn parse_env_restore_mode() -> std::io::Result<Option<bool>> {
    match std::env::var(ENV_ES_RESTORE_MODE) {
        Ok(value) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("环境变量 {ENV_ES_RESTORE_MODE} 必须是 true 或 false"),
            )),
        },
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("环境变量 {ENV_ES_RESTORE_MODE} 包含无效 UTF-8"),
        )),
    }
}

/// Determines whether startup arguments, environment variables, or config force restore mode.
pub fn resolve_startup_restore_source(
    cli_flag: bool,
    config_flag: bool,
    env_flag: Option<bool>,
) -> Option<StartupRestoreSource> {
    if cli_flag {
        Some(StartupRestoreSource::Cli)
    } else if env_flag == Some(true) {
        Some(StartupRestoreSource::Env)
    } else if config_flag && env_flag != Some(false) {
        Some(StartupRestoreSource::Config)
    } else {
        None
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeRestoreRecord {
    pub enabled: bool,
    pub session_id: Option<Uuid>,
    pub source: String,
    pub reason: String,
    pub started_at: Option<DateTime<Utc>>,
    pub started_by: Option<i32>,
    pub started_by_name: Option<String>,
    pub updated_at: DateTime<Utc>,
    pub exited_at: Option<DateTime<Utc>>,
    pub exited_by_name: Option<String>,
    pub revision: i64,
}

impl RuntimeRestoreRecord {
    pub(crate) fn from_row(row: &Row) -> Self {
        Self {
            enabled: row.get("enabled"),
            session_id: row.get("session_id"),
            source: row.get("source"),
            reason: row.get("reason"),
            started_at: row.get("started_at"),
            started_by: row.get("started_by"),
            started_by_name: row.get("started_by_name"),
            updated_at: row.get("updated_at"),
            exited_at: row.get("exited_at"),
            exited_by_name: row.get("exited_by_name"),
            revision: row.get("revision"),
        }
    }

    pub(crate) fn inactive() -> Self {
        Self {
            enabled: false,
            session_id: None,
            source: "none".to_owned(),
            reason: String::new(),
            started_at: None,
            started_by: None,
            started_by_name: None,
            updated_at: Utc::now(),
            exited_at: None,
            exited_by_name: None,
            revision: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreModeSnapshot {
    pub active: bool,
    pub startup_locked: bool,
    pub startup_source: Option<StartupRestoreSource>,
    pub runtime_enabled: bool,
    pub effective_sources: Vec<&'static str>,
    pub session_id: Option<Uuid>,
    pub source: String,
    pub reason: String,
    pub started_at: Option<DateTime<Utc>>,
    pub started_by_name: Option<String>,
    pub updated_at: DateTime<Utc>,
    pub exited_at: Option<DateTime<Utc>>,
    pub exited_by_name: Option<String>,
    pub revision: i64,
}

impl RestoreModeSnapshot {
    pub fn from_parts(
        startup_source: Option<StartupRestoreSource>,
        runtime: &RuntimeRestoreRecord,
    ) -> Self {
        let mut effective_sources = Vec::new();
        if let Some(source) = startup_source {
            effective_sources.push(match source {
                StartupRestoreSource::Cli => "cli_arg",
                StartupRestoreSource::Env => "env",
                StartupRestoreSource::Config => "config",
            });
        }
        if runtime.enabled {
            effective_sources.push(match runtime.source.as_str() {
                "cli" => "cli_manage",
                _ => "web",
            });
        }
        let active = startup_source.is_some() || runtime.enabled;
        let reason = if runtime.enabled && !runtime.reason.trim().is_empty() {
            runtime.reason.clone()
        } else if let Some(source) = startup_source {
            format!("通过{}进入备份恢复模式", source.label())
        } else {
            String::new()
        };
        let source = if runtime.enabled {
            runtime.source.clone()
        } else if let Some(startup) = startup_source {
            match startup {
                StartupRestoreSource::Cli => "cli_arg".to_owned(),
                StartupRestoreSource::Env => "env".to_owned(),
                StartupRestoreSource::Config => "config".to_owned(),
            }
        } else {
            "none".to_owned()
        };
        Self {
            active,
            startup_locked: startup_source.is_some(),
            startup_source,
            runtime_enabled: runtime.enabled,
            effective_sources,
            session_id: runtime.session_id,
            source,
            reason,
            started_at: runtime.started_at,
            started_by_name: runtime.started_by_name.clone(),
            updated_at: runtime.updated_at,
            exited_at: runtime.exited_at,
            exited_by_name: runtime.exited_by_name.clone(),
            revision: runtime.revision,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreModeHistoryItem {
    pub session_id: Uuid,
    pub source: String,
    pub reason: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub actual_duration_seconds: i64,
    pub started_by_username: String,
    pub ended_by_username: Option<String>,
    pub ended_source: Option<String>,
    pub in_progress: bool,
}

pub struct ElasticsearchRestoreModeState {
    startup_source: Option<StartupRestoreSource>,
    active: AtomicBool,
    runtime: RwLock<RuntimeRestoreRecord>,
    elasticsearch: Option<ElasticsearchService>,
}

impl ElasticsearchRestoreModeState {
    pub async fn from_database(
        pool: &Pool,
        startup_source: Option<StartupRestoreSource>,
        elasticsearch: ElasticsearchService,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let runtime = load_runtime_record(pool).await?;
        let active = startup_source.is_some() || runtime.enabled;
        elasticsearch.set_restore_mode_active(active);
        Ok(Self {
            startup_source,
            active: AtomicBool::new(active),
            runtime: RwLock::new(runtime),
            elasticsearch: Some(elasticsearch),
        })
    }

    #[cfg(test)]
    pub fn for_test(active: bool, startup_source: Option<StartupRestoreSource>) -> Self {
        let mut record = RuntimeRestoreRecord::inactive();
        record.enabled = active && startup_source.is_none();
        if record.enabled {
            record.source = "web".to_owned();
            record.reason = "test restore mode".to_owned();
        }
        Self {
            startup_source,
            active: AtomicBool::new(active || startup_source.is_some()),
            runtime: RwLock::new(record),
            elasticsearch: None,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    pub fn startup_source(&self) -> Option<StartupRestoreSource> {
        self.startup_source
    }

    pub async fn snapshot(&self) -> RestoreModeSnapshot {
        let runtime = self.runtime.read().await;
        RestoreModeSnapshot::from_parts(self.startup_source, &runtime)
    }

    pub async fn replace_runtime(&self, record: RuntimeRestoreRecord) {
        let active = self.startup_source.is_some() || record.enabled;
        {
            let mut current = self.runtime.write().await;
            if record.revision >= current.revision {
                *current = record;
            }
        }
        let previous = self.active.swap(active, Ordering::AcqRel);
        if let Some(elasticsearch) = &self.elasticsearch {
            elasticsearch.set_restore_mode_active(active);
        }
        if previous != active {
            info!(
                event = "ElasticsearchRestoreModeChanged",
                active,
                startup_locked = self.startup_source.is_some(),
                "Elasticsearch 备份恢复模式状态已切换"
            );
        }
    }

    pub async fn refresh_from_database(
        &self,
        pool: &Pool,
    ) -> Result<RestoreModeSnapshot, Box<dyn std::error::Error + Send + Sync>> {
        let record = load_runtime_record(pool).await?;
        let snapshot = RestoreModeSnapshot::from_parts(self.startup_source, &record);
        self.replace_runtime(record).await;
        Ok(snapshot)
    }
}

pub async fn load_runtime_record(
    pool: &Pool,
) -> Result<RuntimeRestoreRecord, Box<dyn std::error::Error + Send + Sync>> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT enabled, session_id, source, reason, started_at, started_by, started_by_name, \
             updated_at, exited_at, exited_by_name, revision \
             FROM elasticsearch_restore_mode_state WHERE singleton = TRUE",
            &[],
        )
        .await?;
    Ok(row
        .as_ref()
        .map(RuntimeRestoreRecord::from_row)
        .unwrap_or_else(RuntimeRestoreRecord::inactive))
}

#[derive(Debug)]
pub enum RestoreModeTransitionError {
    AlreadyActive,
    NotActive,
    Conflict,
    InvalidReason(&'static str),
    Database(String),
}

pub fn validate_reason(reason: &str) -> Result<String, &'static str> {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err("请输入进入备份恢复模式的说明");
    }
    if trimmed.chars().count() > 500 {
        return Err("说明不能超过 500 个字符");
    }
    Ok(trimmed.to_owned())
}

#[allow(clippy::too_many_arguments)]
pub async fn enter_runtime_restore_mode(
    pool: &Pool,
    source: &'static str,
    reason: &str,
    actor_id: Option<i32>,
    actor_username: &str,
    audit_context: &AuditContext,
    audit_action: &'static str,
    actor_user: Option<&crate::admin::UserBaseI>,
) -> Result<RuntimeRestoreRecord, RestoreModeTransitionError> {
    let reason = validate_reason(reason).map_err(RestoreModeTransitionError::InvalidReason)?;
    let session_id = Uuid::now_v7();
    let mut client = pool
        .get()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let tx = client
        .transaction()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let row = tx
        .query_opt(
            "UPDATE elasticsearch_restore_mode_state \
             SET enabled = TRUE, session_id = $1, source = $2, reason = $3, \
                 started_at = NOW(), started_by = $4, started_by_name = $5, \
                 updated_at = NOW(), exited_at = NULL, exited_by = NULL, exited_by_name = NULL, \
                 revision = revision + 1 \
             WHERE singleton = TRUE AND enabled = FALSE \
             RETURNING enabled, session_id, source, reason, started_at, started_by, started_by_name, \
                       updated_at, exited_at, exited_by_name, revision",
            &[&session_id, &source, &reason, &actor_id, &actor_username],
        )
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let Some(row) = row else {
        return Err(RestoreModeTransitionError::AlreadyActive);
    };
    let record = RuntimeRestoreRecord::from_row(&row);
    tx.execute(
        "INSERT INTO elasticsearch_restore_mode_history \
         (session_id, source, reason, started_at, started_by_user_id, started_by_username, updated_at) \
         SELECT $1, $2, $3, started_at, $4, $5, updated_at \
         FROM elasticsearch_restore_mode_state WHERE singleton = TRUE AND session_id = $1",
        &[&session_id, &source, &reason, &actor_id, &actor_username],
    )
    .await
    .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;

    let mut event = match actor_user {
        Some(user) => AuditEvent::user("backup", audit_action, "success", user),
        None => AuditEvent::system("backup", audit_action, "success"),
    }
    .resource("elasticsearch_restore_mode", session_id.to_string());
    event.changes = Some(json!({
        "enabled": true,
        "source": source,
        "reason": reason,
        "revision": record.revision,
    }));
    write_audit(&tx, audit_context, &event)
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    tx.commit()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    Ok(record)
}

#[allow(clippy::too_many_arguments)]
pub async fn exit_runtime_restore_mode(
    pool: &Pool,
    source: &'static str,
    expected_revision: Option<i64>,
    actor_id: Option<i32>,
    actor_username: &str,
    audit_context: &AuditContext,
    audit_action: &'static str,
    actor_user: Option<&crate::admin::UserBaseI>,
) -> Result<RuntimeRestoreRecord, RestoreModeTransitionError> {
    let mut client = pool
        .get()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let tx = client
        .transaction()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let current = tx
        .query_opt(
            "SELECT enabled, session_id, revision FROM elasticsearch_restore_mode_state \
             WHERE singleton = TRUE FOR UPDATE",
            &[],
        )
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?
        .ok_or_else(|| {
            RestoreModeTransitionError::Database("elasticsearch_restore_mode_state 缺失".to_owned())
        })?;
    let enabled: bool = current.get("enabled");
    let current_revision: i64 = current.get("revision");
    let previous_session_id: Option<Uuid> = current.get("session_id");
    if !enabled {
        return Err(RestoreModeTransitionError::NotActive);
    }
    if expected_revision.is_some_and(|expected| expected != current_revision) {
        return Err(RestoreModeTransitionError::Conflict);
    }
    let row = tx
        .query_one(
            "UPDATE elasticsearch_restore_mode_state \
             SET enabled = FALSE, session_id = NULL, source = 'none', reason = '', \
                 started_at = NULL, started_by = NULL, started_by_name = NULL, \
                 updated_at = NOW(), exited_at = NOW(), exited_by = $1, exited_by_name = $2, \
                 revision = revision + 1 \
             WHERE singleton = TRUE \
             RETURNING enabled, session_id, source, reason, started_at, started_by, started_by_name, \
                       updated_at, exited_at, exited_by_name, revision",
            &[&actor_id, &actor_username],
        )
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    let record = RuntimeRestoreRecord::from_row(&row);
    if let Some(session_id) = previous_session_id {
        tx.execute(
            "UPDATE elasticsearch_restore_mode_history \
             SET ended_at = NOW(), ended_by_user_id = $1, ended_by_username = $2, \
                 ended_source = $3, updated_at = NOW() \
             WHERE session_id = $4 AND ended_at IS NULL",
            &[&actor_id, &actor_username, &source, &session_id],
        )
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    }

    let mut event = match actor_user {
        Some(user) => AuditEvent::user("backup", audit_action, "success", user),
        None => AuditEvent::system("backup", audit_action, "success"),
    };
    if let Some(session_id) = previous_session_id {
        event = event.resource("elasticsearch_restore_mode", session_id.to_string());
    }
    event.changes = Some(json!({
        "enabled": false,
        "ended_source": source,
        "revision": record.revision,
    }));
    write_audit(&tx, audit_context, &event)
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    tx.commit()
        .await
        .map_err(|error| RestoreModeTransitionError::Database(error.to_string()))?;
    Ok(record)
}

pub async fn load_restore_mode_history(
    pool: &Pool,
    limit: i64,
    offset: i64,
) -> Result<(Vec<RestoreModeHistoryItem>, i64), Box<dyn std::error::Error + Send + Sync>> {
    let client = pool.get().await?;
    let total: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT AS count FROM elasticsearch_restore_mode_history",
            &[],
        )
        .await?
        .get("count");
    let rows = client
        .query(
            "SELECT session_id, source, reason, started_at, ended_at, \
                    EXTRACT(EPOCH FROM (COALESCE(ended_at, NOW()) - started_at))::BIGINT AS actual_duration_seconds, \
                    started_by_username, ended_by_username, ended_source, ended_at IS NULL AS in_progress \
             FROM elasticsearch_restore_mode_history \
             ORDER BY started_at DESC, id DESC LIMIT $1 OFFSET $2",
            &[&limit, &offset],
        )
        .await?;
    let items = rows
        .into_iter()
        .map(|row| RestoreModeHistoryItem {
            session_id: row.get("session_id"),
            source: row.get("source"),
            reason: row.get("reason"),
            started_at: row.get("started_at"),
            ended_at: row.get("ended_at"),
            actual_duration_seconds: row.get("actual_duration_seconds"),
            started_by_username: row.get("started_by_username"),
            ended_by_username: row.get("ended_by_username"),
            ended_source: row.get("ended_source"),
            in_progress: row.get("in_progress"),
        })
        .collect();
    Ok((items, total))
}

pub async fn run_reconciler(state: web::Data<ElasticsearchRestoreModeState>, pool: Pool) {
    let mut ticker = tokio::time::interval(Duration::from_secs(2));
    loop {
        ticker.tick().await;
        if let Err(error_value) = state.refresh_from_database(&pool).await {
            let diagnostics = error_diagnostics(error_value.as_ref());
            error!(
                event = "ElasticsearchRestoreModeReconcileError",
                operation = "reconcile_elasticsearch_restore_mode",
                error_kind = "database",
                error_code = "es_restore_mode_reconcile_failed",
                error_message = %diagnostics.error_message,
                error_chain = %diagnostics.error_chain,
                root_cause = %diagnostics.root_cause,
                error_truncated = diagnostics.error_truncated,
                retryable = true,
                outcome = "restore_mode_state_unchanged",
            );
        }
    }
}

pub fn restore_mode_response(snapshot: Option<&RestoreModeSnapshot>) -> HttpResponse {
    let restore_mode = snapshot.map(|item| {
        json!({
            "active": item.active,
            "startupLocked": item.startup_locked,
            "startupSource": item.startup_source,
            "source": item.source,
            "reason": item.reason,
            "startedAt": item.started_at,
            "revision": item.revision,
        })
    });
    HttpResponse::ServiceUnavailable()
        .insert_header((
            header::RETRY_AFTER,
            RESTORE_MODE_RETRY_AFTER_SECONDS.to_string(),
        ))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((ES_RESTORE_MODE_HEADER, "1"))
        .json(json!({
            "success": false,
            "code": ES_RESTORE_MODE_CODE,
            "message": ES_RESTORE_MODE_MESSAGE,
            "restoreMode": restore_mode,
        }))
}

/// Returns true for every HTTP endpoint that reads from or writes to Elasticsearch.
/// Restore-mode control endpoints, PG backup management, authentication, and PG-only admin
/// routes intentionally remain reachable during Elasticsearch restore mode.
pub fn is_elasticsearch_blocked_route(method: &Method, path: &str) -> bool {
    let path = path.trim_end_matches('/');
    // Always allow restore-mode controls, job history (PG), ES backup read-only inspection,
    // online restore (which requires restore mode), and recovery status details.
    if path == "/api/admin/backups/elasticsearch/summary"
        || path == "/api/admin/backups/elasticsearch/indices"
        || path == "/api/admin/backups/elasticsearch/jobs"
        || path == "/api/admin/backups/elasticsearch/jobs/events"
        || path == "/api/admin/backups/elasticsearch/recovery"
        || path == "/api/admin/backups/elasticsearch/restore-mode"
        || path.starts_with("/api/admin/backups/elasticsearch/restore-mode/")
        || path == "/api/search/elasticsearch/status"
    {
        return false;
    }

    // In ES backup SLM scope: allow read-only policy listing (GET), block mutations during restore mode.
    if path == "/api/admin/backups/elasticsearch/slm"
        || path.starts_with("/api/admin/backups/elasticsearch/slm/")
    {
        return *method != Method::GET;
    }

    // In ES backup repositories scope: allow read-only snapshot browsing (GET) and online
    // restore (POST .../restore, which strictly requires restore mode), while still blocking
    // snapshot creation and repository verification during restore mode.
    if path.starts_with("/api/admin/backups/elasticsearch/repositories") {
        if *method == Method::GET {
            return false;
        }
        if *method == Method::POST && path.ends_with("/restore") {
            return false;
        }
        return true;
    }

    // Scanner result upload writes raw facts and projections into ES.
    if *method == Method::POST && path == "/api/scanner/result" {
        return true;
    }

    // Search & asset query endpoints.
    if path.starts_with("/api/search/")
        || matches!(
            path,
            "/api/assets/summary"
                | "/api/assets/domain-summary"
                | "/api/assets/ports"
                | "/api/assets/port-history"
                | "/api/assets/favicon"
                | "/api/assets/domain-favicon"
                | "/api/assets/tags"
        )
        || path.starts_with("/api/assets/tags/")
    {
        return true;
    }

    // Tag category/tag mutations sync tags to ES.
    if matches!(*method, Method::PATCH | Method::DELETE)
        && (path.starts_with("/api/tag-categories/") || path.starts_with("/api/tags/"))
    {
        return true;
    }

    // Task ES-backed detail, export, and DNS comparison.
    if *method == Method::GET && path.starts_with("/api/task/") {
        if path.ends_with("/export") || path.ends_with("/dns-comparison") {
            return true;
        }
        if let Some(tail) = path.strip_prefix("/api/task/")
            && !tail.contains('/')
            && Uuid::parse_str(tail).is_ok()
        {
            return true;
        }
    }

    // Analytics & statistics ES reads and recalculation triggers.
    if matches!(
        path,
        "/api/analysis/distribution"
            | "/api/analysis/discovery-heatmap"
            | "/api/analysis/statistics/query"
            | "/api/analysis/statistics/details"
    ) || (*method == Method::POST
        && matches!(
            path,
            "/api/analysis/recalculate" | "/api/analysis/recalculate/restart"
        ))
    {
        return true;
    }

    // Data import/export/federation ES tasks & previews.
    if *method == Method::POST
        && (matches!(
            path,
            "/api/data-import/tasks"
                | "/api/data-export/preview"
                | "/api/data-export/tasks"
                | "/api/federation/runs"
        ) || (path.starts_with("/api/data-import/tasks/") && path.ends_with("/resume")))
    {
        return true;
    }

    // Domain discovery & domain scope ES operations.
    if path == "/api/domain-assets/search"
        || (path.starts_with("/api/domains/") && path.ends_with("/relations"))
        || (*method == Method::POST && path == "/api/domain-discovery/jobs")
        || (*method == Method::GET
            && path.starts_with("/api/domain-discovery/jobs/")
            && path.ends_with("/results"))
        || (*method == Method::POST
            && path.starts_with("/api/domain-scopes/")
            && path.ends_with("/runs"))
        || (*method == Method::GET
            && path.starts_with("/api/domain-scopes/")
            && (path.ends_with("/overview")
                || path.ends_with("/assets")
                || path.ends_with("/diff")
                || path.ends_with("/export")
                || path.ends_with("/related")))
    {
        return true;
    }

    // CDN rebuild & ES coverage queries.
    if (*method == Method::POST && matches!(path, "/api/cdn/rebuild" | "/api/cdn/rebuild/restart"))
        || (*method == Method::GET && path == "/api/cdn/coverage")
    {
        return true;
    }

    // External Open API endpoints query/export ES data (OpenAPI spec JSON remains public).
    if path == "/open-api/v1" || path.starts_with("/open-api/v1/") {
        return true;
    }

    false
}

/// Actix middleware that blocks all Elasticsearch-related HTTP operations while restore mode is active.
#[derive(Clone, Default)]
pub struct ElasticsearchRestoreModeMiddleware;

impl<S, B> Transform<S, ServiceRequest> for ElasticsearchRestoreModeMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = ElasticsearchRestoreModeMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(ElasticsearchRestoreModeMiddlewareService {
            service: Rc::new(service),
        }))
    }
}

pub struct ElasticsearchRestoreModeMiddlewareService<S> {
    service: Rc<S>,
}

impl<S, B> Service<ServiceRequest> for ElasticsearchRestoreModeMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let state = req
            .app_data::<web::Data<ElasticsearchRestoreModeState>>()
            .cloned();
        let should_block = state.as_ref().is_some_and(|state| state.is_active())
            && is_elasticsearch_blocked_route(req.method(), req.path());
        if should_block {
            return Box::pin(async move {
                let snapshot = match state {
                    Some(state) => Some(state.snapshot().await),
                    None => None,
                };
                let response = restore_mode_response(snapshot.as_ref());
                Ok(req.into_response(response.map_into_right_body()))
            });
        }
        let service = Rc::clone(&self.service);
        Box::pin(async move {
            let response = service.call(req).await?;
            Ok(response.map_into_left_body())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, http::StatusCode, test as actix_test};

    #[test]
    fn startup_source_resolution_precedence() {
        assert_eq!(
            resolve_startup_restore_source(true, true, Some(true)),
            Some(StartupRestoreSource::Cli)
        );
        assert_eq!(
            resolve_startup_restore_source(false, true, Some(true)),
            Some(StartupRestoreSource::Env)
        );
        assert_eq!(
            resolve_startup_restore_source(false, true, None),
            Some(StartupRestoreSource::Config)
        );
        assert_eq!(
            resolve_startup_restore_source(false, true, Some(false)),
            None
        );
        assert_eq!(resolve_startup_restore_source(false, false, None), None);
    }

    #[test]
    fn blocked_route_classification_protects_es_and_preserves_control_plane() {
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/scanner/result"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/search/v2"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/assets/summary"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/repositories/repo1/snapshots"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/repositories/repo1/verify"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/repositories/repo1/snapshots"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/repositories/repo1/snapshots/snap-1/restore"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/recovery"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/indices"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/slm/policies"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::PUT,
            "/api/admin/backups/elasticsearch/slm/policies/nm-daily"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/slm/policies/nm-daily/execute"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/slm/start"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/slm/stop"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/slm/execute-retention"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/data-export/tasks"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/data-import/tasks"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/federation/runs"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::GET,
            "/open-api/v1/assets"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/task/019c0000-0000-7000-8000-000000000001"
        ));
        assert!(is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/task/019c0000-0000-7000-8000-000000000001/export"
        ));

        // Control plane and non-ES routes remain reachable.
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/restore-mode"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::POST,
            "/api/admin/backups/elasticsearch/restore-mode/exit"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/summary"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/elasticsearch/jobs"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/search/elasticsearch/status"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/admin/backups/summary"
        ));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/api/task/all"
        ));
        assert!(!is_elasticsearch_blocked_route(&Method::GET, "/api/access"));
        assert!(!is_elasticsearch_blocked_route(
            &Method::GET,
            "/open-api/openapi.json"
        ));
    }

    #[actix_web::test]
    async fn middleware_blocks_es_routes_with_restore_mode_contract() {
        let state = web::Data::new(ElasticsearchRestoreModeState::for_test(
            true,
            Some(StartupRestoreSource::Cli),
        ));
        let app = actix_test::init_service(
            App::new()
                .app_data(state)
                .wrap(ElasticsearchRestoreModeMiddleware)
                .route("/api/search/v2", web::post().to(HttpResponse::Ok))
                .route(
                    "/api/admin/backups/elasticsearch/restore-mode",
                    web::get().to(HttpResponse::Ok),
                ),
        )
        .await;

        let blocked = actix_test::call_service(
            &app,
            actix_test::TestRequest::post()
                .uri("/api/search/v2")
                .to_request(),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(blocked.headers().get(ES_RESTORE_MODE_HEADER).unwrap(), "1");
        let body: serde_json::Value = actix_test::read_body_json(blocked).await;
        assert_eq!(body["code"], ES_RESTORE_MODE_CODE);
        assert_eq!(body["restoreMode"]["startupLocked"], true);

        let allowed = actix_test::call_service(
            &app,
            actix_test::TestRequest::get()
                .uri("/api/admin/backups/elasticsearch/restore-mode")
                .to_request(),
        )
        .await;
        assert_eq!(allowed.status(), StatusCode::OK);
    }

    #[actix_web::test]
    async fn elasticsearch_service_sends_zero_http_requests_in_restore_mode_and_resumes_after_exit()
    {
        use actix_web::HttpServer;
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = HttpServer::new(move || {
            let server_hits = server_hits.clone();
            App::new()
                .route(
                    "/_cluster/health",
                    web::get().to(move || {
                        server_hits.fetch_add(1, Ordering::SeqCst);
                        async {
                            HttpResponse::Ok().json(json!({"status": "green", "timed_out": false}))
                        }
                    }),
                )
                .route(
                    "/_snapshot",
                    web::get().to(move || async { HttpResponse::Ok().json(json!({})) }),
                )
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);

        let service = ElasticsearchService::new(crate::config::ElasticsearchConfig {
            enabled: true,
            read_enabled: true,
            restore_mode: true,
            url: format!("http://{address}"),
            ..Default::default()
        })
        .unwrap();

        assert!(service.is_restore_mode());
        assert!(!service.can_read());
        assert!(service.health_check().await.is_err());
        assert!(service.verify_snapshot_repository("repo1").await.is_err());
        assert!(
            service
                .create_snapshot("repo1", "snap1", &json!({}))
                .await
                .is_err()
        );
        assert!(
            service
                .put_slm_policy("nm-daily", &json!({}))
                .await
                .is_err()
        );
        assert!(service.execute_slm_policy("nm-daily").await.is_err());
        assert!(service.start_slm().await.is_err());
        assert!(service.stop_slm().await.is_err());
        assert!(service.execute_slm_retention().await.is_err());
        assert!(service.raw_search("idx", &json!({})).await.is_err());
        assert!(service.raw_bulk("").await.is_err());
        assert!(!service.storage_metrics().await.available);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "restore mode must block all ES HTTP traffic"
        );

        service.set_restore_mode_active(false);
        assert!(!service.is_restore_mode());
        assert!(service.health_check().await.is_ok());
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Online restore primitives must be rejected when restore mode is OFF.
        assert!(
            service
                .close_indices_for_restore(&["idx-a".to_owned()])
                .await
                .is_err()
        );
        assert!(
            service
                .restore_snapshot_in_restore_mode("repo1", "snap1", &json!({}))
                .await
                .is_err()
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        handle.stop(true).await;
    }
}
