//! scan_control / dispatch domain implementation, migrated from the library root.

use deadpool_postgres::GenericClient;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;
use tracing::info;
use uuid::Uuid;

use crate::clock::get_unix_epoch_ms;
use crate::identity::hash_scanner_token;
use crate::result_ingest::storage::dns_sidecar_upload_id;

pub const TASK_LEASE_MS: i64 = 90_000;

#[derive(Serialize, Debug, Clone)]
pub struct ApplyTaskShard {
    pub index: u32,
    pub total: u32,
    pub estimated_packets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masscan_seed: Option<u64>,
}

#[derive(Serialize, Debug)]
pub struct ApplyTask {
    pub user_id: i32,
    pub task_id: Uuid,
    pub execution_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shard: Option<ApplyTaskShard>,
    pub task_target: Vec<String>,
    pub task_port: String,
    pub address_family: String,
    pub scan_plan: Value,
    pub dns_resolvers: Value,
    pub lease_expires_at_ms: i64,
    pub lease_ttl_ms: i64,
}

#[derive(Debug)]
pub enum ApplyTaskError {
    Database(Box<dyn std::error::Error + Send + Sync>),
    ScannerUnauthorized,
    UnfinishedTask(Uuid),
    NoTask,
}

pub async fn validate_scanner_credentials(
    pool: &deadpool_postgres::Pool,
    scanner_id: Uuid,
    token: &str,
    token_pepper: &str,
) -> Result<(), ApplyTaskError> {
    let token_hash = hash_scanner_token(token, token_pepper).map_err(apply_task_database_error)?;
    let p = pool.get().await.map_err(apply_task_database_error)?;
    validate_scanner_credentials_with_client(&p, scanner_id, &token_hash).await
}

pub(crate) async fn validate_scanner_credentials_with_client<C>(
    client: &C,
    scanner_id: Uuid,
    token_hash: &str,
) -> Result<(), ApplyTaskError>
where
    C: GenericClient + Sync,
{
    let scanner = client.query_opt(
        "SELECT id FROM scanner_info WHERE scanner_id = $1 AND runtime_token_hash = $2 AND is_enable = true AND deleted_at IS NULL AND dispatch_scope IN ('dedicated','shared') FOR UPDATE;",
        &[&scanner_id.to_string(), &token_hash]
    ).await.map_err(apply_task_database_error)?;

    if scanner.is_some() {
        Ok(())
    } else {
        Err(ApplyTaskError::ScannerUnauthorized)
    }
}

impl fmt::Display for ApplyTaskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Database(e) => write!(f, "{}", e),
            Self::ScannerUnauthorized => write!(f, "扫描器认证失败"),
            Self::UnfinishedTask(task_id) => write!(f, "扫描器仍有未完成任务 {task_id}"),
            Self::NoTask => write!(f, "没有可领取的任务"),
        }
    }
}

impl std::error::Error for ApplyTaskError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Database(e) => Some(e.as_ref()),
            Self::ScannerUnauthorized | Self::UnfinishedTask(_) | Self::NoTask => None,
        }
    }
}

fn apply_task_database_error<E>(value: E) -> ApplyTaskError
where
    E: std::error::Error + Send + Sync + 'static,
{
    ApplyTaskError::Database(Box::new(value))
}

pub async fn refresh_task_aggregate(
    transaction: &tokio_postgres::Transaction<'_>,
    task_db_id: i32,
) -> Result<(), tokio_postgres::Error> {
    let rows = transaction.query(
        "WITH previous AS (SELECT task_status, sharding_mode, shard_total, shard_plan, cancel_requested AS task_cancelled FROM scan_task WHERE id=$1), \
         aggregate AS (SELECT \
            COUNT(*)::INT AS total, \
            COUNT(*) FILTER (WHERE execution_status = 'pending')::INT AS pending, \
            COUNT(*) FILTER (WHERE execution_status = 'running')::INT AS running, \
            COUNT(*) FILTER (WHERE execution_status = 'succeeded')::INT AS succeeded, \
            COUNT(*) FILTER (WHERE execution_status = 'failed')::INT AS failed, \
            COUNT(*) FILTER (WHERE execution_status = 'cancelled')::INT AS cancelled, \
            MIN(task_start_time) AS started_at, MAX(task_end_time) AS ended_at, \
            SUM(attempt_count)::INT AS attempts, BOOL_OR(cancel_requested) AS cancelling, \
            CASE WHEN COUNT(*) = 1 THEN MAX(assigned_scanner_id) ELSE NULL END AS scanner_id, \
            STRING_AGG(CASE WHEN failure_reason IS NOT NULL THEN \
                COALESCE(assigned_scanner_id, requested_scanner_id, 'unassigned') || ': ' || failure_reason END, E'\\n') AS failures \
          FROM scan_task_execution WHERE task_id = $1 AND execution_status <> 'superseded'), \
         updated AS (UPDATE scan_task t SET \
           task_status = CASE \
             WHEN a.running > 0 THEN 'running' \
             WHEN a.pending > 0 THEN 'pending' \
             WHEN p.sharding_mode = 'lazy' AND p.shard_plan IS NOT NULL AND NOT p.task_cancelled AND a.total < p.shard_total AND a.cancelled = 0 THEN \
               CASE WHEN a.started_at IS NOT NULL THEN 'running' ELSE 'pending' END \
             WHEN a.succeeded = a.total AND a.total > 0 THEN 'succeeded' \
             WHEN a.failed = a.total AND a.total > 0 THEN 'failed' \
             WHEN a.cancelled = a.total AND a.total > 0 THEN 'cancelled' \
             ELSE 'partial' END, \
           task_start_time = a.started_at, \
           task_end_time = CASE \
             WHEN a.pending = 0 AND a.running = 0 \
               AND NOT (p.sharding_mode = 'lazy' AND p.shard_plan IS NOT NULL AND NOT p.task_cancelled AND a.total < p.shard_total AND a.cancelled = 0) \
             THEN a.ended_at ELSE NULL END, \
           attempt_count = COALESCE(a.attempts, 0), assigned_scanner_id = a.scanner_id, \
           lease_expires_at = NULL, failure_reason = a.failures, \
           cancel_requested = COALESCE(a.cancelling, false) \
         FROM aggregate a CROSS JOIN previous p WHERE t.id = $1 \
         RETURNING t.task_status, t.user_id, t.task_id, t.task_initiator, t.task_target::TEXT[] AS targets, \
           t.dns_targets, t.task_port, t.scan_profile, t.task_kind, t.task_source, \
           t.task_start_time, t.task_end_time, t.attempt_count, t.failure_reason) \
         SELECT u.*, p.task_status AS previous_status FROM updated u CROSS JOIN previous p;",
        &[&task_db_id],
    ).await?;
    for row in &rows {
        let previous_status: String = row.get("previous_status");
        let status: String = row.get("task_status");
        let task_id: String = row.get("task_id");
        let initiator: String = row.get("task_initiator");
        let ports: String = row.get("task_port");
        let profile: String = row.get("scan_profile");
        let kind: String = row.get("task_kind");
        let source: String = row.get("task_source");
        crate::notification::enqueue_task_terminal(
            transaction,
            &previous_status,
            crate::notification::TaskTerminal {
                user_id: row.get("user_id"),
                task_id: &task_id,
                initiator: &initiator,
                targets: row.get("targets"),
                dns_targets: row.get("dns_targets"),
                ports: &ports,
                profile: &profile,
                kind: &kind,
                source: &source,
                status: &status,
                started_at: row.get("task_start_time"),
                ended_at: row.get("task_end_time"),
                attempts: row.get("attempt_count"),
                failure_reason: row.get("failure_reason"),
            },
        )
        .await?;
    }
    Ok(())
}

/// 过期租约清扫：置回 pending/failed 并刷新任务聚合（含终态通知）。
pub(crate) async fn sweep_expired_leases_tx(
    transaction: &tokio_postgres::Transaction<'_>,
) -> Result<(), tokio_postgres::Error> {
    let expired = transaction
        .query(
            "UPDATE scan_task_execution SET \
             execution_status = CASE WHEN cancel_requested AND cancel_reason IS DISTINCT FROM 'rebalance' THEN 'cancelled' ELSE 'pending' END, \
             assigned_scanner_id = CASE WHEN cancel_requested AND cancel_reason IS DISTINCT FROM 'rebalance' THEN assigned_scanner_id ELSE NULL END, \
             lease_expires_at = NULL, \
             task_start_time = CASE WHEN cancel_requested AND cancel_reason IS DISTINCT FROM 'rebalance' THEN task_start_time ELSE NULL END, \
             task_end_time = CASE WHEN cancel_requested AND cancel_reason IS DISTINCT FROM 'rebalance' THEN (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) * 1000)::BIGINT ELSE NULL END, \
             cancel_requested = false, cancel_reason = NULL, low_pps_strikes = 0, \
             rebalance_count = rebalance_count + CASE WHEN cancel_reason = 'rebalance' THEN 1 ELSE 0 END, \
             failure_reason = CASE WHEN cancel_requested THEN NULL ELSE 'task lease expired' END \
             WHERE execution_status = 'running' AND lease_expires_at IS NOT NULL \
               AND lease_expires_at < (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) * 1000)::BIGINT RETURNING task_id;",
            &[],
        )
        .await?;
    let expired_tasks: std::collections::HashSet<i32> =
        expired.iter().map(|row| row.get("task_id")).collect();
    for task_id in expired_tasks {
        refresh_task_aggregate(transaction, task_id).await?;
    }
    Ok(())
}

/// 独立事务版清扫，供目标监控 worker 周期调用，使失败通知不依赖页面访问。
pub(crate) async fn sweep_expired_leases(
    pool: &deadpool_postgres::Pool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut connection = pool.get().await?;
    let transaction = connection.transaction().await?;
    sweep_expired_leases_tx(&transaction).await?;
    transaction.commit().await?;
    Ok(())
}

fn assigned_task_from_row(
    row: &tokio_postgres::Row,
    public_execution_id: &str,
    lease_expires_at_ms: i64,
) -> Result<ApplyTask, ApplyTaskError> {
    let task_id = Uuid::parse_str(row.get::<_, String>("task_id").as_str())
        .map_err(apply_task_database_error)?;
    let execution_id = Uuid::parse_str(public_execution_id).map_err(apply_task_database_error)?;
    let execution_kind: String = row.get("execution_kind");
    let shard = if execution_kind == "shard" {
        let index = row.get::<_, Option<i32>>("shard_index").unwrap_or(0).max(0) as u32;
        let total = row.get::<_, i32>("shard_total").max(1) as u32;
        let estimated_packets = row.get::<_, i64>("estimated_packets").max(0) as u64;
        let masscan_seed = row.get::<_, Option<i64>>("masscan_seed").map(|v| v as u64);
        Some(ApplyTaskShard {
            index,
            total,
            estimated_packets,
            masscan_seed,
        })
    } else {
        None
    };
    Ok(ApplyTask {
        user_id: row.get("user_id"),
        task_id,
        execution_id,
        shard,
        task_target: row.get("task_target"),
        task_port: row.get("task_port"),
        address_family: row.get("address_family"),
        scan_plan: row.get("scan_plan"),
        dns_resolvers: row.get("dns_resolvers"),
        lease_expires_at_ms,
        lease_ttl_ms: TASK_LEASE_MS,
    })
}

/// Return an execution that can safely accept the caller's next upload.
///
/// A scanner with a durable upload may continue only that upload (plus its
/// deterministic DNS sidecar). A scanner without a durable upload is starting
/// a fresh attempt, so any existing receipt makes the old execution immutable.
/// The caller must already hold a row lock for `execution_id`.
async fn execution_for_upload_attempt(
    transaction: &tokio_postgres::Transaction<'_>,
    execution_id: i32,
    current_public_execution_id: String,
    expected_upload_id: Option<Uuid>,
    now: i64,
    scanner_id: &str,
    public_task_id: &str,
) -> Result<(i32, String), ApplyTaskError> {
    let conflict = if let Some(upload_id) = expected_upload_id {
        let allowed_upload_ids = vec![
            upload_id.to_string(),
            dns_sidecar_upload_id(upload_id).to_string(),
        ];
        transaction
            .query_opt(
                "SELECT upload_id FROM scan_result_batch \
                 WHERE execution_id = $1 AND NOT (upload_id = ANY($2::TEXT[])) \
                 ORDER BY upload_id LIMIT 1;",
                &[&execution_id, &allowed_upload_ids],
            )
            .await
            .map_err(apply_task_database_error)?
    } else {
        transaction
            .query_opt(
                "SELECT upload_id FROM scan_result_batch \
                 WHERE execution_id = $1 ORDER BY upload_id LIMIT 1;",
                &[&execution_id],
            )
            .await
            .map_err(apply_task_database_error)?
    };
    let Some(conflict) = conflict else {
        return Ok((execution_id, current_public_execution_id));
    };

    let conflicting_upload_id: String = conflict.get("upload_id");
    let execution = transaction
        .query_one(
            "SELECT task_id, requested_scanner_id, recovery_failure_count, \
             execution_kind, shard_index, shard_targets::text[] AS shard_targets, \
             shard_ports, estimated_packets, masscan_seed \
             FROM scan_task_execution WHERE id = $1;",
            &[&execution_id],
        )
        .await
        .map_err(apply_task_database_error)?;
    let task_db_id: i32 = execution.get("task_id");
    let requested_scanner_id: Option<String> = execution.get("requested_scanner_id");
    let recovery_failure_count: i32 = execution.get("recovery_failure_count");
    let execution_kind: String = execution.get("execution_kind");
    let shard_index: Option<i32> = execution.get("shard_index");
    let shard_targets: Option<Vec<String>> = execution.get("shard_targets");
    let shard_ports: Option<String> = execution.get("shard_ports");
    let estimated_packets: i64 = execution.get("estimated_packets");
    let masscan_seed: Option<i64> = execution.get("masscan_seed");
    let reason = if expected_upload_id.is_some() {
        "superseded after durable upload identity changed"
    } else {
        "superseded before a fresh upload attempt"
    };
    transaction
        .execute(
            "UPDATE scan_task_execution SET execution_status = 'superseded', \
             requested_scanner_id = NULL, lease_expires_at = NULL, task_end_time = $2, \
             cancel_requested = false, cancel_reason = NULL, maintenance_hold = FALSE, maintenance_hold_until = NULL, \
             failure_reason = $3 WHERE id = $1;",
            &[&execution_id, &now, &reason],
        )
        .await
        .map_err(apply_task_database_error)?;
    let replacement_public_id = Uuid::now_v7().to_string();
    let replacement = transaction
        .query_one(
            "INSERT INTO scan_task_execution \
             (execution_id, task_id, requested_scanner_id, recovery_failure_count, \
              execution_kind, shard_index, shard_targets, shard_ports, estimated_packets, masscan_seed) \
             VALUES ($1, $2, $3, $4, $5, $6, \
               CASE WHEN $7::text[] IS NULL THEN NULL ELSE ARRAY(SELECT inet(unnest($7::text[]))) END, \
               $8, $9, $10) RETURNING id;",
            &[
                &replacement_public_id,
                &task_db_id,
                &requested_scanner_id,
                &recovery_failure_count,
                &execution_kind,
                &shard_index,
                &shard_targets,
                &shard_ports,
                &estimated_packets,
                &masscan_seed,
            ],
        )
        .await
        .map_err(apply_task_database_error)?;
    let replacement_id: i32 = replacement.get("id");
    info!(
        event = "ROTATE-UPLOAD-EXECUTION",
        scanner_id,
        task_id = public_task_id,
        upload_id = ?expected_upload_id,
        conflicting_upload_id,
        retired_execution_id = execution_id,
        replacement_execution_id = replacement_id,
        replacement_public_execution_id = replacement_public_id,
        reason,
        "retired an execution that cannot accept the scanner's next upload"
    );
    Ok((replacement_id, replacement_public_id))
}

/// Return and renew a running task already owned by this scanner.
///
/// When `task_id` is supplied, only that exact task is considered. This is used
/// to reconcile a durable local upload before any new work is requested.
///
/// Recovery happens at task boundaries, never mid-scan, so the runtime
/// configuration gate applies to the running arm as well: once the server
/// disables a required engine, the task is not handed back to this scanner
/// (which would resume it under the new configuration and fail). The lease
/// expires instead and a capable node reclaims it through the gated general
/// claim; durable uploads still reconcile through the idempotent upload path.
pub async fn recover_scanner_task(
    pool: &deadpool_postgres::Pool,
    scanner_id: Uuid,
    task_id: Option<Uuid>,
    upload_id: Option<Uuid>,
    token: &str,
    token_pepper: &str,
) -> Result<ApplyTask, ApplyTaskError> {
    recover_scanner_task_with_failure(
        pool,
        scanner_id,
        task_id,
        None,
        upload_id,
        None,
        token,
        token_pepper,
    )
    .await
}

#[derive(Debug, Clone, Copy)]
pub struct RecoveryFailureReport {
    pub task_id: Uuid,
    pub count: u32,
}

#[allow(clippy::too_many_arguments)]
pub async fn recover_scanner_task_with_failure(
    pool: &deadpool_postgres::Pool,
    scanner_id: Uuid,
    task_id: Option<Uuid>,
    execution_id: Option<Uuid>,
    upload_id: Option<Uuid>,
    failure: Option<RecoveryFailureReport>,
    token: &str,
    token_pepper: &str,
) -> Result<ApplyTask, ApplyTaskError> {
    let mut connection = pool.get().await.map_err(apply_task_database_error)?;
    let transaction = connection
        .transaction()
        .await
        .map_err(apply_task_database_error)?;
    let token_hash = hash_scanner_token(token, token_pepper).map_err(apply_task_database_error)?;
    validate_scanner_credentials_with_client(&transaction, scanner_id, &token_hash).await?;

    let scanner_id = scanner_id.to_string();
    // Serialize recovery and claiming for one scanner so two requests cannot
    // assign different work to the same scanner concurrently.
    transaction
        .query_one(
            "SELECT id FROM scanner_info WHERE scanner_id = $1 FOR UPDATE;",
            &[&scanner_id],
        )
        .await
        .map_err(apply_task_database_error)?;

    let requested_execution_id = execution_id.map(|value| value.to_string());
    if let Some(failure) = failure {
        // The client reports a durable cumulative count; repeated recovery requests
        // (including a lost HTTP response) must never count the same failure twice.
        // `failure.task_id` may be either an execution_id (shard-scoped) or a task_id (legacy).
        let now = get_unix_epoch_ms();
        let count = i32::try_from(failure.count.min(3)).unwrap_or(3);
        let changed = transaction.query(
            "UPDATE scan_task_execution SET recovery_failure_count=GREATEST(recovery_failure_count,$1), \
             execution_status=CASE WHEN GREATEST(recovery_failure_count,$1)>=3 THEN 'failed' ELSE execution_status END, \
             task_end_time=CASE WHEN GREATEST(recovery_failure_count,$1)>=3 THEN $2 ELSE task_end_time END, \
             lease_expires_at=CASE WHEN GREATEST(recovery_failure_count,$1)>=3 THEN NULL ELSE lease_expires_at END, \
             failure_reason=CASE WHEN GREATEST(recovery_failure_count,$1)>=3 THEN 'scanner recovery limit exceeded' ELSE failure_reason END \
             WHERE (execution_id=$3 OR task_id=(SELECT id FROM scan_task WHERE task_id=$3)) \
             AND ($5::TEXT IS NULL OR execution_id=$5) \
             AND assigned_scanner_id=$4 \
             AND execution_status='running' RETURNING task_id;",
            &[&count,&now,&failure.task_id.to_string(),&scanner_id,&requested_execution_id]).await.map_err(apply_task_database_error)?;
        for row in changed {
            refresh_task_aggregate(&transaction, row.get("task_id"))
                .await
                .map_err(apply_task_database_error)?;
        }
        info!(event="RECOVERY-FAILURE-REPORTED",scanner_id,task_id=%failure.task_id,count,
            "recorded cumulative scanner recovery failures");
    }

    let requested_task_id = task_id.map(|value| value.to_string());
    let now = get_unix_epoch_ms();
    let cancelled = transaction
        .query(
            "UPDATE scan_task_execution e SET \
             execution_status = CASE WHEN e.cancel_reason = 'rebalance' THEN 'pending' ELSE 'cancelled' END, \
             assigned_scanner_id = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE e.assigned_scanner_id END, \
             task_start_time = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE e.task_start_time END, \
             task_end_time = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE $1 END, \
             lease_expires_at = NULL, cancel_requested = false, cancel_reason = NULL, low_pps_strikes = 0, \
             rebalance_count = e.rebalance_count + CASE WHEN e.cancel_reason = 'rebalance' THEN 1 ELSE 0 END \
             FROM scan_task t \
             WHERE e.task_id = t.id AND e.execution_status = 'running' \
               AND e.assigned_scanner_id = $2 AND e.cancel_requested = true \
               AND ($3::TEXT IS NULL OR t.task_id = $3) \
               AND ($4::TEXT IS NULL OR e.execution_id = $4) RETURNING e.task_id;",
            &[&now, &scanner_id, &requested_task_id, &requested_execution_id],
        )
        .await
        .map_err(apply_task_database_error)?;
    for task_id in cancelled
        .iter()
        .map(|row| row.get::<_, i32>("task_id"))
        .collect::<std::collections::HashSet<_>>()
    {
        refresh_task_aggregate(&transaction, task_id)
            .await
            .map_err(apply_task_database_error)?;
    }

    let row = transaction
        .query_opt(
            &"SELECT t.id AS task_pk, e.id AS execution_pk, e.execution_id AS public_execution_id, \
             e.execution_kind, e.shard_index, t.shard_total, e.estimated_packets, e.masscan_seed, \
             e.execution_status, t.user_id, t.task_id, \
             CASE WHEN t.task_kind = 'dns' THEN t.dns_targets ELSE COALESCE(e.shard_targets, t.task_target)::text[] END AS task_target, \
             COALESCE(e.shard_ports, t.task_port) AS task_port, t.address_family, t.scan_plan, t.dns_resolvers \
             FROM scan_task_execution e JOIN scan_task t ON t.id = e.task_id \
             JOIN scanner_info s ON s.scanner_id = $1 \
             WHERE COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE(t.scan_plan->'required_services','[]'::jsonb) AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length(COALESCE(t.scan_plan->'required_services','[]'::jsonb)) \
             AND e.cancel_requested = false AND api_scan_task_enabled(t) AND dns_scan_task_enabled(t) AND monitor_scan_task_enabled(t) AND generation_scan_task_enabled(t,$1) AND user_scan_scanner_allowed(t, $1) \
             AND (e.execution_kind <> 'shard' OR COALESCE((s.scan_capabilities->>'supports_sharding')::BOOLEAN, FALSE)) \
             AND ( \
                 (e.execution_status = 'running' AND e.assigned_scanner_id = $1 \
                  AND ($2::TEXT IS NULL OR t.task_id = $2) \
                  AND ($3::TEXT IS NULL OR e.execution_id = $3) \
                  @engine_gate@) \
                 OR ($2::TEXT IS NOT NULL AND t.task_id = $2 AND ($3::TEXT IS NULL OR e.execution_id = $3) AND e.execution_status = 'pending' \
                     AND e.assigned_scanner_id IS NULL AND s.accepting_tasks AND (t.sharding_mode <> 'none' OR @routing_guard@) \
                     AND (e.requested_scanner_id IS NULL OR e.requested_scanner_id = $1) \
                     AND ((t.address_family = 'ipv4' AND s.supports_ipv4 AND s.ipv4_ready) \
                       OR (t.address_family = 'ipv6' AND s.supports_ipv6 AND s.ipv6_ready)) \
                     AND s.scan_capabilities->'profiles' ? t.scan_profile \
           AND COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE(t.scan_plan->'required_services','[]'::jsonb) AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length(COALESCE(t.scan_plan->'required_services','[]'::jsonb)) \
                     @engine_gate@ \
                     AND (jsonb_array_length(t.dns_resolvers) = 0 \
                       OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
           AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements(t.dns_resolvers) d WHERE d->>'ip' LIKE '%:%') OR (s.supports_ipv6 AND s.ipv6_ready)))) \
             ORDER BY CASE WHEN e.execution_status = 'running' THEN 0 ELSE 1 END, \
                 e.task_start_time NULLS FIRST, e.id \
             FOR UPDATE OF e SKIP LOCKED LIMIT 1;".replace("@routing_guard@", &super::routing::claim_guard("$1")).replace("@engine_gate@", &crate::scanner_config::required_stage_engine_gate("s", "t.scan_plan")),
            &[&scanner_id, &requested_task_id, &requested_execution_id],
        )
        .await
        .map_err(apply_task_database_error)?;

    let Some(row) = row else {
        transaction
            .commit()
            .await
            .map_err(apply_task_database_error)?;
        return Err(ApplyTaskError::NoTask);
    };

    let (execution_pk, public_execution_id) = execution_for_upload_attempt(
        &transaction,
        row.get("execution_pk"),
        row.get("public_execution_id"),
        upload_id,
        now,
        &scanner_id,
        row.get("task_id"),
    )
    .await?;
    let lease_expires_at = now + TASK_LEASE_MS;
    transaction
        .execute(
            &"UPDATE scan_task_execution SET execution_status = 'running', assigned_scanner_id = $1::TEXT, \
             task_start_time = COALESCE(task_start_time, $2::BIGINT), task_end_time = NULL, \
             lease_expires_at = CASE WHEN maintenance_hold THEN NULL ELSE $3::BIGINT END, \
             attempt_count = attempt_count + CASE WHEN execution_status = 'pending' THEN 1 ELSE 0 END, \
             performance = CASE WHEN execution_status='pending' THEN NULL ELSE performance END, \
             routing_decision = CASE WHEN execution_status='pending' THEN @assignment_decision@ ELSE routing_decision END, \
             failure_reason = NULL WHERE id = $4;".replace("@assignment_decision@", &super::routing::assignment_decision("$1")),
            &[
                &scanner_id,
                &now,
                &lease_expires_at,
                &execution_pk,
            ],
        )
        .await
        .map_err(apply_task_database_error)?;
    refresh_task_aggregate(&transaction, row.get("task_pk"))
        .await
        .map_err(apply_task_database_error)?;
    let task = assigned_task_from_row(&row, &public_execution_id, lease_expires_at)?;
    transaction
        .commit()
        .await
        .map_err(apply_task_database_error)?;
    info!(
        event = "RECOVER-TASK",
        scanner_id,
        task_id = %task.task_id,
        "scanner recovered an unfinished task"
    );
    Ok(task)
}

/// 通过该函数实现扫描器申请任务。
/// 调用方必须先清空该扫描器的未完成任务；本函数也在事务内再次强制检查。
pub async fn apply_task(
    pool: &deadpool_postgres::Pool,
    scanner_id: Uuid,
    token: &str,
    token_pepper: &str,
) -> Result<ApplyTask, ApplyTaskError> {
    apply_task_with_sharding_config(pool, scanner_id, token, token_pepper, None).await
}

pub async fn apply_task_with_sharding_config(
    pool: &deadpool_postgres::Pool,
    scanner_id: Uuid,
    token: &str,
    token_pepper: &str,
    sharding_cfg_override: Option<&super::sharding::ShardingConfig>,
) -> Result<ApplyTask, ApplyTaskError> {
    let mut p = pool.get().await.map_err(apply_task_database_error)?;
    let transaction = p.transaction().await.map_err(apply_task_database_error)?;
    let token_hash = hash_scanner_token(token, token_pepper).map_err(apply_task_database_error)?;
    validate_scanner_credentials_with_client(&transaction, scanner_id, &token_hash).await?;
    let scanner_id = scanner_id.to_string();

    let cancelled = transaction
        .query(
            "/* nm:reap_cancelled_executions */ \
             WITH candidates AS ( \
                 SELECT id FROM scan_task_execution \
                 WHERE execution_status = 'running' AND cancel_requested = true \
                   AND (lease_expires_at IS NULL OR lease_expires_at < $1) \
                 ORDER BY lease_expires_at NULLS FIRST, id \
                 FOR UPDATE SKIP LOCKED LIMIT 32 \
             ) \
             UPDATE scan_task_execution e \
             SET execution_status = CASE WHEN e.cancel_reason = 'rebalance' THEN 'pending' ELSE 'cancelled' END, \
                 assigned_scanner_id = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE e.assigned_scanner_id END, \
                 task_start_time = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE e.task_start_time END, \
                 task_end_time = CASE WHEN e.cancel_reason = 'rebalance' THEN NULL ELSE $1 END, \
                 lease_expires_at = NULL, cancel_requested = false, cancel_reason = NULL, low_pps_strikes = 0, \
                 rebalance_count = e.rebalance_count + CASE WHEN e.cancel_reason = 'rebalance' THEN 1 ELSE 0 END \
             FROM candidates c WHERE e.id = c.id RETURNING e.task_id;",
            &[&get_unix_epoch_ms()],
        )
        .await
        .map_err(apply_task_database_error)?;
    let cancelled_tasks: std::collections::HashSet<i32> =
        cancelled.iter().map(|row| row.get("task_id")).collect();
    for task_id in cancelled_tasks {
        refresh_task_aggregate(&transaction, task_id)
            .await
            .map_err(apply_task_database_error)?;
    }

    transaction
        .query_one(
            "SELECT id FROM scanner_info WHERE scanner_id = $1 FOR UPDATE;",
            &[&scanner_id],
        )
        .await
        .map_err(apply_task_database_error)?;

    if let Some(row) = transaction
        .query_opt(
            "SELECT t.task_id FROM scan_task_execution e JOIN scan_task t ON t.id = e.task_id \
             WHERE e.execution_status = 'running' AND e.assigned_scanner_id = $1 \
             ORDER BY e.task_start_time NULLS FIRST, e.id FOR UPDATE OF e LIMIT 1;",
            &[&scanner_id],
        )
        .await
        .map_err(apply_task_database_error)?
    {
        let task_id = Uuid::parse_str(row.get::<_, String>("task_id").as_str())
            .map_err(apply_task_database_error)?;
        return Err(ApplyTaskError::UnfinishedTask(task_id));
    }

    let max_shard_duration_secs = match sharding_cfg_override {
        Some(cfg) => cfg.max_shard_duration_seconds as f64,
        None => {
            super::sharding::load_config(&transaction)
                .await
                .unwrap_or_default()
                .max_shard_duration_seconds as f64
        }
    };
    let offline_seconds_sql = crate::scanner_health::seconds_sql();

    let row = transaction
        .query_opt(
            &format!(
                "/* nm:claim_selected_pending */ \
             SELECT t.id AS task_pk, e.id AS execution_pk, e.execution_id AS public_execution_id, \
             e.execution_kind, e.shard_index, t.shard_total, e.estimated_packets, e.masscan_seed, \
             t.user_id, t.task_id, \
             CASE WHEN t.task_kind = 'dns' THEN t.dns_targets ELSE COALESCE(e.shard_targets, t.task_target)::text[] END AS task_target, \
             COALESCE(e.shard_ports, t.task_port) AS task_port, t.address_family, t.scan_plan, t.dns_resolvers \
         FROM scan_task_execution e \
         JOIN scan_task t ON t.id = e.task_id \
         JOIN scanner_info s ON s.scanner_id = $1 \
         WHERE s.accepting_tasks AND e.execution_status = 'pending' AND e.requested_scanner_id = $1 \
           AND t.task_status IN ('pending', 'running') \
           AND (e.execution_kind <> 'shard' OR COALESCE((s.scan_capabilities->>'supports_sharding')::BOOLEAN, FALSE)) \
           AND api_scan_task_enabled(t) AND dns_scan_task_enabled(t) AND monitor_scan_task_enabled(t) AND generation_scan_task_enabled(t,$1) AND user_scan_scanner_allowed(t, $1) \
           AND ((t.address_family = 'ipv4' AND s.supports_ipv4 AND s.ipv4_ready) \
             OR (t.address_family = 'ipv6' AND s.supports_ipv6 AND s.ipv6_ready)) \
           AND s.scan_capabilities->'profiles' ? t.scan_profile \
           AND COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE(t.scan_plan->'required_services','[]'::jsonb) AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length(COALESCE(t.scan_plan->'required_services','[]'::jsonb)) \
           {engine_gate} \
           AND (jsonb_array_length(t.dns_resolvers) = 0 \
             OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
           AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements(t.dns_resolvers) d WHERE d->>'ip' LIKE '%:%') OR (s.supports_ipv6 AND s.ipv6_ready)) \
           AND (t.generation_binding_id IS NULL OR NOT EXISTS (
               SELECT 1 FROM scan_task mt JOIN scan_task_execution me ON me.task_id=mt.id
               WHERE mt.task_source='manual' AND mt.task_status IN ('pending','running')
                 AND me.execution_status='pending' AND me.requested_scanner_id IS NULL
                 AND mt.task_level>=t.task_level
                 AND api_scan_task_enabled(mt) AND dns_scan_task_enabled(mt) AND monitor_scan_task_enabled(mt)
                 AND user_scan_scanner_allowed(mt,$1)
                 AND ((mt.address_family='ipv4' AND s.supports_ipv4 AND s.ipv4_ready)
                   OR (mt.address_family='ipv6' AND s.supports_ipv6 AND s.ipv6_ready))
                 AND s.scan_capabilities->'profiles' ? mt.scan_profile
                 AND COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE(mt.scan_plan->'required_services','[]'::jsonb)
                 AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0)>=jsonb_array_length(COALESCE(mt.scan_plan->'required_services','[]'::jsonb))
                 AND (jsonb_array_length(mt.dns_resolvers)=0 OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN,FALSE))
                 AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements(mt.dns_resolvers) d WHERE d->>'ip' LIKE '%:%') OR (s.supports_ipv6 AND s.ipv6_ready))
                 {manual_engine_gate} AND {manual_routing_guard}
           )) \
         ORDER BY t.task_level DESC, t.task_create_time, t.id, e.id \
         FOR UPDATE OF e SKIP LOCKED LIMIT 1;",
                engine_gate = crate::scanner_config::required_stage_engine_gate("s", "t.scan_plan"),
                manual_engine_gate = crate::scanner_config::required_stage_engine_gate("s", "mt.scan_plan"),
                manual_routing_guard = super::routing::claim_guard("$1").replace("t.", "mt."),
            ),
            &[&scanner_id],
        )
        .await
        .map_err(apply_task_database_error)?;
    let row = if row.is_some() {
        row
    } else {
        transaction
            .query_opt(
                &format!(
                    "/* nm:claim_general */ \
                 SELECT t.id AS task_pk, e.execution_pk, e.public_execution_id, \
                     e.execution_kind, e.shard_index, t.shard_total, e.estimated_packets, e.masscan_seed, \
                     t.user_id, t.task_id, \
                     CASE WHEN t.task_kind = 'dns' THEN t.dns_targets ELSE COALESCE(e.shard_targets, t.task_target)::text[] END AS task_target, \
                     COALESCE(e.shard_ports, t.task_port) AS task_port, t.address_family, t.scan_plan, t.dns_resolvers \
                 FROM scan_task t \
                 JOIN scanner_info s ON s.scanner_id = $2 \
                 JOIN LATERAL ( \
                     SELECT candidate.id AS execution_pk, candidate.execution_id AS public_execution_id, \
                         candidate.execution_kind, candidate.shard_index, candidate.shard_targets, \
                         candidate.shard_ports, candidate.estimated_packets, candidate.masscan_seed \
                     FROM scan_task_execution candidate \
                     WHERE candidate.task_id = t.id \
                       AND (candidate.execution_kind <> 'shard' OR COALESCE((s.scan_capabilities->>'supports_sharding')::BOOLEAN, FALSE)) \
                       AND ( \
                         candidate.execution_kind <> 'shard' \
                         OR ( \
                             (s.throttle_until IS NULL OR s.throttle_until <= NOW()) \
                             AND (s.measured_pps_ewma IS NULL OR candidate.estimated_packets <= GREATEST(2000000.0, s.measured_pps_ewma * $3::DOUBLE PRECISION)) \
                         ) \
                         OR NOT EXISTS ( \
                             SELECT 1 FROM scanner_info fast \
                             WHERE fast.scanner_id <> s.scanner_id AND fast.is_enable AND fast.deleted_at IS NULL \
                               AND fast.accepting_tasks AND fast.runtime_state <> 'stopping' \
                               AND fast.last_seen_at >= NOW() - ({offline_seconds_sql}) * INTERVAL '1 second' \
                               AND (fast.throttle_until IS NULL OR fast.throttle_until <= NOW()) \
                               AND COALESCE((fast.scan_capabilities->>'supports_sharding')::BOOLEAN, FALSE) \
                               AND ((t.address_family = 'ipv4' AND fast.supports_ipv4 AND fast.ipv4_ready) \
                                 OR (t.address_family = 'ipv6' AND fast.supports_ipv6 AND fast.ipv6_ready)) \
                               AND fast.scan_capabilities->'profiles' ? t.scan_profile \
                               AND (fast.measured_pps_ewma IS NULL OR fast.measured_pps_ewma > COALESCE(s.measured_pps_ewma, 0.0) * 1.5) \
                         ) \
                       ) \
                       AND ( \
                         (candidate.execution_status = 'pending' AND candidate.requested_scanner_id IS NULL) \
                         OR (candidate.execution_status = 'running' \
                             AND candidate.maintenance_hold = FALSE \
                             AND candidate.cancel_requested = FALSE \
                             AND (candidate.lease_expires_at IS NULL OR candidate.lease_expires_at < $1) \
                             AND (candidate.requested_scanner_id IS NULL OR candidate.requested_scanner_id = $2)) \
                       ) \
                     ORDER BY candidate.shard_index NULLS LAST, candidate.id FOR UPDATE SKIP LOCKED LIMIT 1 \
                 ) e ON TRUE \
                 WHERE s.accepting_tasks AND (t.sharding_mode <> 'none' OR {routing_guard}) AND t.task_status IN ('pending', 'running') \
                   AND api_scan_task_enabled(t) AND dns_scan_task_enabled(t) AND monitor_scan_task_enabled(t) AND generation_scan_task_enabled(t,$2) AND user_scan_scanner_allowed(t, $2) \
                   AND ((t.address_family = 'ipv4' AND s.supports_ipv4 AND s.ipv4_ready) \
                     OR (t.address_family = 'ipv6' AND s.supports_ipv6 AND s.ipv6_ready)) \
                   AND s.scan_capabilities->'profiles' ? t.scan_profile \
           AND COALESCE(s.scan_capabilities->'service_protocols','[]'::jsonb) @> COALESCE(t.scan_plan->'required_services','[]'::jsonb) AND COALESCE((s.scan_capabilities->>'max_service_probes')::INT,0) >= jsonb_array_length(COALESCE(t.scan_plan->'required_services','[]'::jsonb)) \
                   {engine_gate} \
                   AND (jsonb_array_length(t.dns_resolvers) = 0 \
                     OR COALESCE((s.scan_capabilities->>'explicit_dns_resolvers')::BOOLEAN, FALSE)) \
           AND (NOT EXISTS(SELECT 1 FROM jsonb_array_elements(t.dns_resolvers) d WHERE d->>'ip' LIKE '%:%') OR (s.supports_ipv6 AND s.ipv6_ready)) \
                 ORDER BY t.task_level DESC, t.task_create_time, t.id, e.execution_pk \
                 LIMIT 1;",
                    routing_guard = super::routing::claim_guard("$2"),
                    engine_gate = crate::scanner_config::required_stage_engine_gate("s", "t.scan_plan"),
                ),
                &[&get_unix_epoch_ms(), &scanner_id, &max_shard_duration_secs],
            )
            .await
            .map_err(apply_task_database_error)?
    };

    let Some(row) = row else {
        info!(
            event = "NOTFOUND-TASK",
            path = "fn apply_task",
            message = "没有可领取的扫描任务"
        );
        transaction
            .commit()
            .await
            .map_err(apply_task_database_error)?;
        return Err(ApplyTaskError::NoTask);
    };

    let task_pk: i32 = row.get("task_pk");
    let (execution_pk, public_execution_id) = execution_for_upload_attempt(
        &transaction,
        row.get("execution_pk"),
        row.get("public_execution_id"),
        None,
        get_unix_epoch_ms(),
        &scanner_id,
        row.get("task_id"),
    )
    .await?;
    let lease_expires_at = get_unix_epoch_ms() + TASK_LEASE_MS;
    transaction
        .execute(
            &"UPDATE scan_task_execution SET task_start_time = COALESCE(task_start_time, $1::BIGINT), task_end_time = NULL, \
             execution_status = 'running', assigned_scanner_id = $2::TEXT, lease_expires_at = $3::BIGINT, \
             maintenance_hold = FALSE, maintenance_hold_until = NULL, \
             cancel_reason = NULL, low_pps_strikes = 0, progress_pct = 0, \
             performance = NULL, routing_decision = @assignment_decision@, \
             attempt_count = attempt_count + 1, failure_reason = NULL WHERE id = $4;".replace("@assignment_decision@", &super::routing::assignment_decision("$2")),
            &[
                &get_unix_epoch_ms(),
                &scanner_id,
                &lease_expires_at,
                &execution_pk,
            ],
        )
        .await
        .map_err(apply_task_database_error)?;
    refresh_task_aggregate(&transaction, task_pk)
        .await
        .map_err(apply_task_database_error)?;

    let apply_task = assigned_task_from_row(&row, &public_execution_id, lease_expires_at)?;

    transaction
        .commit()
        .await
        .map_err(apply_task_database_error)?;
    info!(
        event = "SEARCH-TASK",
        path = "fn apply_task",
        message = apply_task.task_id.to_string()
    );
    Ok(apply_task)
}

#[derive(Deserialize)]
pub struct ApplyTaskQuery {
    pub scannerid: Uuid,
    pub dryrun: Option<bool>,
}

#[derive(Deserialize)]
pub struct CurrentTaskQuery {
    pub scannerid: Uuid,
    pub taskid: Option<Uuid>,
    pub executionid: Option<Uuid>,
    pub uploadid: Option<Uuid>,
    pub failure_taskid: Option<Uuid>,
    pub failure_count: Option<u32>,
}
