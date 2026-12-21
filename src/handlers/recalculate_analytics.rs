use actix_web::{HttpRequest, HttpResponse, get, post, web};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use deadpool_postgres::{Pool, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::ADMIN;
use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent};
use crate::config::AnalyticsSnapshotConfig;
use crate::runtime_config::RuntimeConfig;

const RECALCULATION_LOCK: i64 = 0x4e4d_4153_5243_0001;

#[derive(Deserialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum RecalculationScope {
    All,
    Range {
        start_date: NaiveDate,
        end_date: NaiveDate,
        timezone: String,
    },
}

#[derive(Serialize)]
struct RecalculationStatus {
    active: bool,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    start_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    progress_percent: Option<u8>,
    local_total: i64,
    local_completed: i64,
    local_remaining: i64,
    es_pending: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    es_days_total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    es_days_completed: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    es_current_day: Option<DateTime<Utc>>,
    es_processed_executions: i64,
    es_attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
    pending_jobs: i64,
}

impl RecalculationStatus {
    fn idle() -> Self {
        Self {
            active: false,
            status: "idle",
            requested_at: None,
            failed_at: None,
            scope: None,
            start_at: None,
            end_at: None,
            progress_percent: None,
            local_total: 0,
            local_completed: 0,
            local_remaining: 0,
            es_pending: false,
            es_days_total: None,
            es_days_completed: None,
            es_current_day: None,
            es_processed_executions: 0,
            es_attempts: 0,
            last_error: None,
            pending_jobs: 0,
        }
    }
}

fn calendar_range(
    start: NaiveDate,
    end: NaiveDate,
    timezone: chrono_tz::Tz,
    now: DateTime<Utc>,
) -> Result<(DateTime<Utc>, DateTime<Utc>), &'static str> {
    if start.year() < 1 || end > now.with_timezone(&timezone).date_naive() {
        return Err("重算日期须在有效范围内，且不能晚于今天。");
    }
    if start > end {
        return Err("开始日期不能晚于结束日期。");
    }
    let boundary = |date: NaiveDate| {
        crate::system_time::scheduled_time(timezone, date.and_time(chrono::NaiveTime::MIN))
            .map_err(|_| "无法计算重算日期的时区边界。")
    };
    let start_at = boundary(start)?;
    let end_at = boundary(end.succ_opt().ok_or("无法计算重算日期的时区边界。")?)?;
    if start_at >= end_at {
        return Err("所选时区没有有效的日历时间");
    }
    Ok((start_at, end_at))
}

#[get("/api/analysis/recalculate/status")]
pub(crate) async fn status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().finish();
    }
    let client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return unavailable(&req, error),
    };
    match load_status(&client).await {
        Ok(data) => HttpResponse::Ok().json(json!({"success": true, "data": data})),
        Err(error) => unavailable(&req, error),
    }
}

async fn load_status(
    client: &deadpool_postgres::Client,
) -> Result<RecalculationStatus, tokio_postgres::Error> {
    let pending_jobs: i64 = client
        .query_one(
            "SELECT COUNT(*)::BIGINT FROM analytics_recalculation
             WHERE cancelled_at IS NULL AND failed_at IS NULL
               AND (es_pending OR (snapshot_build_started_at IS NOT NULL AND snapshot_completed_at IS NULL))",
            &[],
        )
        .await?
        .get(0);
    let Some(row) = client
        .query_opt(
            "SELECT requested_at, lower(affected_period) AS start_at, upper(affected_period) AS end_at,
                    snapshot_build_started_at, snapshot_completed_at, es_pending, es_error,
                    es_window_origin, es_window_start, es_window_limit, es_processed_executions,
                    es_attempts, local_total, failed_at
             FROM analytics_recalculation
             WHERE cancelled_at IS NULL
             ORDER BY (failed_at IS NULL AND (es_pending OR (snapshot_build_started_at IS NOT NULL AND snapshot_completed_at IS NULL))) DESC,
                      requested_at DESC
             LIMIT 1",
            &[],
        )
        .await?
    else {
        return Ok(RecalculationStatus::idle());
    };
    let requested_at: DateTime<Utc> = row.get("requested_at");
    let start_at: Option<DateTime<Utc>> = row.get("start_at");
    let end_at: Option<DateTime<Utc>> = row.get("end_at");
    let build_started_at: Option<DateTime<Utc>> = row.get("snapshot_build_started_at");
    let snapshot_completed_at: Option<DateTime<Utc>> = row.get("snapshot_completed_at");
    let es_pending: bool = row.get("es_pending");
    let es_error: Option<String> = row.get("es_error");
    let es_window_origin: Option<DateTime<Utc>> = row.get("es_window_origin");
    let es_window_start: Option<DateTime<Utc>> = row.get("es_window_start");
    let es_window_limit: Option<DateTime<Utc>> = row.get("es_window_limit");
    let es_processed_executions: i64 = row.get("es_processed_executions");
    let es_attempts: i32 = row.get("es_attempts");
    let local_total: i64 = row.get("local_total");
    let failed_at: Option<DateTime<Utc>> = row.get("failed_at");

    let local_active_build = if let Some(started) = build_started_at {
        client
            .query_opt(
                "SELECT (SELECT COUNT(*)::BIGINT FROM analytics_snapshot_build_execution) AS remaining,
                        (SELECT COUNT(*)::BIGINT FROM analytics_snapshot_build_execution b
                         JOIN analytics_outbox o ON o.execution_id = b.execution_id
                         WHERE o.status <> 'completed' AND o.last_error IS NOT NULL) AS retrying,
                        (SELECT COUNT(*)::BIGINT FROM analytics_snapshot_build_execution b
                         JOIN analytics_outbox o ON o.execution_id = b.execution_id
                         WHERE o.status <> 'completed' AND o.available_at = 'infinity'::TIMESTAMPTZ) AS parked,
                        (SELECT o.last_error FROM analytics_snapshot_build_execution b
                         JOIN analytics_outbox o ON o.execution_id = b.execution_id
                         WHERE o.status <> 'completed' AND o.last_error IS NOT NULL
                         ORDER BY o.updated_at DESC LIMIT 1) AS last_error
                 FROM analytics_snapshot_build
                 WHERE singleton AND started_at = $1 AND completed_at IS NULL",
                &[&started],
            )
            .await?
    } else {
        None
    };

    let (local_remaining, local_retrying, local_parked, local_error) = match local_active_build {
        Some(build) => (
            build.get::<_, i64>("remaining"),
            build.get::<_, i64>("retrying"),
            build.get::<_, i64>("parked"),
            build.get::<_, Option<String>>("last_error"),
        ),
        None => (0, 0, 0, None),
    };

    let local_all_parked = !es_pending
        && local_remaining > 0
        && local_parked >= local_remaining
        && local_error.is_some();
    let is_failed = failed_at.is_some() || local_all_parked;
    let is_active = !is_failed
        && (es_pending || (build_started_at.is_some() && snapshot_completed_at.is_none()));
    if !is_failed && !is_active {
        return Ok(RecalculationStatus::idle());
    }

    let local_total = local_total.max(local_remaining);
    let local_completed = (local_total - local_remaining).clamp(0, local_total);
    let (es_days_total, es_days_completed, es_fraction) = match (
        es_window_origin.or(start_at),
        es_window_start.or(start_at),
        es_window_limit.or(end_at),
    ) {
        (Some(origin), Some(current), Some(limit)) if limit > origin => {
            let total_secs = (limit - origin).num_seconds().max(1);
            let done_secs = if !es_pending && !is_failed {
                total_secs
            } else {
                (current - origin).num_seconds().clamp(0, total_secs)
            };
            let days_total = (total_secs + 86_399) / 86_400;
            let days_done = if !es_pending && !is_failed {
                days_total
            } else {
                (done_secs / 86_400).clamp(0, days_total)
            };
            (
                Some(days_total),
                Some(days_done),
                Some(done_secs as f64 / total_secs as f64),
            )
        }
        _ => (None, None, None),
    };

    let progress_percent = match (es_fraction, local_total > 0) {
        (Some(es_frac), true) => {
            let local_frac = local_completed as f64 / local_total as f64;
            let pct = ((es_frac * 0.5 + local_frac * 0.5) * 100.0).round() as i64;
            Some(pct.clamp(0, if is_active { 99 } else { 100 }) as u8)
        }
        (Some(es_frac), false) => {
            let pct = (es_frac * 100.0).round() as i64;
            Some(pct.clamp(0, if is_active { 99 } else { 100 }) as u8)
        }
        (None, true) if !es_pending => {
            let pct = ((local_completed as f64 / local_total as f64) * 100.0).round() as i64;
            Some(pct.clamp(0, if is_active { 99 } else { 100 }) as u8)
        }
        _ => None,
    };

    let last_error = es_error.or(local_error);
    let state = if is_failed {
        "failed"
    } else if last_error.is_some() || local_retrying > 0 {
        "retrying"
    } else {
        "running"
    };

    Ok(RecalculationStatus {
        active: is_active,
        status: state,
        requested_at: Some(requested_at),
        failed_at,
        scope: Some(if start_at.is_none() && end_at.is_none() {
            "all"
        } else {
            "range"
        }),
        start_at,
        end_at,
        progress_percent,
        local_total,
        local_completed,
        local_remaining,
        es_pending,
        es_days_total,
        es_days_completed,
        es_current_day: es_window_start,
        es_processed_executions,
        es_attempts,
        last_error,
        pending_jobs,
    })
}

#[post("/api/analysis/recalculate")]
pub(crate) async fn recalculate(
    req: HttpRequest,
    body: web::Json<RecalculationScope>,
    pool: web::Data<Pool>,
    config: web::Data<RuntimeConfig<AnalyticsSnapshotConfig>>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().finish();
    }
    let (start_at, end_at) = match body.into_inner() {
        RecalculationScope::All => (None, None),
        RecalculationScope::Range {
            start_date,
            end_date,
            timezone,
        } => {
            let settings = match crate::system_time::refresh(&pool).await {
                Ok(settings) => settings,
                Err(error) => return unavailable(&req, error),
            };
            if timezone != settings.document.timezone {
                return HttpResponse::Conflict().json(json!({
                    "success": false, "message": "系统时区已改变，请重新打开重算窗口。"
                }));
            }
            let Ok(zone) = timezone.parse() else {
                return unavailable(&req, "invalid configured timezone");
            };
            match calendar_range(start_date, end_date, zone, Utc::now()) {
                Ok((start, end)) => (Some(start), Some(end)),
                Err(message) => {
                    return HttpResponse::BadRequest()
                        .json(json!({"success":false,"message":message}));
                }
            }
        }
    };
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return unavailable(&req, error),
    };
    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error) => return unavailable(&req, error),
    };
    let audit = AuditContext::from_request(&req);
    let snapshot = config.get().await.value.mode.runs_worker();
    match schedule(&tx, &audit, &user, start_at, end_at, snapshot, false).await {
        Ok(Scheduled::Busy) => HttpResponse::Conflict().json(json!({
            "success": false, "message": "近期已有重算请求或后台正在处理统计，请稍后再试。"
        })),
        Ok(Scheduled::Initializing) => HttpResponse::ServiceUnavailable().json(json!({
            "success": false, "message": "分析快照正在初始化，请稍后再试。"
        })),
        Ok(Scheduled::Accepted(snapshot_queued)) => {
            if let Err(error) = tx.commit().await {
                return unavailable(&req, error);
            }
            HttpResponse::Accepted()
                .json(json!({"success":true,"data":{"snapshot_queued":snapshot_queued}}))
        }
        Err(error) => unavailable(&req, error),
    }
}

#[post("/api/analysis/recalculate/cancel")]
pub(crate) async fn cancel(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().finish();
    }
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return unavailable(&req, error),
    };
    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error) => return unavailable(&req, error),
    };
    let audit = AuditContext::from_request(&req);
    match cancel_jobs(&tx, &audit, &user).await {
        Ok(CancelOutcome::Busy) => HttpResponse::Conflict().json(json!({
            "success": false, "message": "后台正在处理统计，请稍后重试取消。"
        })),
        Ok(CancelOutcome::Cancelled(count)) => {
            if let Err(error) = tx.commit().await {
                return unavailable(&req, error);
            }
            HttpResponse::Ok().json(json!({"success": true, "data": {"cancelled": count}}))
        }
        Err(error) => unavailable(&req, error),
    }
}

#[post("/api/analysis/recalculate/restart")]
pub(crate) async fn restart(
    req: HttpRequest,
    pool: web::Data<Pool>,
    config: web::Data<RuntimeConfig<AnalyticsSnapshotConfig>>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().finish();
    }
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return unavailable(&req, error),
    };
    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error) => return unavailable(&req, error),
    };
    let audit = AuditContext::from_request(&req);
    let snapshot = config.get().await.value.mode.runs_worker();
    match restart_latest(&tx, &audit, &user, snapshot).await {
        Ok(RestartOutcome::Busy) => HttpResponse::Conflict().json(json!({
            "success": false, "message": "后台正在处理统计，请稍后重试。"
        })),
        Ok(RestartOutcome::Initializing) => HttpResponse::ServiceUnavailable().json(json!({
            "success": false, "message": "分析快照正在初始化，请稍后再试。"
        })),
        Ok(RestartOutcome::NotFound) => HttpResponse::Conflict().json(json!({
            "success": false, "message": "没有可重新开始的统计任务。"
        })),
        Ok(RestartOutcome::Accepted(snapshot_queued)) => {
            if let Err(error) = tx.commit().await {
                return unavailable(&req, error);
            }
            HttpResponse::Accepted()
                .json(json!({"success": true, "data": {"snapshot_queued": snapshot_queued}}))
        }
        Err(error) => unavailable(&req, error),
    }
}

enum Scheduled {
    Busy,
    Initializing,
    Accepted(bool),
}

enum CancelOutcome {
    Busy,
    Cancelled(u64),
}

enum RestartOutcome {
    Busy,
    Initializing,
    NotFound,
    Accepted(bool),
}

async fn cancel_active_rows(tx: &Transaction<'_>) -> Result<u64, tokio_postgres::Error> {
    // Match the publication lock order before updating the request or its membership.
    let build = tx
        .query_opt(
            "SELECT advance_watermark FROM analytics_snapshot_build WHERE completed_at IS NULL FOR UPDATE",
            &[],
        )
        .await?;
    let cancelled = tx
        .execute(
            "UPDATE analytics_recalculation
             SET cancelled_at = clock_timestamp(), es_pending = FALSE, es_retry_at = NULL
             WHERE cancelled_at IS NULL AND snapshot_completed_at IS NULL",
            &[],
        )
        .await?;
    if cancelled > 0
        && let Some(build) = build
    {
        // Fence publication immediately. An active worker keeps its concurrency
        // slot until it drops its staging state or its lease expires.
        tx.execute(
            "WITH restored AS (
                UPDATE analytics_outbox o
                SET status = CASE WHEN o.status = 'running' THEN 'running' ELSE 'completed' END,
                    manual_recalc_cancelled = (o.status = 'running'),
                    manual_recalc_only = (o.status = 'running'), updated_at = NOW(),
                    last_error = NULL, attempts = 0
                FROM analytics_snapshot_build_execution b
                WHERE b.execution_id = o.execution_id AND o.manual_recalc_only
                RETURNING o.execution_id
             )
             DELETE FROM analytics_snapshot_build_execution b USING restored r
             WHERE b.execution_id = r.execution_id",
            &[],
        )
        .await?;
        if !build.get::<_, bool>("advance_watermark") {
            tx.execute("DELETE FROM analytics_snapshot_build_execution", &[])
                .await?;
            tx.execute(
            "UPDATE analytics_snapshot_build SET completed_at = clock_timestamp() WHERE singleton AND NOT advance_watermark",
            &[],
        )
        .await?;
        }
    }
    Ok(cancelled)
}

async fn cancel_jobs(
    tx: &Transaction<'_>,
    audit: &AuditContext,
    user: &UserBaseI,
) -> Result<CancelOutcome, tokio_postgres::Error> {
    tx.batch_execute("SET LOCAL statement_timeout = '20s'; SET LOCAL lock_timeout = '2s';")
        .await?;
    let locked: bool = tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock($1)",
            &[&RECALCULATION_LOCK],
        )
        .await?
        .get(0);
    if !locked || !crate::analytics_snapshot::try_lock_claims(tx).await? {
        return Ok(CancelOutcome::Busy);
    }
    let cancelled = cancel_active_rows(tx).await?;
    let mut event = AuditEvent::user(
        "configuration",
        "analytics_recalculate_cancel",
        "success",
        user,
    )
    .resource("analytics", "scan_analysis");
    event.metadata = json!({"cancelled": cancelled});
    crate::audit::write(tx, audit, &event).await?;
    Ok(CancelOutcome::Cancelled(cancelled))
}

async fn restart_latest(
    tx: &Transaction<'_>,
    audit: &AuditContext,
    user: &UserBaseI,
    snapshot: bool,
) -> Result<RestartOutcome, tokio_postgres::Error> {
    tx.batch_execute("SET LOCAL statement_timeout = '20s'; SET LOCAL lock_timeout = '2s';")
        .await?;
    let locked: bool = tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock($1)",
            &[&RECALCULATION_LOCK],
        )
        .await?
        .get(0);
    if !locked {
        return Ok(RestartOutcome::Busy);
    }
    let Some(latest) = tx
        .query_opt(
            "SELECT lower(affected_period) AS start_at, upper(affected_period) AS end_at
             FROM analytics_recalculation
             ORDER BY requested_at DESC LIMIT 1",
            &[],
        )
        .await?
    else {
        return Ok(RestartOutcome::NotFound);
    };
    let start_at: Option<DateTime<Utc>> = latest.get("start_at");
    let end_at: Option<DateTime<Utc>> = latest.get("end_at");
    if !crate::analytics_snapshot::try_lock_claims(tx).await? {
        return Ok(RestartOutcome::Busy);
    }
    cancel_active_rows(tx).await?;
    match schedule_locked(
        tx,
        audit,
        user,
        start_at,
        end_at,
        snapshot,
        true,
        "analytics_recalculate_restart",
    )
    .await?
    {
        Scheduled::Busy => Ok(RestartOutcome::Busy),
        Scheduled::Initializing => Ok(RestartOutcome::Initializing),
        Scheduled::Accepted(queued) => Ok(RestartOutcome::Accepted(queued)),
    }
}

async fn schedule(
    tx: &Transaction<'_>,
    audit: &AuditContext,
    user: &UserBaseI,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
    snapshot: bool,
    skip_cooldown: bool,
) -> Result<Scheduled, tokio_postgres::Error> {
    tx.batch_execute("SET LOCAL statement_timeout = '20s'; SET LOCAL lock_timeout = '2s';")
        .await?;
    let locked: bool = tx
        .query_one(
            "SELECT pg_try_advisory_xact_lock($1)",
            &[&RECALCULATION_LOCK],
        )
        .await?
        .get(0);
    if !locked {
        return Ok(Scheduled::Busy);
    }
    if snapshot && !crate::analytics_snapshot::try_lock_claims(tx).await? {
        return Ok(Scheduled::Busy);
    }
    schedule_locked(
        tx,
        audit,
        user,
        start_at,
        end_at,
        snapshot,
        skip_cooldown,
        "analytics_recalculate",
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn schedule_locked(
    tx: &Transaction<'_>,
    audit: &AuditContext,
    user: &UserBaseI,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
    snapshot: bool,
    skip_cooldown: bool,
    audit_action: &'static str,
) -> Result<Scheduled, tokio_postgres::Error> {
    if !skip_cooldown {
        let cooling_down: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT FROM analytics_recalculation
                 WHERE requested_at > NOW() - INTERVAL '30 seconds'
                   AND cancelled_at IS NULL AND failed_at IS NULL)",
                &[],
            )
            .await?
            .get(0);
        if cooling_down {
            return Ok(Scheduled::Busy);
        }
    }

    let (build, local_total) = if snapshot {
        let queue_full: bool = tx
            .query_one(
                "SELECT COUNT(*) >= 256 FROM analytics_recalculation
                 WHERE cancelled_at IS NULL AND failed_at IS NULL
                   AND (es_pending OR (snapshot_build_started_at IS NOT NULL AND snapshot_completed_at IS NULL))",
                &[],
            )
            .await?
            .get(0);
        if queue_full {
            return Ok(Scheduled::Busy);
        }
        if tx
            .query_opt(
                "SELECT singleton FROM analytics_snapshot_build FOR UPDATE",
                &[],
            )
            .await?
            .is_none()
        {
            return Ok(Scheduled::Initializing);
        }
        match crate::analytics_snapshot::queue_recalculation(tx, start_at, end_at, false).await? {
            Some((started_at, count)) => (Some(started_at), count),
            None => (None, 0),
        }
    } else {
        (None, 0)
    };

    // Keep invalidation markers longer than the longest cache TTL plus the cold-query
    // budget. An unfinished build retains only the markers newer than that time or
    // needed to invalidate snapshot results once it publishes.
    tx.execute(
        "DELETE FROM analytics_recalculation WHERE
         GREATEST(snapshot_completed_at, snapshot_updated_at, cancelled_at, failed_at, requested_at) < clock_timestamp() - INTERVAL '25 hours'
         AND NOT es_pending
         AND (snapshot_build_started_at IS NULL OR snapshot_completed_at IS NOT NULL OR cancelled_at IS NOT NULL OR failed_at IS NOT NULL)",
        &[],
    )
    .await?;
    let requested_at: DateTime<Utc> = tx
        .query_one(
            "INSERT INTO analytics_recalculation(
                requested_at, affected_period, snapshot_build_started_at, es_pending,
                es_window_origin, es_window_start, es_window_limit, local_total
             )
             VALUES (clock_timestamp(), tstzrange($1, $2, '[)'), $3, $4, $1, $1, $2, $5)
             RETURNING requested_at",
            &[&start_at, &end_at, &build, &snapshot, &local_total],
        )
        .await?
        .get(0);
    let mut event = AuditEvent::user("configuration", audit_action, "success", user)
        .resource("analytics", "scan_analysis");
    event.metadata = json!({
        "requested_at": requested_at, "start_at": start_at, "end_at": end_at,
        "snapshot_queued": snapshot, "local_total": local_total
    });
    crate::audit::write(tx, audit, &event).await?;
    Ok(Scheduled::Accepted(snapshot))
}

fn unavailable(req: &HttpRequest, error: impl std::fmt::Display) -> HttpResponse {
    tracing::warn!(event = "AnalyticsRecalculationFailed",
        request_id = %crate::logs::write::request_id(req), %error);
    HttpResponse::ServiceUnavailable().json(json!({
        "success": false, "message": "无法提交统计重算，请稍后重试。"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, HttpMessage, dev::Service, http::StatusCode, test as awtest};
    use chrono::TimeZone;

    #[test]
    fn dates_are_inclusive_and_follow_calendar_days_during_dst() {
        let now = Utc.with_ymd_and_hms(2025, 3, 11, 0, 0, 0).unwrap();
        let day = NaiveDate::from_ymd_opt(2025, 3, 9).unwrap();
        let (start, end) = calendar_range(day, day, chrono_tz::America::New_York, now).unwrap();
        assert_eq!(start.to_rfc3339(), "2025-03-09T05:00:00+00:00");
        assert_eq!(end.to_rfc3339(), "2025-03-10T04:00:00+00:00");
        assert!(calendar_range(day.succ_opt().unwrap(), day, chrono_tz::UTC, now).is_err());
        let future = NaiveDate::from_ymd_opt(2025, 3, 12).unwrap();
        assert!(calendar_range(day, future, chrono_tz::UTC, now).is_err());
    }

    #[actix_web::test]
    #[ignore = "requires disposable ANALYTICS_TEST_DATABASE_URL"]
    async fn recalculation_is_admin_only_and_invalidates_overlapping_cache_entries() {
        let mut config: tokio_postgres::Config = std::env::var("ANALYTICS_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("recalculation_{}", uuid::Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .build()
        .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        client
            .batch_execute(
                "INSERT INTO analytics_snapshot_build(singleton, completed_at) VALUES (TRUE, NOW())
                 ON CONFLICT DO NOTHING;",
            )
            .await
            .unwrap();
        client.execute(
            "INSERT INTO runtime_configuration(namespace, document) VALUES ('general', $1), ('statistics_cache', $2)
             ON CONFLICT (namespace) DO UPDATE SET document = EXCLUDED.document",
            &[&json!(crate::system_time::GeneralSettings::default()), &json!(crate::statistics::CacheConfig::default())],
        ).await.unwrap();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(RuntimeConfig::new(
                    AnalyticsSnapshotConfig::default(),
                    0,
                )))
                .wrap_fn(|req, srv| {
                    let role = if req.headers().contains_key("test-admin") {
                        ADMIN
                    } else {
                        2
                    };
                    req.extensions_mut().insert(UserBaseI {
                        id: 7,
                        username: "test".into(),
                        role,
                        email: None,
                        limit_login: false,
                        enable_2fa: false,
                    });
                    srv.call(req)
                })
                .service(recalculate)
                .service(status)
                .service(cancel)
                .service(restart),
        )
        .await;
        let request = |admin: bool, body| {
            let builder = awtest::TestRequest::post().uri("/api/analysis/recalculate");
            let builder = if admin {
                builder.insert_header(("test-admin", "1"))
            } else {
                builder
            };
            builder.set_json(body).to_request()
        };
        let day = json!({"scope":"range","start_date":"2025-02-02","end_date":"2025-02-02","timezone":"Asia/Shanghai"});
        let response = awtest::call_service(&app, request(false, day.clone())).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let response = awtest::call_service(
            &app,
            awtest::TestRequest::get()
                .uri("/api/analysis/recalculate/status")
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let idle: serde_json::Value = awtest::call_and_read_body_json(
            &app,
            awtest::TestRequest::get()
                .uri("/api/analysis/recalculate/status")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(idle["data"]["status"], "idle");

        let response = awtest::call_service(&app, request(true, day)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let running: serde_json::Value = awtest::call_and_read_body_json(
            &app,
            awtest::TestRequest::get()
                .uri("/api/analysis/recalculate/status")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(running["data"]["status"], "running");
        assert_eq!(running["data"]["active"], true);
        assert_eq!(running["data"]["scope"], "range");
        assert_eq!(running["data"]["es_days_total"], 1);

        let start = Utc.with_ymd_and_hms(2025, 2, 1, 16, 0, 0).unwrap();
        let end = start + chrono::Duration::days(1);
        for service in [
            crate::statistics::StatisticsService::new(),
            crate::statistics::StatisticsService::new(),
        ] {
            assert!(
                service
                    .refresh_for_query(&pool, Some((start, end)), true)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                service
                    .refresh_for_query(&pool, Some((end, end + chrono::Duration::days(1))), true)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        // Cooldown blocks immediate re-submit of a fresh recalculation.
        let all = json!({"scope":"all"});
        let response = awtest::call_service(&app, request(true, all.clone())).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);

        // Restart bypasses cooldown and immediately replaces the running job.
        let response = awtest::call_service(
            &app,
            awtest::TestRequest::post()
                .uri("/api/analysis/recalculate/restart")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        // Simulate terminal failure and verify status reports failed (red badge state).
        client
            .batch_execute(
                "UPDATE analytics_recalculation
                 SET es_pending = FALSE, failed_at = NOW(), es_error = '模拟 ES 失败'
                 WHERE cancelled_at IS NULL",
            )
            .await
            .unwrap();
        let failed: serde_json::Value = awtest::call_and_read_body_json(
            &app,
            awtest::TestRequest::get()
                .uri("/api/analysis/recalculate/status")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(failed["data"]["status"], "failed");
        assert_eq!(failed["data"]["last_error"], "模拟 ES 失败");

        // Cancel clears the failed state back to idle.
        let response = awtest::call_service(
            &app,
            awtest::TestRequest::post()
                .uri("/api/analysis/recalculate/cancel")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let after_cancel: serde_json::Value = awtest::call_and_read_body_json(
            &app,
            awtest::TestRequest::get()
                .uri("/api/analysis/recalculate/status")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(after_cancel["data"]["status"], "idle");

        // Submitting a new all-scope recalculation now succeeds cleanly.
        let response = awtest::call_service(&app, request(true, all)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let service = crate::statistics::StatisticsService::new();
        assert!(
            service
                .refresh_for_query(&pool, Some((end, end + chrono::Duration::days(1))), true)
                .await
                .unwrap()
                .is_some()
        );
        let audited: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM audit_event WHERE action LIKE 'analytics_recalculate%'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(audited, 4);

        let mut writer = pool.get().await.unwrap();
        writer.batch_execute(
            "INSERT INTO users(id, username, password, role) VALUES (27, 'recalc-fixture', 'x', 2);
             INSERT INTO scan_task(id, task_id, user_id, task_source, task_kind, task_status, task_initiator, task_target)
             VALUES (27, 'recalc-fixture', 27, 'manual', 'ip', 'succeeded', 'admin', ARRAY['192.0.2.0/24']::cidr[]);
             INSERT INTO scan_task_execution(id, execution_id, task_id, execution_status)
             VALUES (27, 'manual-running', 27, 'succeeded'), (28, 'background', 27, 'succeeded'),
                    (29, 'manual-pending', 27, 'succeeded');
             INSERT INTO analytics_outbox(execution_id, status, completed_at)
             VALUES (27, 'completed', NOW() - INTERVAL '1 day'), (28, 'pending', NULL),
                    (29, 'completed', NOW() - INTERVAL '1 day');"
        ).await.unwrap();
        let tx = writer.transaction().await.unwrap();
        let (build, count) = crate::analytics_snapshot::queue_recalculation(&tx, None, None, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(count, 3);
        tx.execute("UPDATE analytics_recalculation SET snapshot_build_started_at = $1 WHERE cancelled_at IS NULL", &[&build]).await.unwrap();
        tx.execute("UPDATE analytics_outbox SET status = 'running', locked_at = NOW() WHERE execution_id = 27", &[]).await.unwrap();
        tx.commit().await.unwrap();
        drop(writer);

        let response = awtest::call_service(
            &app,
            awtest::TestRequest::post()
                .uri("/api/analysis/recalculate/cancel")
                .insert_header(("test-admin", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let rows = client
            .query(
                "SELECT status, manual_recalc_cancelled, locked_at IS NULL AS unlocked
             FROM analytics_outbox ORDER BY execution_id",
                &[],
            )
            .await
            .unwrap();
        let statuses: Vec<&str> = rows.iter().map(|row| row.get("status")).collect();
        assert_eq!(statuses, ["running", "pending", "completed"]);
        assert!(rows[0].get::<_, bool>("manual_recalc_cancelled"));
        assert!(!rows[0].get::<_, bool>("unlocked"));
        assert!(
            rows[1..]
                .iter()
                .all(|row| !row.get::<_, bool>("manual_recalc_cancelled")
                    && row.get::<_, bool>("unlocked"))
        );

        drop(app);
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
