use actix_web::{HttpRequest, HttpResponse, post, web};
use chrono::{DateTime, Datelike, NaiveDate, Utc};
use deadpool_postgres::{Pool, Transaction};
use serde::Deserialize;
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
    match schedule(&tx, &audit, &user, start_at, end_at, snapshot).await {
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

enum Scheduled {
    Busy,
    Initializing,
    Accepted(bool),
}

async fn schedule(
    tx: &Transaction<'_>,
    audit: &AuditContext,
    user: &UserBaseI,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
    snapshot: bool,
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
    let cooling_down: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT FROM analytics_recalculation
         WHERE requested_at > NOW() - INTERVAL '30 seconds')",
            &[],
        )
        .await?
        .get(0);
    if cooling_down {
        return Ok(Scheduled::Busy);
    }

    let build = if snapshot {
        let queue_full: bool = tx
            .query_one(
                "SELECT COUNT(*) >= 256 FROM analytics_recalculation
                 WHERE es_pending OR (snapshot_build_started_at IS NOT NULL AND snapshot_completed_at IS NULL)",
                &[],
            )
            .await?
            .get(0);
        if queue_full {
            return Ok(Scheduled::Busy);
        }
        // Serialize with claiming work before updating outbox rows. A healthy in-flight
        // execution can finish under the same build lock after this transaction commits.
        if !crate::analytics_snapshot::try_lock_claims(tx).await? {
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
        crate::analytics_snapshot::queue_recalculation(tx, start_at, end_at, false).await?
    } else {
        None
    };

    // Keep invalidation markers longer than the longest cache TTL plus the cold-query
    // budget. An unfinished build retains only the markers newer than that time or
    // needed to invalidate snapshot results once it publishes.
    tx.execute(
        "DELETE FROM analytics_recalculation WHERE
         COALESCE(snapshot_completed_at, requested_at) < clock_timestamp() - INTERVAL '25 hours'
         AND NOT es_pending
         AND (snapshot_build_started_at IS NULL OR snapshot_completed_at IS NOT NULL)",
        &[],
    )
    .await?;
    let requested_at: DateTime<Utc> = tx.query_one(
        "INSERT INTO analytics_recalculation(requested_at, affected_period, snapshot_build_started_at, es_pending)
         VALUES (clock_timestamp(), tstzrange($1, $2, '[)'), $3, $4)
         RETURNING requested_at",
        &[&start_at, &end_at, &build, &snapshot],
    ).await?.get(0);
    let mut event = AuditEvent::user("configuration", "analytics_recalculate", "success", user)
        .resource("analytics", "scan_analysis");
    event.metadata = json!({
        "requested_at": requested_at, "start_at": start_at, "end_at": end_at,
        "snapshot_queued": snapshot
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
                .service(recalculate),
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
        let response = awtest::call_service(&app, request(true, day)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let start = Utc.with_ymd_and_hms(2025, 2, 1, 16, 0, 0).unwrap();
        let end = start + chrono::Duration::days(1);
        for service in [
            crate::statistics::StatisticsService::new(),
            crate::statistics::StatisticsService::new(),
        ] {
            assert!(
                service
                    .refresh_for_query(&pool, Some((start, end)), false)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                service
                    .refresh_for_query(&pool, Some((end, end + chrono::Duration::days(1))), false)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        let all = json!({"scope":"all"});
        let response = awtest::call_service(&app, request(true, all.clone())).await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        client
            .batch_execute(
                "UPDATE analytics_recalculation SET requested_at = NOW() - INTERVAL '1 minute'",
            )
            .await
            .unwrap();
        let response = awtest::call_service(&app, request(true, all)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let service = crate::statistics::StatisticsService::new();
        assert!(
            service
                .refresh_for_query(&pool, Some((end, end + chrono::Duration::days(1))), false)
                .await
                .unwrap()
                .is_some()
        );
        let audited: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM audit_event WHERE action='analytics_recalculate'",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(audited, 2);
        drop(app);
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
