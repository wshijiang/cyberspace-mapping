//! Rebuild observations whose execution metadata is present only in Elasticsearch.
use chrono::{DateTime, Utc};
use deadpool_postgres::{Pool, Transaction};
use postgres_types::Json;
use serde_json::{Value, json};
use tokio::time::{Duration, timeout};

use super::{PAGE_TIMEOUT, READ_BATCH_SIZE};
use crate::{config::AnalyticsSnapshotConfig, elasticsearch::ElasticsearchService};

const JOB_LOCK: i64 = 0x4e4d_4153_5243_0002;
const EXECUTIONS_PER_BATCH: usize = 128;
const MAX_ES_ATTEMPTS: i32 = 5;

#[derive(Debug)]
enum BatchError {
    Retryable(String),
    Terminal(String),
}

impl BatchError {
    fn message(&self) -> &str {
        match self {
            Self::Retryable(msg) | Self::Terminal(msg) => msg,
        }
    }

    fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }
}

impl From<String> for BatchError {
    fn from(value: String) -> Self {
        Self::Retryable(value)
    }
}

impl From<&str> for BatchError {
    fn from(value: &str) -> Self {
        Self::Retryable(value.to_owned())
    }
}

struct Job {
    requested_at: DateTime<Utc>,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
    after: Option<String>,
    window_start: Option<DateTime<Utc>>,
    window_limit: Option<DateTime<Utc>>,
}

pub(super) async fn process_next(
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    settings: &AnalyticsSnapshotConfig,
) -> Result<bool, String> {
    let mut client = pool.get().await.map_err(diagnostics)?;
    let tx = client.transaction().await.map_err(diagnostics)?;
    let locked: bool = tx
        .query_one("SELECT pg_try_advisory_xact_lock($1)", &[&JOB_LOCK])
        .await
        .map_err(diagnostics)?
        .get(0);
    if !locked {
        return Ok(false);
    }
    let Some(row) = tx
        .query_opt(
            "SELECT requested_at, lower(affected_period), upper(affected_period), es_after, es_window_start, es_window_limit
         FROM analytics_recalculation WHERE es_pending AND cancelled_at IS NULL AND failed_at IS NULL ORDER BY requested_at LIMIT 1",
            &[],
        )
        .await
        .map_err(diagnostics)?
    else {
        return Ok(false);
    };
    let job = Job {
        requested_at: row.get(0),
        start_at: row.get(1),
        end_at: row.get(2),
        after: row.get(3),
        window_start: row.get(4),
        window_limit: row.get(5),
    };
    let ready: bool = tx.query_one(
        "SELECT es_retry_at IS NULL OR es_retry_at <= NOW() FROM analytics_recalculation WHERE requested_at = $1",
        &[&job.requested_at],
    ).await.map_err(diagnostics)?.get(0);
    if !ready {
        return Ok(false);
    }
    tx.batch_execute("SET LOCAL statement_timeout = '5min'")
        .await
        .map_err(diagnostics)?;
    let mut pit = None;
    let result = timeout(
        Duration::from_secs(settings.execution_timeout_minutes * 60),
        process_batch(&tx, elasticsearch, &job, &mut pit, settings.max_staging_mib),
    )
    .await
    .unwrap_or_else(|_| Err(BatchError::Retryable("ES 历史统计批次超时".into())));

    let outcome = match result {
        Ok(()) => {
            // Re-check cancellation right before commit so a concurrent cancel discards in-flight work.
            let still_active: bool = tx
                .query_one(
                    "SELECT cancelled_at IS NULL AND failed_at IS NULL FROM analytics_recalculation WHERE requested_at = $1 FOR UPDATE",
                    &[&job.requested_at],
                )
                .await
                .map_err(diagnostics)?
                .get(0);
            if still_active {
                tx.commit().await.map(|()| true).map_err(diagnostics)
            } else {
                tx.rollback().await.map_err(diagnostics)?;
                Ok(false)
            }
        }
        Err(error) => {
            tx.rollback().await.map_err(diagnostics)?;
            let terminal = error.is_terminal();
            let message = error.message().to_owned();
            client.execute(
                "UPDATE analytics_recalculation
                 SET es_attempts = es_attempts + 1,
                     es_error = LEFT($3, 1000),
                     es_pending = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN FALSE ELSE TRUE END,
                     es_retry_at = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN NULL ELSE NOW() + INTERVAL '15 seconds' END,
                     failed_at = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN clock_timestamp() ELSE failed_at END
                 WHERE requested_at = $1 AND es_pending AND cancelled_at IS NULL AND es_after IS NOT DISTINCT FROM $2",
                &[&job.requested_at, &job.after, &message, &terminal, &MAX_ES_ATTEMPTS],
            ).await.map_err(diagnostics)?;
            Err(message)
        }
    };
    if let Some(id) = pit {
        let _ = timeout(
            Duration::from_secs(5),
            elasticsearch.close_analytics_pit(&id),
        )
        .await;
    }
    outcome
}

async fn process_batch(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    job: &Job,
    pit: &mut Option<String>,
    max_staging_mib: u64,
) -> Result<(), BatchError> {
    *pit = Some(
        timeout(PAGE_TIMEOUT, es.open_archive_analytics_pit())
            .await
            .map_err(|_| BatchError::Retryable("打开 ES 历史统计视图超时".into()))??,
    );
    let Some((window_start, window_limit)) = discovery_range(tx, es, pit, job).await? else {
        return finish_job(tx, job).await.map_err(BatchError::Retryable);
    };
    let window_end = window_start
        .checked_add_signed(chrono::Duration::days(1))
        .map_or(window_limit, |next| next.min(window_limit));
    let mut composite = json!({
        "size": EXECUTIONS_PER_BATCH,
        "sources": [{"execution": {"terms": {"field": "execution_id"}}}]
    });
    if let Some(after) = &job.after {
        composite["after"] = json!({"execution": after});
    }
    let query = json!({"range":{"observed_at":{
        "gte":window_start.timestamp_millis(), "lt":window_end.timestamp_millis()
    }}});
    let page = search(
        es,
        pit,
        json!({
            "size": 0, "track_total_hits": false, "query": query,
            "aggs": {"executions": {"composite": composite}}
        }),
    )
    .await?;
    let group = &page["aggregations"]["executions"];
    let buckets = group["buckets"]
        .as_array()
        .ok_or("ES 历史统计缺少执行列表")?;
    let ids: Vec<&str> = buckets
        .iter()
        .map(|bucket| {
            bucket["key"]["execution"]
                .as_str()
                .ok_or("ES 历史统计缺少执行 ID")
        })
        .collect::<Result<_, _>>()?;
    if ids.is_empty() {
        return advance_window(tx, job, window_end, window_limit)
            .await
            .map_err(BatchError::Retryable);
    }

    let mut external = Vec::<String>::new();
    let mut registered = Vec::<String>::new();
    for row in tx
        .query(
            "SELECT source.id, e.id IS NOT NULL AS registered, x.id IS NOT NULL AS rebuilt
         FROM unnest($1::TEXT[]) AS source(id)
         LEFT JOIN scan_task_execution e ON e.execution_id = source.id
         LEFT JOIN analytics_es_execution x ON x.public_id = source.id AND x.rebuilt_at = $2",
            &[&ids, &job.requested_at],
        )
        .await
        .map_err(diagnostics)?
    {
        if row.get::<_, bool>("registered") {
            registered.push(row.get("id"));
        } else if !row.get::<_, bool>("rebuilt") {
            external.push(row.get("id"));
        }
    }
    let processed_count = (external.len() + registered.len()) as i64;
    if !external.is_empty() {
        let limit_bytes = max_staging_mib.saturating_mul(1024 * 1024) as i64;
        stage_and_publish(tx, es, pit, &external, job.requested_at, limit_bytes).await?;
    }
    if !registered.is_empty() {
        queue_registered(tx, job, &registered).await?;
    }
    if processed_count > 0 {
        tx.execute(
            "UPDATE analytics_recalculation SET es_processed_executions = es_processed_executions + $2 WHERE requested_at = $1",
            &[&job.requested_at, &processed_count],
        )
        .await
        .map_err(diagnostics)?;
    }

    let after = group
        .pointer("/after_key/execution")
        .and_then(Value::as_str);
    match after {
        Some(after) if Some(after) != job.after.as_deref() => {
            tx.execute(
                "UPDATE analytics_recalculation SET es_after = $2, es_attempts = 0, es_error = NULL, es_retry_at = NULL WHERE requested_at = $1",
                &[&job.requested_at, &after],
            ).await.map_err(diagnostics)?;
        }
        Some(_) => {
            return Err(BatchError::Retryable(
                "ES 历史统计执行分页游标未推进".into(),
            ));
        }
        None if buckets.len() < EXECUTIONS_PER_BATCH => {
            advance_window(tx, job, window_end, window_limit).await?
        }
        None => return Err(BatchError::Retryable("ES 历史统计缺少执行分页游标".into())),
    }
    Ok(())
}

// Use fixed, narrow discovery windows to avoid scanning the entire retained
// history for every composite page of an all-history rebuild.
async fn discovery_range(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    job: &Job,
) -> Result<Option<(DateTime<Utc>, DateTime<Utc>)>, String> {
    if let (Some(start), Some(limit)) = (job.window_start, job.window_limit) {
        return Ok(Some((start, limit)));
    }
    let (start, limit) = if let (Some(start), Some(limit)) = (job.start_at, job.end_at) {
        (start, limit)
    } else {
        let response = search(es, pit, json!({
            "size": 0, "track_total_hits": false,
            "aggs": {"first": {"min": {"field": "observed_at"}}, "last": {"max": {"field": "observed_at"}}}
        })).await?;
        let first = response
            .pointer("/aggregations/first/value")
            .ok_or("ES 历史统计缺少起始时间")?;
        let last = response
            .pointer("/aggregations/last/value")
            .ok_or("ES 历史统计缺少结束时间")?;
        if first.is_null() && last.is_null() {
            return Ok(None);
        }
        let millis = |value: &Value| {
            value
                .as_i64()
                .or_else(|| {
                    value
                        .as_f64()
                        .filter(|ms| ms.is_finite())
                        .map(|ms| ms as i64)
                })
                .ok_or("ES 历史统计时间无效")
        };
        let start =
            DateTime::from_timestamp_millis(millis(first)?).ok_or("ES 历史统计起始时间无效")?;
        let limit = millis(last)?
            .checked_add(1)
            .and_then(DateTime::from_timestamp_millis)
            .ok_or("ES 历史统计结束时间无效")?;
        (start, limit)
    };
    tx.execute(
        "UPDATE analytics_recalculation
         SET es_window_origin = COALESCE(es_window_origin, $2),
             es_window_start = $2,
             es_window_limit = $3
         WHERE requested_at = $1",
        &[&job.requested_at, &start, &limit],
    )
    .await
    .map_err(diagnostics)?;
    Ok(Some((start, limit)))
}

async fn advance_window(
    tx: &Transaction<'_>,
    job: &Job,
    end: DateTime<Utc>,
    limit: DateTime<Utc>,
) -> Result<(), String> {
    if end >= limit {
        finish_job(tx, job).await?;
    } else {
        tx.execute(
            "UPDATE analytics_recalculation SET es_window_start = $2, es_after = NULL, es_attempts = 0,
                es_error = NULL, es_retry_at = NULL WHERE requested_at = $1",
            &[&job.requested_at, &end],
        ).await.map_err(diagnostics)?;
    }
    Ok(())
}

async fn queue_registered(tx: &Transaction<'_>, job: &Job, ids: &[String]) -> Result<(), String> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock($1)",
        &[&super::WORKER_LOCK_KEY],
    )
    .await
    .map_err(diagnostics)?;
    tx.query_one(
        "SELECT singleton FROM analytics_snapshot_build FOR UPDATE",
        &[],
    )
    .await
    .map_err(diagnostics)?;
    let linked_count: i64 = tx
        .query_one(
            "WITH candidates AS (
            SELECT e.id FROM scan_task_execution e JOIN scan_task t ON t.id = e.task_id
            LEFT JOIN analytics_outbox o ON o.execution_id = e.id
            WHERE e.execution_id = ANY($1::TEXT[]) AND e.execution_status = 'succeeded'
                AND t.task_kind = 'ip' AND (o.completed_at IS NULL OR o.completed_at < $2)
         ), queued AS (
            INSERT INTO analytics_outbox (execution_id, status, available_at)
            SELECT id, 'pending', NOW() FROM candidates ORDER BY id
            ON CONFLICT (execution_id) DO UPDATE SET status = 'pending', available_at = NOW(),
               attempts = 0, locked_at = NULL, heartbeat_at = NULL, completed_at = NULL,
               last_error = NULL, updated_at = NOW()
            WHERE analytics_outbox.status <> 'running'
            RETURNING execution_id
         ), work AS (
            SELECT execution_id FROM queued
            UNION ALL SELECT o.execution_id FROM analytics_outbox o
            JOIN candidates c ON c.id = o.execution_id WHERE o.status = 'running'
         ), added AS (
            INSERT INTO analytics_snapshot_build_execution(execution_id)
            SELECT execution_id FROM work ON CONFLICT DO NOTHING
         )
         SELECT COUNT(*)::BIGINT FROM work",
            &[&ids, &job.requested_at],
        )
        .await
        .map_err(diagnostics)?
        .get(0);
    if linked_count > 0 {
        tx.execute(
            "WITH cohort AS (
                UPDATE analytics_snapshot_build
                SET started_at = CASE WHEN completed_at IS NULL THEN started_at ELSE clock_timestamp() END,
                    advance_watermark = completed_at IS NULL AND advance_watermark, completed_at = NULL
                RETURNING started_at
             )
             UPDATE analytics_recalculation
             SET snapshot_build_started_at = cohort.started_at,
                 local_total = local_total + $2
             FROM cohort WHERE requested_at = $1",
            &[&job.requested_at, &linked_count],
        ).await.map_err(diagnostics)?;
    }
    Ok(())
}

async fn search(
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    mut body: Value,
) -> Result<Value, String> {
    body["pit"] = json!({"id": pit.as_deref().ok_or("缺少 ES 历史统计视图")?, "keep_alive": "30m"});
    let result = timeout(PAGE_TIMEOUT, es.search_analytics_pit(&body))
        .await
        .map_err(|_| "ES 历史统计查询超时")??;
    if let Some(id) = result["pit_id"].as_str() {
        *pit = Some(id.to_owned());
    }
    Ok(result)
}

enum StageError {
    StagingLimitExceeded(String),
    Other(String),
}

async fn stage_and_publish(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    requested_at: DateTime<Utc>,
    limit_bytes: i64,
) -> Result<(), BatchError> {
    tx.batch_execute(
        "CREATE TEMP TABLE nm_es_page (
            execution_id TEXT NOT NULL, scanner_id TEXT, task_source TEXT, ip_address INET NOT NULL,
            port INTEGER NOT NULL, endpoint_id TEXT, kind TEXT, service TEXT, observed_at BIGINT NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE nm_es_bounds (
            public_id TEXT PRIMARY KEY, first_at BIGINT NOT NULL, last_at BIGINT NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE nm_es_ips (
            public_id TEXT, scanner TEXT, source TEXT, ip INET, first_at BIGINT NOT NULL,
            PRIMARY KEY(public_id, scanner, source, ip)
         ) ON COMMIT DROP;
         CREATE TEMP TABLE nm_es_endpoints (
            public_id TEXT, scanner TEXT, source TEXT, dimension TEXT, label TEXT COLLATE \"C\",
            endpoint TEXT COLLATE \"C\" NOT NULL, first_at BIGINT NOT NULL,
            PRIMARY KEY(public_id, scanner, source, dimension, label, endpoint)
         ) ON COMMIT DROP;",
    )
    .await
    .map_err(diagnostics)?;

    let mut pending = vec![ids];
    while let Some(slice) = pending.pop() {
        match stage_slice(tx, es, pit, slice, limit_bytes).await {
            Ok(()) => {
                publish(tx, requested_at).await?;
                if !pending.is_empty() {
                    tx.batch_execute(
                        "TRUNCATE nm_es_page, nm_es_bounds, nm_es_ips, nm_es_endpoints;",
                    )
                    .await
                    .map_err(diagnostics)?;
                }
            }
            Err(StageError::StagingLimitExceeded(_)) if slice.len() > 1 => {
                tx.batch_execute("TRUNCATE nm_es_page, nm_es_bounds, nm_es_ips, nm_es_endpoints;")
                    .await
                    .map_err(diagnostics)?;
                let (left, right) = slice.split_at(slice.len() / 2);
                tracing::info!(
                    event = "AnalyticsEsRecalculationBatchSplit",
                    batch_size = slice.len(),
                    left_size = left.len(),
                    right_size = right.len(),
                );
                pending.push(right);
                pending.push(left);
            }
            Err(StageError::StagingLimitExceeded(error)) => {
                return Err(BatchError::Terminal(error));
            }
            Err(StageError::Other(error)) => {
                return Err(BatchError::Retryable(error));
            }
        }
    }
    Ok(())
}

async fn stage_slice(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    limit_bytes: i64,
) -> Result<(), StageError> {
    let mut after = None;
    loop {
        let mut body = json!({
            "size": READ_BATCH_SIZE, "track_total_hits": false,
            "_source": ["execution_id","scanner_id","task_source","ip_address","port","endpoint_id","kind","service","observed_at"],
            "query": {"terms": {"execution_id": ids}}, "sort": [{"_shard_doc": "asc"}]
        });
        if let Some(cursor) = &after {
            body["search_after"] = Value::clone(cursor);
        }
        let mut result = search(es, pit, body).await.map_err(StageError::Other)?;
        let hits = result
            .pointer_mut("/hits/hits")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| StageError::Other("ES 历史统计响应缺少 hits".into()))?;
        if hits.is_empty() {
            break;
        }
        let count = hits.len();
        let next = hits
            .last()
            .and_then(|hit| hit["sort"].as_array())
            .filter(|values| values.len() == 1 && values[0].is_i64())
            .map(|values| Value::Array(values.clone()))
            .ok_or_else(|| StageError::Other("ES 历史统计缺少观测分页游标".into()))?;
        if after.as_ref() == Some(&next) {
            return Err(StageError::Other("ES 历史统计观测分页游标未推进".into()));
        }
        let rows: Vec<_> = hits.iter_mut().map(|hit| hit["_source"].take()).collect();
        stage_page(tx, &rows).await.map_err(StageError::Other)?;
        let bytes: i64 = tx.query_one(
            "SELECT pg_total_relation_size('pg_temp.nm_es_ips') + pg_total_relation_size('pg_temp.nm_es_endpoints')",
            &[],
        ).await.map_err(|error| StageError::Other(diagnostics(error)))?.get(0);
        if bytes > limit_bytes {
            let max_mib = limit_bytes / (1024 * 1024);
            return Err(StageError::StagingLimitExceeded(format!(
                "ES 历史统计暂存超过 {max_mib} MiB"
            )));
        }
        after = Some(next);
        if count < READ_BATCH_SIZE {
            break;
        }
    }
    Ok(())
}

async fn stage_page(tx: &Transaction<'_>, rows: &[Value]) -> Result<(), String> {
    tx.execute(
        "INSERT INTO nm_es_page SELECT * FROM jsonb_populate_recordset(NULL::nm_es_page, $1::JSONB)",
        &[&Json(rows)],
    ).await.map_err(diagnostics)?;
    tx.batch_execute(
        "INSERT INTO nm_es_bounds SELECT execution_id, MIN(observed_at), MAX(observed_at)
         FROM nm_es_page GROUP BY execution_id
         ON CONFLICT (public_id) DO UPDATE SET first_at = LEAST(nm_es_bounds.first_at, EXCLUDED.first_at),
           last_at = GREATEST(nm_es_bounds.last_at, EXCLUDED.last_at);
         INSERT INTO nm_es_ips SELECT execution_id, COALESCE(NULLIF(BTRIM(scanner_id), ''), 'unknown'),
           COALESCE(NULLIF(BTRIM(task_source), ''), 'unknown'), ip_address, MIN(observed_at)
         FROM nm_es_page GROUP BY 1,2,3,4
         ON CONFLICT (public_id, scanner, source, ip) DO UPDATE SET first_at = LEAST(nm_es_ips.first_at, EXCLUDED.first_at);
         INSERT INTO nm_es_endpoints SELECT execution_id, COALESCE(NULLIF(BTRIM(scanner_id), ''), 'unknown'),
           COALESCE(NULLIF(BTRIM(task_source), ''), 'unknown'), dim, label,
           COALESCE(NULLIF(BTRIM(endpoint_id), ''), host(ip_address) || ':' || port::TEXT), MIN(observed_at)
         FROM nm_es_page CROSS JOIN LATERAL (VALUES ('port', port::TEXT), ('service',
           CASE WHEN kind = 'service' THEN NULLIF(LOWER(BTRIM(service)), '') END)) AS categories(dim,label)
         WHERE label IS NOT NULL GROUP BY 1,2,3,4,5,6
         ON CONFLICT (public_id, scanner, source, dimension, label, endpoint)
         DO UPDATE SET first_at = LEAST(nm_es_endpoints.first_at, EXCLUDED.first_at);
         TRUNCATE nm_es_page;",
    ).await.map_err(diagnostics)
}

async fn publish(tx: &Transaction<'_>, requested_at: DateTime<Utc>) -> Result<(), String> {
    tx.execute(
        "INSERT INTO analytics_es_execution(public_id,first_at,last_at,rebuilt_at)
         SELECT public_id,to_timestamp(first_at/1000.0),to_timestamp(last_at/1000.0),$1 FROM nm_es_bounds
         WHERE NOT EXISTS (SELECT FROM scan_task_execution e WHERE e.execution_id = public_id)
         ON CONFLICT (public_id) DO UPDATE SET first_at=EXCLUDED.first_at, last_at=EXCLUDED.last_at,
           rebuilt_at=EXCLUDED.rebuilt_at;",
        &[&requested_at],
    ).await.map_err(diagnostics)?;
    tx.batch_execute(
        "DELETE FROM analytics_es_discovery_fact f USING analytics_es_execution e, nm_es_bounds b
         WHERE f.execution_id=e.id AND e.public_id=b.public_id;
         DELETE FROM analytics_es_distribution_30m f USING analytics_es_execution e, nm_es_bounds b
         WHERE f.execution_id=e.id AND e.public_id=b.public_id;
         INSERT INTO analytics_es_discovery_fact(execution_id,owner_id,scanner_id,task_source,day_start,ip_address,first_observed_at)
         SELECT e.id,'-2147483648'::INTEGER,scanner,source,
            (to_timestamp(i.first_at/1000.0) AT TIME ZONE 'Asia/Shanghai')::DATE,ip,to_timestamp(i.first_at/1000.0)
         FROM nm_es_ips i JOIN analytics_es_execution e USING (public_id)
         WHERE NOT EXISTS (SELECT FROM scan_task_execution registered WHERE registered.execution_id = e.public_id);
         INSERT INTO analytics_es_distribution_30m(execution_id,owner_id,scanner_id,task_source,bucket_start,dimension,label,endpoint_count)
         SELECT e.id,'-2147483648'::INTEGER,scanner,source,
            date_bin('30 minutes',to_timestamp(f.first_at/1000.0),TIMESTAMPTZ '1970-01-01'),dimension,label,COUNT(*)
         FROM nm_es_endpoints f JOIN analytics_es_execution e USING (public_id)
         WHERE NOT EXISTS (SELECT FROM scan_task_execution registered WHERE registered.execution_id = e.public_id)
         GROUP BY 1,2,3,4,5,6,7;",
    ).await.map_err(diagnostics)
}

async fn finish_job(tx: &Transaction<'_>, job: &Job) -> Result<(), String> {
    if job.start_at.is_none() && job.end_at.is_none() {
        tx.execute(
            "DELETE FROM analytics_es_execution WHERE rebuilt_at <> $1",
            &[&job.requested_at],
        )
        .await
        .map_err(diagnostics)?;
    } else {
        // An execution missed by the date search can still have observations
        // elsewhere. Only expire its facts that belong to the requested dates.
        tx.execute(
            "DELETE FROM analytics_es_discovery_fact f USING analytics_es_execution e
             WHERE f.execution_id = e.id AND e.rebuilt_at <> $1
               AND ($2::TIMESTAMPTZ IS NULL OR f.first_observed_at >= $2)
               AND ($3::TIMESTAMPTZ IS NULL OR f.first_observed_at < $3)",
            &[&job.requested_at, &job.start_at, &job.end_at],
        )
        .await
        .map_err(diagnostics)?;
        tx.execute(
            "DELETE FROM analytics_es_distribution_30m f USING analytics_es_execution e
             WHERE f.execution_id = e.id AND e.rebuilt_at <> $1
               AND ($2::TIMESTAMPTZ IS NULL OR f.bucket_start >= $2)
               AND ($3::TIMESTAMPTZ IS NULL OR f.bucket_start < $3)",
            &[&job.requested_at, &job.start_at, &job.end_at],
        )
        .await
        .map_err(diagnostics)?;
        tx.execute(
            "DELETE FROM analytics_es_execution e WHERE e.rebuilt_at <> $1
             AND ($2::TIMESTAMPTZ IS NULL OR e.last_at >= $2)
             AND ($3::TIMESTAMPTZ IS NULL OR e.first_at < $3)
             AND NOT EXISTS(SELECT FROM analytics_es_discovery_fact f WHERE f.execution_id = e.id)
             AND NOT EXISTS(SELECT FROM analytics_es_distribution_30m f WHERE f.execution_id = e.id)",
            &[&job.requested_at, &job.start_at, &job.end_at],
        ).await.map_err(diagnostics)?;
    }
    // Serialize with publish_build so the cache revision changes when both paths finish.
    tx.query_one(
        "SELECT singleton FROM analytics_snapshot_build FOR UPDATE",
        &[],
    )
    .await
    .map_err(diagnostics)?;
    tx.execute(
        "UPDATE analytics_recalculation r SET es_pending = FALSE, es_after = NULL, es_attempts = 0,
            es_error = NULL, es_retry_at = NULL,
            es_window_start = es_window_limit,
            snapshot_completed_at = CASE WHEN NOT EXISTS (
                SELECT FROM analytics_snapshot_build b WHERE b.started_at = r.snapshot_build_started_at AND b.completed_at IS NULL
            ) THEN clock_timestamp() ELSE r.snapshot_completed_at END
         WHERE requested_at = $1",
        &[&job.requested_at],
    ).await.map_err(diagnostics)?;
    tracing::info!(event = "AnalyticsEsRecalculationCompleted", requested_at = %job.requested_at);
    Ok(())
}

fn diagnostics(error: impl std::error::Error + 'static) -> String {
    crate::logs::write::error_chain_diagnostics(&error)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn isolated_db() -> (Pool, String) {
        let mut config: tokio_postgres::Config = std::env::var("ANALYTICS_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("analytics_es_only_{}", uuid::Uuid::new_v4().simple());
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
            .batch_execute(include_str!(
                "../../source/database/migrate_analytics_snapshot.sql"
            ))
            .await
            .unwrap();
        client
            .batch_execute(include_str!(
                "../../source/database/migrate_analytics_page.sql"
            ))
            .await
            .unwrap();
        client.batch_execute(
            "INSERT INTO analytics_snapshot_build(singleton, completed_at) VALUES (TRUE, NOW());
             INSERT INTO analytics_recalculation(requested_at, affected_period, es_pending) VALUES
                 (NOW(), tstzrange('2026-12-16T00:00:00+08', '2026-12-17T00:00:00+08'), TRUE);",
        ).await.unwrap();
        (pool, schema)
    }

    #[tokio::test]
    #[ignore = "requires disposable ANALYTICS_TEST_DATABASE_URL"]
    async fn recalculates_es_only_executions_without_creating_tasks() {
        let (pool, schema) = isolated_db().await;
        let client = pool.get().await.unwrap();
        let fixture = crate::elasticsearch::storage_tests::EsFixture::start();
        let es = fixture.service();
        es.open_api_test_ready();
        let doc = json!({"execution_id": "es-only", "user_id": 2, "scanner_id": "archive",
            "task_source": "automatic", "ip_address": "192.0.2.1", "kind": "service",
            "service": "HTTPS", "port":443, "observed_at": 1797358361187_i64,
            "endpoint_id": "endpoint"});
        {
            let mut state = fixture.state.lock().unwrap();
            state.search_responses.push_back(json!({
                "aggregations": {"executions": {"buckets": [{"key": {"execution":"es-only"}}]}},
                "_shards": {"failed":0}
            }));
            state.search_responses.push_back(json!({
                "hits": {"hits": [{"_source": doc, "sort":[1]}, {"_source":doc, "sort":[2]}]},
                "_shards": {"failed":0}
            }));
        }
        assert!(
            process_next(&pool, &es, &AnalyticsSnapshotConfig::default())
                .await
                .unwrap()
        );
        let row = client.query_one(
            "SELECT (SELECT count(*) FROM scan_task), (SELECT count(*) FROM analytics_discovery_fact),
               (SELECT count(*) FROM analytics_discovery_fact WHERE owner_id=2),
               (SELECT sum(endpoint_count)::BIGINT FROM analytics_distribution_30m),
               (SELECT snapshot_completed_at IS NOT NULL FROM analytics_recalculation)",
            &[],
        ).await.unwrap();
        assert_eq!(
            (
                row.get::<_, i64>(0),
                row.get::<_, i64>(1),
                row.get::<_, i64>(2),
                row.get::<_, i64>(3)
            ),
            (0, 1, 0, 2)
        );
        assert!(row.get::<_, bool>(4));

        client.batch_execute(
            "INSERT INTO analytics_recalculation(requested_at, affected_period, es_pending) VALUES
                 (NOW(), tstzrange('2026-12-16T00:00:00+08', '2026-12-17T00:00:00+08'), TRUE);",
        ).await.unwrap();
        fixture
            .state
            .lock()
            .unwrap()
            .search_responses
            .push_back(json!({
                "aggregations": {"executions": {"buckets": []}}, "_shards": {"failed":0}
            }));
        assert!(
            process_next(&pool, &es, &AnalyticsSnapshotConfig::default())
                .await
                .unwrap()
        );
        assert_eq!(
            client
                .query_one("SELECT count(*) FROM analytics_discovery_fact", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires disposable ANALYTICS_TEST_DATABASE_URL"]
    async fn page_rollups_takeover_and_batch_split_work_with_es_only_facts() {
        let (pool, schema) = isolated_db().await;
        let client = pool.get().await.unwrap();
        client
            .batch_execute(
                "INSERT INTO runtime_configuration(namespace, document) VALUES
                   ('analytics_snapshot', '{\"mode\":\"snapshot\",\"page_rollups\":\"read\"}'),
                   ('general', '{\"timezone\":\"Asia/Shanghai\"}')
                 ON CONFLICT (namespace) DO UPDATE SET document = EXCLUDED.document;
                 INSERT INTO analytics_watermark(watermark_key, data_as_of) VALUES ('scan_analysis', NOW())
                 ON CONFLICT (watermark_key) DO UPDATE SET data_as_of = EXCLUDED.data_as_of;",
            )
            .await
            .unwrap();
        let fixture = crate::elasticsearch::storage_tests::EsFixture::start();
        let es = fixture.service();
        es.open_api_test_ready();
        let doc1 = json!({"execution_id": "es-1", "scanner_id": "archive",
            "task_source": "automatic", "ip_address": "192.0.2.10", "kind": "service",
            "service": "HTTPS", "port": 443, "observed_at": 1797358361187_i64,
            "endpoint_id": "ep-1"});
        let doc2 = json!({"execution_id": "es-2", "scanner_id": "archive",
            "task_source": "automatic", "ip_address": "192.0.2.11", "kind": "port",
            "port": 80, "observed_at": 1797358362187_i64, "endpoint_id": "ep-2"});

        // Stage two executions with a byte limit smaller than the combined temp tables,
        // verifying adaptive splitting publishes each single execution cleanly.
        let mut conn = pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        let mut pit = Some("pit-split".into());
        let ids = vec!["es-1".to_owned(), "es-2".to_owned()];
        {
            let mut state = fixture.state.lock().unwrap();
            // First combined attempt returns 2 hits, then overflows 0-byte limit -> wait:
            // use a limit smaller than 2-execution staging but larger than 1-execution staging
            // by giving es-1+es-2 enough distinct rows to exceed 1 page (16 KiB) vs single row.
            let mut bulk_hits = Vec::new();
            for i in 0..2000_u32 {
                let ip = format!("192.0.{}.{}", (i / 250) + 1, (i % 250) + 1);
                bulk_hits.push(json!({"_source": {
                    "execution_id": if i < 1000 { "es-1" } else { "es-2" },
                    "scanner_id": "archive", "task_source": "automatic",
                    "ip_address": ip, "kind": "port", "port": 80 + (i % 50),
                    "observed_at": 1797358361187_i64, "endpoint_id": format!("ep-{i}")
                }, "sort": [i as i64 + 1]}));
            }
            state.search_responses.push_back(json!({
                "hits": {"hits": bulk_hits}, "_shards": {"failed": 0}
            }));
            state.search_responses.push_back(json!({
                "hits": {"hits": [{"_source": doc1, "sort": [1]}]}, "_shards": {"failed": 0}
            }));
            state.search_responses.push_back(json!({
                "hits": {"hits": [{"_source": doc2, "sort": [2]}]}, "_shards": {"failed": 0}
            }));
        }
        // Combined 2000 rows exceed 256 KiB (tables + PK indexes), while each single
        // execution fits comfortably under 256 KiB after splitting.
        stage_and_publish(&tx, &es, &mut pit, &ids, Utc::now(), 256 * 1024)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        drop(conn);

        assert_eq!(
            client
                .query_one("SELECT count(*) FROM analytics_es_execution", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            2
        );

        // Verify page rollups pick up ES-only facts for admin, hide from ordinary users,
        // and omit the unreachable reserved sentinel owner scope.
        let now = chrono::TimeZone::with_ymd_and_hms(&Utc, 2026, 12, 16, 12, 0, 0).unwrap();
        crate::analytics_page::refresh_for_test(&pool, now)
            .await
            .unwrap();
        let sentinel_rows: i64 = client
            .query_one(
                "SELECT (SELECT count(*) FROM analytics_page_heat_day WHERE scope->0 = '-2147483648'::jsonb)
                      + (SELECT count(*) FROM analytics_page_distribution_day WHERE scope->0 = '-2147483648'::jsonb)",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(sentinel_rows, 0);
        let admin_heat: i64 = client
            .query_one(
                "SELECT count FROM analytics_page_heat_day WHERE day = '2026-12-16' AND scope = '[null, null, null]'::jsonb",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(admin_heat, 2);

        // Verify takeover trigger removes ES-only facts once a local execution completes.
        client
            .batch_execute(
                "INSERT INTO users(id, username, password, role) VALUES (2, 'u2', 'x', 2);
                 INSERT INTO scan_task(id, task_id, user_id, task_source, task_kind, task_status, task_initiator, task_target)
                   VALUES (1, 'task-1', 2, 'manual', 'ip', 'succeeded', 'u2', ARRAY['192.0.2.0/24']::cidr[]);
                 INSERT INTO scan_task_execution(id, execution_id, task_id, execution_status)
                   VALUES (1, 'es-1', 1, 'succeeded');
                 INSERT INTO analytics_outbox(execution_id, status) VALUES (1, 'completed');",
            )
            .await
            .unwrap();
        assert_eq!(
            client
                .query_one("SELECT count(*) FROM analytics_es_execution", &[])
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable PG database and a read-only ES source with archived observations"]
    async fn recalculates_a_real_es_day_into_an_empty_task_database() {
        let (pool, schema) = isolated_db().await;
        let day: chrono::NaiveDate = std::env::var("ANALYTICS_ARCHIVE_TEST_DAY")
            .unwrap_or_else(|_| "2026-12-16".into())
            .parse()
            .unwrap();
        let client = pool.get().await.unwrap();
        client
            .execute(
                "UPDATE analytics_recalculation SET affected_period = tstzrange(
                $1::DATE::TIMESTAMP AT TIME ZONE 'Asia/Shanghai',
                ($1::DATE + 1)::TIMESTAMP AT TIME ZONE 'Asia/Shanghai', '[)')",
                &[&day],
            )
            .await
            .unwrap();
        drop(client);
        let config =
            crate::config::Config::from_file(std::env::var("ANALYTICS_ARCHIVE_ES_CONFIG").unwrap());
        let es = ElasticsearchService::new(config.elasticsearch).unwrap();
        es.open_api_test_ready();
        let started = std::time::Instant::now();
        let mut batches = 0;
        while process_next(&pool, &es, &config.analytics_snapshot)
            .await
            .unwrap()
        {
            batches += 1;
        }
        let client = pool.get().await.unwrap();
        let row = client
            .query_one(
                "SELECT (SELECT count(*) FROM analytics_es_execution),
              (SELECT count(*) FROM analytics_discovery_fact WHERE day_start = $1),
              (SELECT count(*) FROM analytics_distribution_30m),
              (SELECT count(*) FROM scan_task_execution)",
                &[&day],
            )
            .await
            .unwrap();
        let executions: i64 = row.get(0);
        let discoveries: i64 = row.get(1);
        let distributions: i64 = row.get(2);
        assert!(executions > 0 && discoveries > 0 && distributions > 0);
        assert_eq!(row.get::<_, i64>(3), 0);
        eprintln!(
            "{executions} ES executions, {discoveries} day IP facts, {distributions} distribution rows, {batches} batches in {:?}",
            started.elapsed()
        );
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
