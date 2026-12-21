//! Rebuild observations whose execution metadata is present only in Elasticsearch.
use std::{
    collections::{HashMap, hash_map::Entry},
    net::IpAddr,
};

use chrono::{DateTime, NaiveDate, Utc};
use chrono_tz::Asia::Shanghai;
use deadpool_postgres::{Pool, Transaction};
use postgres_types::Json;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    sync::mpsc,
    time::{Duration, timeout},
};

use super::PAGE_TIMEOUT;
use crate::{
    config::AnalyticsSnapshotConfig,
    elasticsearch::{AnalyticsPitHit, ElasticsearchService},
};

const JOB_LOCK: i64 = 0x4e4d_4153_5243_0002;
const EXECUTIONS_PER_BATCH: usize = 512;
const ES_READ_PAGE_SIZE: usize = 10_000;
const MAX_ES_ATTEMPTS: i32 = 5;
const BUCKET_MILLIS: i64 = 30 * 60 * 1000;
const UNNEST_CHUNK_ROWS: usize = 50_000;
const IN_MEMORY_CAP_MIB: u64 = 256;
const PARALLEL_FETCH_THRESHOLD: usize = 64;
const PARALLEL_FETCH_STREAMS: usize = 2;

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

#[derive(Debug, Deserialize)]
struct RawObservation {
    execution_id: String,
    scanner_id: Option<String>,
    task_source: Option<String>,
    ip_address: IpAddr,
    port: i32,
    endpoint_id: Option<String>,
    kind: Option<String>,
    service: Option<String>,
    observed_at: i64,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum EndpointKey {
    Sha256([u8; 32]),
    IpPort(IpAddr, i32),
    Custom(Box<str>),
}

impl EndpointKey {
    fn from_raw(raw: Option<&str>, ip: IpAddr, port: i32) -> Self {
        let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
            return Self::IpPort(ip, port);
        };
        if let Some(bytes) = decode_hex_32(trimmed) {
            return Self::Sha256(bytes);
        }
        Self::Custom(trimmed.into())
    }

    fn heap_bytes(&self) -> usize {
        match self {
            Self::Sha256(_) | Self::IpPort(_, _) => 0,
            Self::Custom(s) => s.len(),
        }
    }
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.chunks_exact(2).enumerate() {
        out[idx] = (hex_val(chunk[0])? << 4) | hex_val(chunk[1])?;
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum DimLabel {
    Port(i32),
    Service(u32),
}

#[derive(Default)]
struct Interner {
    to_id: HashMap<String, u32>,
    values: Vec<String>,
    bytes: usize,
}

impl Interner {
    fn intern(&mut self, value: &str) -> u32 {
        if let Some(&id) = self.to_id.get(value) {
            return id;
        }
        let id = self.values.len() as u32;
        self.bytes += value.len() + 32;
        self.values.push(value.to_owned());
        self.to_id.insert(value.to_owned(), id);
        id
    }

    fn get(&self, id: u32) -> &str {
        &self.values[id as usize]
    }
}

#[derive(Default)]
struct BatchAccumulator {
    execs: Interner,
    scanners: Interner,
    sources: Interner,
    services: Interner,
    bounds: Vec<(i64, i64)>,
    ips: HashMap<(u32, u32, u32, IpAddr), i64>,
    endpoints: HashMap<(u32, u32, u32, DimLabel, EndpointKey), i64>,
    custom_endpoint_bytes: usize,
}

#[derive(Default)]
struct SnapshotExtent(Option<(DateTime<Utc>, DateTime<Utc>)>);

impl SnapshotExtent {
    fn include(&mut self, first: DateTime<Utc>, last: DateTime<Utc>) {
        self.0 = Some(
            self.0
                .map_or((first, last), |(lo, hi)| (lo.min(first), hi.max(last))),
        );
    }

    fn merge(&mut self, other: Self) {
        if let Some((first, last)) = other.0 {
            self.include(first, last);
        }
    }
}

impl BatchAccumulator {
    fn ingest(&mut self, row: RawObservation) {
        let exec = self.execs.intern(&row.execution_id);
        let exec_idx = exec as usize;
        if exec_idx == self.bounds.len() {
            self.bounds.push((row.observed_at, row.observed_at));
        } else {
            let (first, last) = &mut self.bounds[exec_idx];
            if row.observed_at < *first {
                *first = row.observed_at;
            }
            if row.observed_at > *last {
                *last = row.observed_at;
            }
        }
        let scanner_str = row
            .scanner_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let scanner = self.scanners.intern(scanner_str);
        let source_str = row
            .task_source
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let source = self.sources.intern(source_str);

        match self.ips.entry((exec, scanner, source, row.ip_address)) {
            Entry::Occupied(mut entry) => {
                if row.observed_at < *entry.get() {
                    *entry.get_mut() = row.observed_at;
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(row.observed_at);
            }
        }

        let endpoint = EndpointKey::from_raw(row.endpoint_id.as_deref(), row.ip_address, row.port);
        let service_label = if row.kind.as_deref() == Some("service") {
            row.service
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| {
                    if s.bytes().all(|b| !b.is_ascii_uppercase()) && s.is_ascii() {
                        DimLabel::Service(self.services.intern(s))
                    } else {
                        let lower = s.to_lowercase();
                        DimLabel::Service(self.services.intern(&lower))
                    }
                })
        } else {
            None
        };

        if let Some(svc) = service_label {
            self.record_endpoint(
                exec,
                scanner,
                source,
                svc,
                endpoint.clone(),
                row.observed_at,
            );
        }
        self.record_endpoint(
            exec,
            scanner,
            source,
            DimLabel::Port(row.port),
            endpoint,
            row.observed_at,
        );
    }

    fn record_endpoint(
        &mut self,
        exec: u32,
        scanner: u32,
        source: u32,
        dim_label: DimLabel,
        endpoint: EndpointKey,
        observed_at: i64,
    ) {
        match self
            .endpoints
            .entry((exec, scanner, source, dim_label, endpoint))
        {
            Entry::Occupied(mut entry) => {
                if observed_at < *entry.get() {
                    *entry.get_mut() = observed_at;
                }
            }
            Entry::Vacant(entry) => {
                self.custom_endpoint_bytes += entry.key().4.heap_bytes();
                entry.insert(observed_at);
            }
        }
    }

    fn estimated_bytes(&self) -> usize {
        self.ips.len() * 64
            + self.endpoints.len() * 96
            + self.custom_endpoint_bytes
            + self.execs.bytes
            + self.scanners.bytes
            + self.sources.bytes
            + self.services.bytes
    }

    fn is_empty(&self) -> bool {
        self.bounds.is_empty()
    }
}

#[cfg(test)]
pub(super) async fn process_next(
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    settings: &AnalyticsSnapshotConfig,
) -> Result<bool, String> {
    let mut pit = None;
    let outcome = process_next_with_pit(pool, elasticsearch, settings, &mut pit).await;
    if let Some(id) = pit {
        let _ = timeout(
            Duration::from_secs(5),
            elasticsearch.close_analytics_pit(&id),
        )
        .await;
    }
    outcome
}

pub(super) async fn process_next_with_pit(
    pool: &Pool,
    elasticsearch: &ElasticsearchService,
    settings: &AnalyticsSnapshotConfig,
    pit: &mut Option<String>,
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
    let ready: bool = tx
        .query_one(
            "SELECT es_retry_at IS NULL OR es_retry_at <= NOW() FROM analytics_recalculation WHERE requested_at = $1",
            &[&job.requested_at],
        )
        .await
        .map_err(diagnostics)?
        .get(0);
    if !ready {
        return Ok(false);
    }
    tx.batch_execute("SET LOCAL statement_timeout = '5min'")
        .await
        .map_err(diagnostics)?;
    let result = timeout(
        Duration::from_secs(settings.execution_timeout_minutes * 60),
        process_batch(&tx, elasticsearch, &job, pit, settings.max_staging_mib),
    )
    .await
    .unwrap_or_else(|_| Err(BatchError::Retryable("ES 历史统计批次超时".into())));

    match result {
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
            if let Some(id) = pit.take() {
                let _ = timeout(
                    Duration::from_secs(5),
                    elasticsearch.close_analytics_pit(&id),
                )
                .await;
            }
            let terminal = error.is_terminal();
            let message = error.message().to_owned();
            client
                .execute(
                    "UPDATE analytics_recalculation
                     SET es_attempts = es_attempts + 1,
                         es_error = LEFT($3, 1000),
                         es_pending = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN FALSE ELSE TRUE END,
                         es_retry_at = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN NULL ELSE NOW() + INTERVAL '15 seconds' END,
                         failed_at = CASE WHEN $4 OR es_attempts + 1 >= $5 THEN clock_timestamp() ELSE failed_at END
                     WHERE requested_at = $1 AND es_pending AND cancelled_at IS NULL AND es_after IS NOT DISTINCT FROM $2",
                    &[&job.requested_at, &job.after, &message, &terminal, &MAX_ES_ATTEMPTS],
                )
                .await
                .map_err(diagnostics)?;
            Err(message)
        }
    }
}

async fn process_batch(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    job: &Job,
    pit: &mut Option<String>,
    max_staging_mib: u64,
) -> Result<(), BatchError> {
    if pit.is_none() {
        *pit = Some(
            timeout(PAGE_TIMEOUT, es.open_archive_analytics_pit())
                .await
                .map_err(|_| BatchError::Retryable("打开 ES 历史统计视图超时".into()))??,
        );
    }
    let Some((window_start, window_limit)) = discovery_range(es, pit, job).await? else {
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
        persist_discovery_range(tx, job, window_start, window_limit).await?;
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
    let extent = if external.is_empty() {
        SnapshotExtent::default()
    } else {
        let mem_limit = max_staging_mib.min(IN_MEMORY_CAP_MIB) as usize * 1024 * 1024;
        let pg_limit = max_staging_mib.saturating_mul(1024 * 1024) as i64;
        process_external_slice(
            tx,
            es,
            pit,
            &external,
            job.requested_at,
            mem_limit,
            pg_limit,
        )
        .await?
    };
    if !registered.is_empty() {
        queue_registered(tx, job, &registered).await?;
    }
    persist_discovery_range(tx, job, window_start, window_limit).await?;
    record_snapshot_bounds(tx, job.requested_at, extent).await?;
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
    if buckets.len() < EXECUTIONS_PER_BATCH {
        advance_window(tx, job, window_end, window_limit).await?;
    } else {
        match after {
            Some(after) if Some(after) != job.after.as_deref() => {
                tx.execute(
                    "UPDATE analytics_recalculation SET es_after = $2, es_attempts = 0, es_error = NULL, es_retry_at = NULL WHERE requested_at = $1",
                    &[&job.requested_at, &after],
                )
                .await
                .map_err(diagnostics)?;
            }
            Some(_) => {
                return Err(BatchError::Retryable(
                    "ES 历史统计执行分页游标未推进".into(),
                ));
            }
            None => return Err(BatchError::Retryable("ES 历史统计缺少执行分页游标".into())),
        }
    }
    Ok(())
}

// Use fixed, narrow discovery windows to avoid scanning the entire retained
// history for every composite page of an all-history rebuild.
async fn discovery_range(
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
    Ok(Some((start, limit)))
}

async fn persist_discovery_range(
    tx: &Transaction<'_>,
    job: &Job,
    start: DateTime<Utc>,
    limit: DateTime<Utc>,
) -> Result<(), String> {
    // Collect observations before taking the build lock. Publish request metadata
    // in the same lock order as local publication and cancellation.
    tx.query_one(
        "SELECT singleton FROM analytics_snapshot_build FOR UPDATE",
        &[],
    )
    .await
    .map_err(diagnostics)?;
    if job.window_start.is_some() && job.window_limit.is_some() {
        return Ok(());
    }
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
    Ok(())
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
        )
        .await
        .map_err(diagnostics)?;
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
               attempts = 0, locked_at = NULL, heartbeat_at = NULL,
               manual_recalc_only = analytics_outbox.status = 'completed' OR analytics_outbox.manual_recalc_only,
               completed_at = CASE WHEN analytics_outbox.status = 'completed' OR analytics_outbox.manual_recalc_only
                   THEN analytics_outbox.completed_at END,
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
        )
        .await
        .map_err(diagnostics)?;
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

enum MemoryStageError {
    MemoryLimitExceeded,
    Other(String),
}

async fn process_external_slice(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    requested_at: DateTime<Utc>,
    mem_limit_bytes: usize,
    pg_limit_bytes: i64,
) -> Result<SnapshotExtent, BatchError> {
    let mut pending = vec![ids];
    let mut extent = SnapshotExtent::default();
    while let Some(slice) = pending.pop() {
        match fetch_and_aggregate(es, pit, slice, mem_limit_bytes).await {
            Ok(accumulator) => {
                extent.merge(
                    publish_memory(tx, requested_at, accumulator)
                        .await
                        .map_err(BatchError::Retryable)?,
                );
            }
            Err(MemoryStageError::MemoryLimitExceeded) if slice.len() > 1 => {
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
            Err(MemoryStageError::MemoryLimitExceeded) => {
                // Single execution exceeds in-memory cap: fall back to bounded PG temp staging.
                extent.merge(
                    stage_and_publish_pg(tx, es, pit, slice, requested_at, pg_limit_bytes).await?,
                );
            }
            Err(MemoryStageError::Other(error)) => {
                return Err(BatchError::Retryable(error));
            }
        }
    }
    Ok(extent)
}

/// Pipelined ES-to-Rust fetcher: keeps ES fetching the next page while Rust
/// aggregates the current page. For larger batches (>= 64 executions), splits
/// across 2 concurrent read streams sharing the same immutable PIT.
async fn fetch_and_aggregate(
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    mem_limit_bytes: usize,
) -> Result<BatchAccumulator, MemoryStageError> {
    let pit_id = pit
        .clone()
        .ok_or_else(|| MemoryStageError::Other("缺少 ES 历史统计视图".into()))?;
    let stream_count = if ids.len() >= PARALLEL_FETCH_THRESHOLD {
        PARALLEL_FETCH_STREAMS
    } else {
        1
    };
    let chunk_size = ids.len().div_ceil(stream_count);
    let (tx_pages, mut rx_pages) = mpsc::channel::<
        Result<(Vec<AnalyticsPitHit<RawObservation>>, Option<String>), String>,
    >(stream_count * 2);

    let mut handles = Vec::with_capacity(stream_count);
    for chunk in ids.chunks(chunk_size) {
        let es_cloned = es.clone();
        let chunk_ids = chunk.to_vec();
        let initial_pit = pit_id.clone();
        let sender = tx_pages.clone();
        handles.push(tokio::spawn(async move {
            let mut local_pit = initial_pit;
            let mut after: Option<Vec<Value>> = None;
            loop {
                let mut body = json!({
                    "size": ES_READ_PAGE_SIZE,
                    "track_total_hits": false,
                    "_source": ["execution_id","scanner_id","task_source","ip_address","port","endpoint_id","kind","service","observed_at"],
                    "query": {"terms": {"execution_id": &chunk_ids}},
                    "sort": [{"_shard_doc": "asc"}],
                    "pit": {"id": &local_pit, "keep_alive": "30m"}
                });
                if let Some(cursor) = &after {
                    body["search_after"] = Value::Array(cursor.clone());
                }
                let page_res = timeout(
                    PAGE_TIMEOUT,
                    es_cloned.search_analytics_pit_hits::<RawObservation>(&body),
                )
                .await
                .map_err(|_| "ES 历史统计查询超时".to_owned())
                .and_then(|res| res);
                let parsed = match page_res {
                    Ok(value) => value,
                    Err(error) => {
                        let _ = sender.send(Err(error)).await;
                        return;
                    }
                };
                if let Some(updated_pit) = parsed.pit_id.as_ref() {
                    local_pit = updated_pit.clone();
                }
                let hits = parsed.hits.map(|w| w.hits).unwrap_or_default();
                if hits.is_empty() {
                    break;
                }
                let count = hits.len();
                let next = match hits
                    .last()
                    .and_then(|hit| hit.sort.as_ref())
                    .filter(|values| values.len() == 1 && values[0].is_i64())
                {
                    Some(values) => values.clone(),
                    None => {
                        let _ = sender.send(Err("ES 历史统计缺少观测分页游标".into())).await;
                        return;
                    }
                };
                if after.as_ref() == Some(&next) {
                    let _ = sender.send(Err("ES 历史统计观测分页游标未推进".into())).await;
                    return;
                }
                let next_pit = parsed.pit_id;
                if sender.send(Ok((hits, next_pit))).await.is_err() {
                    return;
                }
                after = Some(next);
                if count < ES_READ_PAGE_SIZE {
                    break;
                }
            }
        }));
    }
    drop(tx_pages);

    let mut accumulator = BatchAccumulator::default();
    let mut overflowed = false;
    while let Some(item) = rx_pages.recv().await {
        match item {
            Ok((hits, updated_pit)) => {
                if let Some(id) = updated_pit {
                    *pit = Some(id);
                }
                for hit in hits {
                    let source = hit
                        ._source
                        .ok_or_else(|| MemoryStageError::Other("ES 历史统计缺少 _source".into()))?;
                    accumulator.ingest(source);
                }
                if accumulator.estimated_bytes() > mem_limit_bytes {
                    overflowed = true;
                    break;
                }
            }
            Err(error) => {
                for handle in handles {
                    handle.abort();
                }
                return Err(MemoryStageError::Other(error));
            }
        }
    }
    if overflowed {
        drop(rx_pages);
        for handle in handles {
            handle.abort();
        }
        return Err(MemoryStageError::MemoryLimitExceeded);
    }
    for handle in handles {
        let _ = handle.await;
    }
    Ok(accumulator)
}

async fn publish_memory(
    tx: &Transaction<'_>,
    requested_at: DateTime<Utc>,
    acc: BatchAccumulator,
) -> Result<SnapshotExtent, String> {
    if acc.is_empty() {
        return Ok(SnapshotExtent::default());
    }
    let exec_count = acc.bounds.len();
    let mut public_ids = Vec::with_capacity(exec_count);
    let mut first_ats = Vec::with_capacity(exec_count);
    let mut last_ats = Vec::with_capacity(exec_count);
    for (idx, &(first_ms, last_ms)) in acc.bounds.iter().enumerate() {
        public_ids.push(acc.execs.get(idx as u32));
        first_ats.push(DateTime::from_timestamp_millis(first_ms).ok_or("ES 历史统计起始时间无效")?);
        last_ats.push(DateTime::from_timestamp_millis(last_ms).ok_or("ES 历史统计结束时间无效")?);
    }

    let rows = tx
        .query(
            "WITH written AS (
             INSERT INTO analytics_es_execution(public_id, first_at, last_at, rebuilt_at)
             SELECT u.public_id, u.first_at, u.last_at, $4
             FROM unnest($1::TEXT[], $2::TIMESTAMPTZ[], $3::TIMESTAMPTZ[]) AS u(public_id, first_at, last_at)
             WHERE NOT EXISTS (SELECT FROM scan_task_execution e WHERE e.execution_id = u.public_id)
             ON CONFLICT (public_id) DO UPDATE
               SET first_at = EXCLUDED.first_at,
                   last_at = EXCLUDED.last_at,
                   rebuilt_at = EXCLUDED.rebuilt_at
             RETURNING public_id, id, first_at, last_at
             )
             SELECT w.public_id, w.id, LEAST(w.first_at, old.first_at), GREATEST(w.last_at, old.last_at)
             FROM written w LEFT JOIN analytics_es_execution old USING (public_id)",
            &[&public_ids, &first_ats, &last_ats, &requested_at],
        )
        .await
        .map_err(diagnostics)?;

    if rows.is_empty() {
        return Ok(SnapshotExtent::default());
    }
    let mut exec_db_ids: Vec<Option<i32>> = vec![None; exec_count];
    let mut db_id_list = Vec::with_capacity(rows.len());
    let mut extent = SnapshotExtent::default();
    for row in rows {
        let public_id: &str = row.get(0);
        let db_id: i32 = row.get(1);
        let first: DateTime<Utc> = row.get(2);
        let last: DateTime<Utc> = row.get(3);
        extent.include(first, last);
        db_id_list.push(db_id);
        if let Some(&idx) = acc.execs.to_id.get(public_id) {
            exec_db_ids[idx as usize] = Some(db_id);
        }
    }

    tx.execute(
        "DELETE FROM analytics_es_discovery_fact WHERE execution_id = ANY($1::INT[])",
        &[&db_id_list],
    )
    .await
    .map_err(diagnostics)?;
    tx.execute(
        "DELETE FROM analytics_es_distribution_30m WHERE execution_id = ANY($1::INT[])",
        &[&db_id_list],
    )
    .await
    .map_err(diagnostics)?;

    // Bulk insert discovery facts in bounded UNNEST chunks.
    let mut d_exec = Vec::with_capacity(acc.ips.len().min(UNNEST_CHUNK_ROWS));
    let mut d_scanner = Vec::with_capacity(d_exec.capacity());
    let mut d_source = Vec::with_capacity(d_exec.capacity());
    let mut d_day = Vec::with_capacity(d_exec.capacity());
    let mut d_ip = Vec::with_capacity(d_exec.capacity());
    let mut d_first = Vec::with_capacity(d_exec.capacity());

    for ((exec_idx, scanner_idx, source_idx, ip), first_ms) in &acc.ips {
        let Some(db_id) = exec_db_ids[*exec_idx as usize] else {
            continue;
        };
        let first_at =
            DateTime::from_timestamp_millis(*first_ms).ok_or("ES 历史统计观测时间无效")?;
        let day: NaiveDate = first_at.with_timezone(&Shanghai).date_naive();
        d_exec.push(db_id);
        d_scanner.push(acc.scanners.get(*scanner_idx));
        d_source.push(acc.sources.get(*source_idx));
        d_day.push(day);
        d_ip.push(*ip);
        d_first.push(first_at);
        if d_exec.len() >= UNNEST_CHUNK_ROWS {
            flush_discovery_chunk(tx, &d_exec, &d_scanner, &d_source, &d_day, &d_ip, &d_first)
                .await?;
            d_exec.clear();
            d_scanner.clear();
            d_source.clear();
            d_day.clear();
            d_ip.clear();
            d_first.clear();
        }
    }
    if !d_exec.is_empty() {
        flush_discovery_chunk(tx, &d_exec, &d_scanner, &d_source, &d_day, &d_ip, &d_first).await?;
    }

    // Roll up deduplicated endpoints into 30-minute buckets in Rust, then bulk insert.
    let mut dist: HashMap<(i32, u32, u32, i64, DimLabel), i64> =
        HashMap::with_capacity((acc.endpoints.len() / 4).max(64));
    for ((exec_idx, scanner_idx, source_idx, dim_label, _), first_ms) in acc.endpoints {
        let Some(db_id) = exec_db_ids[exec_idx as usize] else {
            continue;
        };
        let bucket_ms = first_ms.div_euclid(BUCKET_MILLIS) * BUCKET_MILLIS;
        *dist
            .entry((db_id, scanner_idx, source_idx, bucket_ms, dim_label))
            .or_insert(0) += 1;
    }

    let mut m_exec = Vec::with_capacity(dist.len().min(UNNEST_CHUNK_ROWS));
    let mut m_scanner = Vec::with_capacity(m_exec.capacity());
    let mut m_source = Vec::with_capacity(m_exec.capacity());
    let mut m_bucket = Vec::with_capacity(m_exec.capacity());
    let mut m_dim = Vec::with_capacity(m_exec.capacity());
    let mut m_label = Vec::with_capacity(m_exec.capacity());
    let mut m_count = Vec::with_capacity(m_exec.capacity());

    for ((db_id, scanner_idx, source_idx, bucket_ms, dim_label), count) in dist {
        let bucket_start =
            DateTime::from_timestamp_millis(bucket_ms).ok_or("ES 历史统计桶时间无效")?;
        let (dim, label) = match dim_label {
            DimLabel::Port(p) => ("port", p.to_string()),
            DimLabel::Service(s) => ("service", acc.services.get(s).to_owned()),
        };
        m_exec.push(db_id);
        m_scanner.push(acc.scanners.get(scanner_idx));
        m_source.push(acc.sources.get(source_idx));
        m_bucket.push(bucket_start);
        m_dim.push(dim);
        m_label.push(label);
        m_count.push(count);
        if m_exec.len() >= UNNEST_CHUNK_ROWS {
            flush_distribution_chunk(
                tx, &m_exec, &m_scanner, &m_source, &m_bucket, &m_dim, &m_label, &m_count,
            )
            .await?;
            m_exec.clear();
            m_scanner.clear();
            m_source.clear();
            m_bucket.clear();
            m_dim.clear();
            m_label.clear();
            m_count.clear();
        }
    }
    if !m_exec.is_empty() {
        flush_distribution_chunk(
            tx, &m_exec, &m_scanner, &m_source, &m_bucket, &m_dim, &m_label, &m_count,
        )
        .await?;
    }
    Ok(extent)
}

async fn flush_discovery_chunk(
    tx: &Transaction<'_>,
    execs: &[i32],
    scanners: &[&str],
    sources: &[&str],
    days: &[NaiveDate],
    ips: &[IpAddr],
    first_ats: &[DateTime<Utc>],
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO analytics_es_discovery_fact(execution_id, owner_id, scanner_id, task_source, day_start, ip_address, first_observed_at)
         SELECT u.execution_id, '-2147483648'::INTEGER, u.scanner_id, u.task_source, u.day_start, u.ip_address, u.first_observed_at
         FROM unnest($1::INT[], $2::TEXT[], $3::TEXT[], $4::DATE[], $5::INET[], $6::TIMESTAMPTZ[])
           AS u(execution_id, scanner_id, task_source, day_start, ip_address, first_observed_at)",
        &[&execs, &scanners, &sources, &days, &ips, &first_ats],
    )
    .await
    .map(|_| ())
    .map_err(diagnostics)
}

#[allow(clippy::too_many_arguments)]
async fn flush_distribution_chunk(
    tx: &Transaction<'_>,
    execs: &[i32],
    scanners: &[&str],
    sources: &[&str],
    buckets: &[DateTime<Utc>],
    dims: &[&str],
    labels: &[String],
    counts: &[i64],
) -> Result<(), String> {
    tx.execute(
        "INSERT INTO analytics_es_distribution_30m(execution_id, owner_id, scanner_id, task_source, bucket_start, dimension, label, endpoint_count)
         SELECT u.execution_id, '-2147483648'::INTEGER, u.scanner_id, u.task_source, u.bucket_start, u.dimension, u.label, u.endpoint_count
         FROM unnest($1::INT[], $2::TEXT[], $3::TEXT[], $4::TIMESTAMPTZ[], $5::TEXT[], $6::TEXT[], $7::BIGINT[])
           AS u(execution_id, scanner_id, task_source, bucket_start, dimension, label, endpoint_count)",
        &[&execs, &scanners, &sources, &buckets, &dims, &labels, &counts],
    )
    .await
    .map(|_| ())
    .map_err(diagnostics)
}

enum StageError {
    StagingLimitExceeded(String),
    Other(String),
}

/// Bounded PostgreSQL temp-table staging fallback for a single gigantic execution
/// that exceeds the in-memory budget.
async fn stage_and_publish_pg(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    requested_at: DateTime<Utc>,
    limit_bytes: i64,
) -> Result<SnapshotExtent, BatchError> {
    tx.batch_execute(
        "CREATE TEMP TABLE IF NOT EXISTS nm_es_page (
            execution_id TEXT NOT NULL, scanner_id TEXT, task_source TEXT, ip_address INET NOT NULL,
            port INTEGER NOT NULL, endpoint_id TEXT, kind TEXT, service TEXT, observed_at BIGINT NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE IF NOT EXISTS nm_es_bounds (
            public_id TEXT PRIMARY KEY, first_at BIGINT NOT NULL, last_at BIGINT NOT NULL
         ) ON COMMIT DROP;
         CREATE TEMP TABLE IF NOT EXISTS nm_es_ips (
            public_id TEXT, scanner TEXT, source TEXT, ip INET, first_at BIGINT NOT NULL,
            PRIMARY KEY(public_id, scanner, source, ip)
         ) ON COMMIT DROP;
         CREATE TEMP TABLE IF NOT EXISTS nm_es_endpoints (
            public_id TEXT, scanner TEXT, source TEXT, dimension TEXT, label TEXT COLLATE \"C\",
            endpoint TEXT COLLATE \"C\" NOT NULL, first_at BIGINT NOT NULL,
            PRIMARY KEY(public_id, scanner, source, dimension, label, endpoint)
         ) ON COMMIT DROP;
         TRUNCATE nm_es_page, nm_es_bounds, nm_es_ips, nm_es_endpoints;",
    )
    .await
    .map_err(diagnostics)?;

    let mut pending = vec![ids];
    let mut extent = SnapshotExtent::default();
    while let Some(slice) = pending.pop() {
        match stage_slice_pg(tx, es, pit, slice, limit_bytes).await {
            Ok(()) => {
                extent.merge(
                    publish_pg(tx, requested_at)
                        .await
                        .map_err(BatchError::Retryable)?,
                );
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
    Ok(extent)
}

async fn stage_slice_pg(
    tx: &Transaction<'_>,
    es: &ElasticsearchService,
    pit: &mut Option<String>,
    ids: &[String],
    limit_bytes: i64,
) -> Result<(), StageError> {
    let mut after = None;
    loop {
        let mut body = json!({
            "size": ES_READ_PAGE_SIZE, "track_total_hits": false,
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
        stage_page_pg(tx, &rows).await.map_err(StageError::Other)?;
        let bytes: i64 = tx
            .query_one(
                "SELECT pg_total_relation_size('pg_temp.nm_es_ips') + pg_total_relation_size('pg_temp.nm_es_endpoints')",
                &[],
            )
            .await
            .map_err(|error| StageError::Other(diagnostics(error)))?
            .get(0);
        if bytes > limit_bytes {
            let max_mib = limit_bytes / (1024 * 1024);
            return Err(StageError::StagingLimitExceeded(format!(
                "ES 历史统计暂存超过 {max_mib} MiB"
            )));
        }
        after = Some(next);
        if count < ES_READ_PAGE_SIZE {
            break;
        }
    }
    Ok(())
}

async fn stage_page_pg(tx: &Transaction<'_>, rows: &[Value]) -> Result<(), String> {
    tx.execute(
        "INSERT INTO nm_es_page SELECT * FROM jsonb_populate_recordset(NULL::nm_es_page, $1::JSONB)",
        &[&Json(rows)],
    )
    .await
    .map_err(diagnostics)?;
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
    )
    .await
    .map_err(diagnostics)
}

async fn publish_pg(
    tx: &Transaction<'_>,
    requested_at: DateTime<Utc>,
) -> Result<SnapshotExtent, String> {
    let extent = tx.query_one(
        "WITH written AS (
         INSERT INTO analytics_es_execution(public_id,first_at,last_at,rebuilt_at)
         SELECT public_id,to_timestamp(first_at/1000.0),to_timestamp(last_at/1000.0),$1 FROM nm_es_bounds
         WHERE NOT EXISTS (SELECT FROM scan_task_execution e WHERE e.execution_id = public_id)
         ON CONFLICT (public_id) DO UPDATE SET first_at=EXCLUDED.first_at, last_at=EXCLUDED.last_at,
           rebuilt_at=EXCLUDED.rebuilt_at
         RETURNING public_id, first_at, last_at
         )
         SELECT MIN(LEAST(w.first_at, old.first_at)), MAX(GREATEST(w.last_at, old.last_at))
         FROM written w LEFT JOIN analytics_es_execution old USING (public_id)",
        &[&requested_at],
    )
    .await
    .map_err(diagnostics)?;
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
    )
    .await
    .map_err(diagnostics)?;
    Ok(SnapshotExtent(
        extent.get::<_, Option<DateTime<Utc>>>(0).zip(extent.get(1)),
    ))
}

async fn record_snapshot_bounds(
    tx: &Transaction<'_>,
    requested_at: DateTime<Utc>,
    extent: SnapshotExtent,
) -> Result<(), String> {
    if let Some((first, last)) = extent.0 {
        tx.execute(
            "UPDATE analytics_recalculation r
             SET snapshot_affected_period = range_merge(COALESCE(r.snapshot_affected_period, r.affected_period),
                 tstzrange(date_bin('30 minutes', $2, TIMESTAMPTZ '1970-01-01 00:00:00+00'),
                           date_bin('30 minutes', $3, TIMESTAMPTZ '1970-01-01 00:00:00+00') + INTERVAL '30 minutes', '[)')),
                 snapshot_updated_at = clock_timestamp()
             WHERE requested_at = $1 AND cancelled_at IS NULL
               AND (NOT lower_inf(r.affected_period) OR NOT upper_inf(r.affected_period))",
            &[&requested_at, &first, &last],
        )
        .await
        .map_err(diagnostics)?;
    }
    Ok(())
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
        )
        .await
        .map_err(diagnostics)?;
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
    )
    .await
    .map_err(diagnostics)?;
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
        client
            .batch_execute(
                "INSERT INTO analytics_snapshot_build(singleton, completed_at) VALUES (TRUE, NOW());
                 INSERT INTO analytics_recalculation(requested_at, affected_period, es_pending) VALUES
                     (NOW(), tstzrange('2026-12-16T00:00:00+08', '2026-12-17T00:00:00+08'), TRUE);",
            )
            .await
            .unwrap();
        (pool, schema)
    }

    #[test]
    fn hex_endpoint_key_and_bucket_rounding_handle_boundaries() {
        let hex = "372a4fb528f625d409eb5ab5032f1d4480325fadac00f9ced41eac5f3786f9bc";
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(matches!(
            EndpointKey::from_raw(Some(hex), ip, 443),
            EndpointKey::Sha256(_)
        ));
        assert!(matches!(
            EndpointKey::from_raw(Some("  "), ip, 443),
            EndpointKey::IpPort(_, 443)
        ));
        assert!(matches!(
            EndpointKey::from_raw(Some("custom-ep"), ip, 443),
            EndpointKey::Custom(_)
        ));
        // Negative epoch timestamp rounds down via div_euclid just like PG date_bin.
        assert_eq!(
            (-1_i64).div_euclid(BUCKET_MILLIS) * BUCKET_MILLIS,
            -BUCKET_MILLIS
        );
        assert_eq!(0_i64.div_euclid(BUCKET_MILLIS) * BUCKET_MILLIS, 0);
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
        let mut later = doc.clone();
        later["observed_at"] = json!(
            DateTime::parse_from_rfc3339("2026-12-18T00:30:00Z")
                .unwrap()
                .timestamp_millis()
        );
        client
            .batch_execute(
                "INSERT INTO analytics_es_execution(public_id, first_at, last_at, rebuilt_at)
             VALUES ('es-only', '2026-12-14 12:15:00Z', '2026-12-14 12:15:00Z', NOW());",
            )
            .await
            .unwrap();
        {
            let mut state = fixture.state.lock().unwrap();
            state.search_responses.push_back(json!({
                "aggregations": {"executions": {"buckets": [{"key": {"execution":"es-only"}}]}},
                "_shards": {"failed":0}
            }));
            state.search_responses.push_back(json!({
                "hits": {"hits": [{"_source": doc, "sort":[1]}, {"_source":later, "sort":[2]}]},
                "_shards": {"failed":0}
            }));
        }
        assert!(
            process_next(&pool, &es, &AnalyticsSnapshotConfig::default())
                .await
                .unwrap()
        );
        let row = client
            .query_one(
                "SELECT (SELECT count(*) FROM scan_task), (SELECT count(*) FROM analytics_discovery_fact),
                   (SELECT count(*) FROM analytics_discovery_fact WHERE owner_id=2),
                   (SELECT sum(endpoint_count)::BIGINT FROM analytics_distribution_30m),
                   (SELECT snapshot_completed_at IS NOT NULL
                      AND snapshot_affected_period @> TIMESTAMPTZ '2026-12-14 12:00:00Z'
                      AND snapshot_affected_period @> TIMESTAMPTZ '2026-12-18 00:30:00Z'
                    FROM analytics_recalculation)",
                &[],
            )
            .await
            .unwrap();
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

        client
            .batch_execute(
                "INSERT INTO analytics_recalculation(requested_at, affected_period, es_pending) VALUES
                     (NOW(), tstzrange('2026-12-16T00:00:00+08', '2026-12-17T00:00:00+08'), TRUE);",
            )
            .await
            .unwrap();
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

        // Stage two executions with an in-memory limit smaller than the combined batch,
        // verifying adaptive splitting publishes each single execution cleanly.
        let mut conn = pool.get().await.unwrap();
        let tx = conn.transaction().await.unwrap();
        let mut pit = Some("pit-split".into());
        let ids = vec!["es-1".to_owned(), "es-2".to_owned()];
        {
            let mut state = fixture.state.lock().unwrap();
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
        process_external_slice(&tx, &es, &mut pit, &ids, Utc::now(), 16 * 1024, 1024 * 1024)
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
        let days: i64 = std::env::var("ANALYTICS_ARCHIVE_TEST_DAYS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(1);
        let client = pool.get().await.unwrap();
        client
            .execute(
                "UPDATE analytics_recalculation SET affected_period = tstzrange(
                $1::DATE::TIMESTAMP AT TIME ZONE 'Asia/Shanghai',
                ($1::DATE + $2::INT)::TIMESTAMP AT TIME ZONE 'Asia/Shanghai', '[)')",
                &[&day, &(days as i32)],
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
        let mut pit = None;
        while process_next_with_pit(&pool, &es, &config.analytics_snapshot, &mut pit)
            .await
            .unwrap()
        {
            batches += 1;
        }
        if let Some(id) = pit {
            es.close_analytics_pit(&id).await;
        }
        let elapsed = started.elapsed();
        let client = pool.get().await.unwrap();
        let row = client
            .query_one(
                "SELECT (SELECT count(*) FROM analytics_es_execution),
              (SELECT count(*) FROM analytics_discovery_fact WHERE day_start >= $1 AND day_start < $1 + $2::INT),
              (SELECT count(*) FROM analytics_distribution_30m),
              (SELECT count(*) FROM scan_task_execution)",
                &[&day, &(days as i32)],
            )
            .await
            .unwrap();
        let executions: i64 = row.get(0);
        let discoveries: i64 = row.get(1);
        let distributions: i64 = row.get(2);
        assert!(executions > 0 && discoveries > 0 && distributions > 0);
        assert_eq!(row.get::<_, i64>(3), 0);
        eprintln!(
            "{executions} ES executions, {discoveries} day IP facts, {distributions} distribution rows, {batches} batches in {elapsed:?}"
        );
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires disposable PG and read-only ES to verify exact equivalence between in-memory and PG staging"]
    async fn memory_and_pg_staging_produce_identical_facts_on_real_es_day() {
        let (pool_mem, schema_mem) = isolated_db().await;
        let (pool_pg, schema_pg) = isolated_db().await;
        let day: chrono::NaiveDate = std::env::var("ANALYTICS_ARCHIVE_TEST_DAY")
            .unwrap_or_else(|_| "2026-12-15".into())
            .parse()
            .unwrap();
        let config =
            crate::config::Config::from_file(std::env::var("ANALYTICS_ARCHIVE_ES_CONFIG").unwrap());
        let es = ElasticsearchService::new(config.elasticsearch).unwrap();
        es.open_api_test_ready();

        let mut pit = Some(es.open_archive_analytics_pit().await.unwrap());
        let start =
            crate::system_time::scheduled_time(Shanghai, day.and_time(chrono::NaiveTime::MIN))
                .unwrap();
        let end = crate::system_time::scheduled_time(
            Shanghai,
            day.succ_opt().unwrap().and_time(chrono::NaiveTime::MIN),
        )
        .unwrap();
        let page = search(
            &es,
            &mut pit,
            json!({
                "size": 0, "track_total_hits": false,
                "query": {"range": {"observed_at": {"gte": start.timestamp_millis(), "lt": end.timestamp_millis()}}},
                "aggs": {"executions": {"composite": {"size": 1000, "sources": [{"execution": {"terms": {"field": "execution_id"}}}]}}}
            }),
        )
        .await
        .unwrap();
        let ids: Vec<String> = page["aggregations"]["executions"]["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b["key"]["execution"].as_str().unwrap().to_owned())
            .collect();
        let req_at = Utc::now();

        let t_mem = std::time::Instant::now();
        {
            let mut conn = pool_mem.get().await.unwrap();
            let tx = conn.transaction().await.unwrap();
            process_external_slice(
                &tx,
                &es,
                &mut pit,
                &ids,
                req_at,
                256 * 1024 * 1024,
                4096 * 1024 * 1024,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }
        let d_mem = t_mem.elapsed();

        let t_pg = std::time::Instant::now();
        {
            let mut conn = pool_pg.get().await.unwrap();
            let tx = conn.transaction().await.unwrap();
            stage_and_publish_pg(&tx, &es, &mut pit, &ids, req_at, 4096 * 1024 * 1024)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        let d_pg = t_pg.elapsed();
        if let Some(id) = pit {
            es.close_analytics_pit(&id).await;
        }

        type DiscRow = (String, NaiveDate, String, String, IpAddr, DateTime<Utc>);
        type DistRow = (String, DateTime<Utc>, String, String, String, String, i64);
        let fetch_snapshot = |pool: Pool| async move {
            let c = pool.get().await.unwrap();
            let execs: Vec<(String, DateTime<Utc>, DateTime<Utc>)> = c
                .query(
                    "SELECT public_id, first_at, last_at FROM analytics_es_execution ORDER BY public_id",
                    &[],
                )
                .await
                .unwrap()
                .into_iter()
                .map(|r| (r.get(0), r.get(1), r.get(2)))
                .collect();
            let disc: Vec<DiscRow> = c
                .query(
                    "SELECT e.public_id, f.day_start, f.scanner_id, f.task_source, f.ip_address, f.first_observed_at
                     FROM analytics_es_discovery_fact f JOIN analytics_es_execution e ON e.id = f.execution_id
                     ORDER BY 1,2,3,4,5",
                    &[],
                )
                .await
                .unwrap()
                .into_iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5)))
                .collect();
            let dist: Vec<DistRow> = c
                .query(
                    "SELECT e.public_id, f.bucket_start, f.scanner_id, f.task_source, f.dimension, f.label, f.endpoint_count
                     FROM analytics_es_distribution_30m f JOIN analytics_es_execution e ON e.id = f.execution_id
                     ORDER BY 1,2,3,4,5,6",
                    &[],
                )
                .await
                .unwrap()
                .into_iter()
                .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6)))
                .collect();
            (execs, disc, dist)
        };

        let (e1, d1, m1) = fetch_snapshot(pool_mem.clone()).await;
        let (e2, d2, m2) = fetch_snapshot(pool_pg.clone()).await;
        assert_eq!(e1, e2, "execution bounds mismatch");
        assert_eq!(d1, d2, "discovery facts mismatch");
        assert_eq!(m1, m2, "distribution facts mismatch");
        eprintln!(
            "Equivalence verified ({} execs, {} IPs, {} dist rows): in-memory={d_mem:?} vs pg-staging={d_pg:?}",
            e1.len(),
            d1.len(),
            m1.len()
        );

        pool_mem
            .get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema_mem} CASCADE"))
            .await
            .unwrap();
        pool_pg
            .get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema_pg} CASCADE"))
            .await
            .unwrap();
    }
}
