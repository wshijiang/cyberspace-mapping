//! Elasticsearch snapshot backup inspection, manual snapshot creation, SLM policy management, and restore mode.
//! Deleting snapshots, repositories, or SLM policies is intentionally unsupported.

pub mod cli;
pub mod handlers;
pub mod restore_mode;

use chrono::Utc;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::ElasticsearchConfig;

pub const ES_RESTORE_MODE_CODE: &str = "elasticsearch_restore_mode";
pub const ES_RESTORE_MODE_REQUIRED_CODE: &str = "elasticsearch_restore_mode_required";
pub const ES_RESTORE_MODE_HEADER: &str = "NM-ES-Restore-Mode";
pub const ES_RESTORE_MODE_MESSAGE: &str = "Elasticsearch 当前处于备份恢复模式，所有与 Elasticsearch 相关的业务操作已被禁止，请待退出该模式后重试。";
pub const ES_RESTORE_MODE_REQUIRED_MESSAGE: &str =
    "执行在线恢复前必须先进入 Elasticsearch 备份恢复模式。";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OnlineRestoreMode {
    CloseAndRestore,
    RenameRestore,
}

impl OnlineRestoreMode {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value.trim() {
            "close_and_restore" => Ok(Self::CloseAndRestore),
            "rename_restore" => Ok(Self::RenameRestore),
            _ => Err(
                "在线恢复仅支持 close_and_restore（关闭索引后恢复）或 rename_restore（重命名恢复）",
            ),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::CloseAndRestore => "close_and_restore",
            Self::RenameRestore => "rename_restore",
        }
    }
}

pub fn validate_index_name(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || trimmed.starts_with('_')
        || trimmed.starts_with('+')
        || trimmed.chars().any(|ch| {
            ch.is_ascii_uppercase()
                || ch.is_whitespace()
                || matches!(
                    ch,
                    '\\' | '/' | '*' | '?' | '"' | '<' | '>' | '|' | ',' | '#' | ':'
                )
        })
    {
        return Err("索引名称格式无效，必须为合法小写 Elasticsearch 索引名");
    }
    Ok(trimmed)
}

/// Validates an index name or wildcard pattern for snapshot creation or SLM policy config.
pub fn validate_index_or_pattern(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('_')
        || trimmed.starts_with('+')
        || trimmed.contains("..")
        || trimmed.chars().any(|ch| {
            ch.is_ascii_uppercase()
                || ch.is_whitespace()
                || matches!(
                    ch,
                    '\\' | '/' | '?' | '"' | '<' | '>' | '|' | ',' | '#' | ':'
                )
        })
    {
        return Err("索引名称或通配符模式格式无效，必须为小写且不能包含空白或非法字符");
    }
    Ok(trimmed)
}

pub fn validate_slm_policy_id(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || trimmed.starts_with('_')
        || trimmed.starts_with('+')
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err("SLM 策略名称格式无效，只能包含字母、数字、下划线、连字符和点，长度 1-128");
    }
    Ok(trimmed)
}

pub fn validate_slm_snapshot_name_pattern(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 200
        || trimmed.chars().any(|ch| {
            ch.is_control()
                || ch.is_whitespace()
                || matches!(ch, '\\' | '?' | '"' | '|' | ',' | '#' | '*')
        })
    {
        return Err("快照名称模板格式无效，不能为空、长度不超过 200 且不能包含空白或非法字符");
    }
    Ok(trimmed)
}

pub fn validate_slm_schedule(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("调度计划 (Quartz Cron) 不能为空且长度不能超过 128 字符");
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if !(6..=7).contains(&parts.len()) {
        return Err("调度计划必须为 6 或 7 段 Quartz Cron 表达式（例如 0 30 2 * * ?）");
    }
    if !trimmed.bytes().all(|byte| {
        byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b' ' | b'*' | b'/' | b'?' | b',' | b'-' | b'#' | b'L' | b'W' | b'l' | b'w'
            )
    }) {
        return Err("调度计划包含非法字符，请使用标准 Quartz Cron 表达式");
    }
    Ok(trimmed)
}

pub fn validate_es_duration(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err("过期时长格式无效，例如 30d、12h、7d");
    }
    let digits_len = trimmed
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digits_len == 0 || digits_len == trimmed.len() {
        return Err("过期时长格式无效，请使用正整数加时间单位（如 30d、12h、60m）");
    }
    let amount: u64 = trimmed[..digits_len]
        .parse()
        .map_err(|_| "过期时长数值过大或无效")?;
    if amount == 0 {
        return Err("过期时长数值必须大于 0");
    }
    let unit = &trimmed[digits_len..];
    if !matches!(unit, "d" | "h" | "m" | "s" | "ms" | "micros" | "nanos") {
        return Err("过期时长单位仅支持 d、h、m、s、ms、micros、nanos");
    }
    Ok(trimmed)
}

/// Validates regex pattern/replacement and computes `(original, renamed)` pairs for every
/// target index before calling Elasticsearch `_restore`.
pub fn compute_renamed_indices(
    indices: &[String],
    pattern: &str,
    replacement: &str,
) -> Result<Vec<(String, String)>, String> {
    let pattern = pattern.trim();
    let replacement = replacement.trim();
    if pattern.is_empty() || pattern.len() > 200 {
        return Err("rename_pattern 不能为空且长度不能超过 200 字符".to_owned());
    }
    if replacement.is_empty() || replacement.len() > 200 {
        return Err("rename_replacement 不能为空且长度不能超过 200 字符".to_owned());
    }
    let regex = regex::Regex::new(pattern)
        .map_err(|error| format!("rename_pattern 正则表达式无效：{error}"))?;
    let mut pairs = Vec::with_capacity(indices.len());
    let mut seen_targets = std::collections::HashSet::with_capacity(indices.len());
    for original in indices {
        let renamed = regex.replace_all(original, replacement).into_owned();
        if renamed == *original {
            return Err(format!(
                "索引 {original} 重命名后名称未发生变化，请调整 rename_pattern / rename_replacement 以避免覆盖原索引"
            ));
        }
        if renamed.starts_with(".ds-") {
            return Err(format!(
                "重命名目标索引 {renamed} 不能以 .ds- 开头，请使用常规前缀（例如 restored-$1）"
            ));
        }
        validate_index_name(&renamed)
            .map_err(|_| format!("重命名后的目标索引名称无效：{renamed}"))?;
        if !seen_targets.insert(renamed.clone()) {
            return Err(format!("多个源索引重命名后冲突为同一目标索引：{renamed}"));
        }
        pairs.push((original.clone(), renamed));
    }
    Ok(pairs)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryShardView {
    pub id: i64,
    pub primary: bool,
    pub recovery_type: String,
    pub stage: String,
    pub start_time: Option<String>,
    pub start_time_in_millis: Option<i64>,
    pub stop_time: Option<String>,
    pub stop_time_in_millis: Option<i64>,
    pub total_time_in_millis: i64,
    pub source_repository: Option<String>,
    pub source_snapshot: Option<String>,
    pub source_index: Option<String>,
    pub target_node_name: Option<String>,
    pub target_node_host: Option<String>,
    pub bytes_total: i64,
    pub bytes_recovered: i64,
    pub bytes_percent: String,
    pub files_total: i64,
    pub files_recovered: i64,
    pub files_percent: String,
    pub translog_recovered: i64,
    pub translog_total: i64,
    pub translog_percent: String,
    pub verify_index_time_in_millis: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryIndexView {
    pub index: String,
    pub health_status: Option<String>,
    pub shards_total: usize,
    pub shards_done: usize,
    pub shards_active: usize,
    pub stage_summary: String,
    pub bytes_total: i64,
    pub bytes_recovered: i64,
    pub bytes_percent: f64,
    pub files_total: i64,
    pub files_recovered: i64,
    pub total_time_in_millis: i64,
    pub source_repository: Option<String>,
    pub source_snapshot: Option<String>,
    pub shards: Vec<RecoveryShardView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoverySummaryView {
    pub total_indices: usize,
    pub total_shards: usize,
    pub done_shards: usize,
    pub active_shards: usize,
    pub total_bytes: i64,
    pub recovered_bytes: i64,
    pub bytes_percent: f64,
    pub total_files: i64,
    pub recovered_files: i64,
    pub files_percent: f64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryStatusResponse {
    pub cluster_status: Option<String>,
    pub snapshot_only: bool,
    pub summary: RecoverySummaryView,
    pub indices: Vec<RecoveryIndexView>,
}

fn calc_percent(recovered: i64, total: i64, done: bool) -> f64 {
    if total <= 0 {
        return if done { 100.0 } else { 0.0 };
    }
    ((recovered as f64 / total as f64) * 1000.0).round() / 10.0
}

pub fn parse_recovery_status(
    raw_recovery: &Value,
    raw_health: Option<&Value>,
    snapshot_only: bool,
) -> RecoveryStatusResponse {
    let cluster_status = raw_health
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let health_indices = raw_health
        .and_then(|value| value.get("indices"))
        .and_then(Value::as_object);

    let mut indices = Vec::new();
    let mut total_shards = 0usize;
    let mut done_shards = 0usize;
    let mut total_bytes = 0i64;
    let mut recovered_bytes = 0i64;
    let mut total_files = 0i64;
    let mut recovered_files = 0i64;

    if let Some(map) = raw_recovery.as_object() {
        for (index_name, info) in map {
            let Some(raw_shards) = info.get("shards").and_then(Value::as_array) else {
                continue;
            };
            let mut shards = Vec::new();
            for shard in raw_shards {
                let recovery_type = shard
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN")
                    .to_owned();
                if snapshot_only && !recovery_type.eq_ignore_ascii_case("SNAPSHOT") {
                    continue;
                }
                let stage = shard
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN")
                    .to_owned();
                let bytes_total = shard
                    .pointer("/index/size/total_in_bytes")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let bytes_recovered = shard
                    .pointer("/index/size/recovered_in_bytes")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let files_total = shard
                    .pointer("/index/files/total")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                let files_recovered = shard
                    .pointer("/index/files/recovered")
                    .and_then(Value::as_i64)
                    .unwrap_or(0);
                shards.push(RecoveryShardView {
                    id: shard.get("id").and_then(Value::as_i64).unwrap_or(0),
                    primary: shard
                        .get("primary")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    recovery_type,
                    stage,
                    start_time: shard
                        .get("start_time")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    start_time_in_millis: shard.get("start_time_in_millis").and_then(Value::as_i64),
                    stop_time: shard
                        .get("stop_time")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    stop_time_in_millis: shard.get("stop_time_in_millis").and_then(Value::as_i64),
                    total_time_in_millis: shard
                        .get("total_time_in_millis")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    source_repository: shard
                        .pointer("/source/repository")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    source_snapshot: shard
                        .pointer("/source/snapshot")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    source_index: shard
                        .pointer("/source/index")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    target_node_name: shard
                        .pointer("/target/name")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    target_node_host: shard
                        .pointer("/target/host")
                        .and_then(Value::as_str)
                        .map(str::to_owned),
                    bytes_total,
                    bytes_recovered,
                    bytes_percent: shard
                        .pointer("/index/size/percent")
                        .and_then(Value::as_str)
                        .unwrap_or("0.0%")
                        .to_owned(),
                    files_total,
                    files_recovered,
                    files_percent: shard
                        .pointer("/index/files/percent")
                        .and_then(Value::as_str)
                        .unwrap_or("0.0%")
                        .to_owned(),
                    translog_recovered: shard
                        .pointer("/translog/recovered")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    translog_total: shard
                        .pointer("/translog/total")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    translog_percent: shard
                        .pointer("/translog/percent")
                        .and_then(Value::as_str)
                        .unwrap_or("100.0%")
                        .to_owned(),
                    verify_index_time_in_millis: shard
                        .pointer("/verify_index/total_time_in_millis")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                });
            }
            if shards.is_empty() {
                continue;
            }
            shards.sort_by_key(|item| (item.id, !item.primary));
            let idx_shards_total = shards.len();
            let idx_shards_done = shards
                .iter()
                .filter(|item| item.stage.eq_ignore_ascii_case("DONE"))
                .count();
            let idx_shards_active = idx_shards_total.saturating_sub(idx_shards_done);
            let idx_bytes_total: i64 = shards.iter().map(|item| item.bytes_total).sum();
            let idx_bytes_recovered: i64 = shards.iter().map(|item| item.bytes_recovered).sum();
            let idx_files_total: i64 = shards.iter().map(|item| item.files_total).sum();
            let idx_files_recovered: i64 = shards.iter().map(|item| item.files_recovered).sum();
            let idx_time_ms: i64 = shards
                .iter()
                .map(|item| item.total_time_in_millis)
                .max()
                .unwrap_or(0);
            let source_repository = shards
                .iter()
                .find_map(|item| item.source_repository.clone());
            let source_snapshot = shards.iter().find_map(|item| item.source_snapshot.clone());
            let stage_summary = if idx_shards_active == 0 {
                "DONE".to_owned()
            } else {
                shards
                    .iter()
                    .find(|item| !item.stage.eq_ignore_ascii_case("DONE"))
                    .map(|item| item.stage.clone())
                    .unwrap_or_else(|| "IN_PROGRESS".to_owned())
            };
            let health_status = health_indices
                .and_then(|map| map.get(index_name))
                .and_then(|entry| entry.get("status"))
                .and_then(Value::as_str)
                .map(str::to_owned);

            total_shards += idx_shards_total;
            done_shards += idx_shards_done;
            total_bytes += idx_bytes_total;
            recovered_bytes += idx_bytes_recovered;
            total_files += idx_files_total;
            recovered_files += idx_files_recovered;

            indices.push(RecoveryIndexView {
                index: index_name.clone(),
                health_status,
                shards_total: idx_shards_total,
                shards_done: idx_shards_done,
                shards_active: idx_shards_active,
                stage_summary,
                bytes_total: idx_bytes_total,
                bytes_recovered: idx_bytes_recovered,
                bytes_percent: calc_percent(
                    idx_bytes_recovered,
                    idx_bytes_total,
                    idx_shards_active == 0,
                ),
                files_total: idx_files_total,
                files_recovered: idx_files_recovered,
                total_time_in_millis: idx_time_ms,
                source_repository,
                source_snapshot,
                shards,
            });
        }
    }

    // Active recoveries first, then newest/alphabetical.
    indices.sort_by(|left, right| {
        right
            .shards_active
            .cmp(&left.shards_active)
            .then_with(|| left.index.cmp(&right.index))
    });

    let active_shards = total_shards.saturating_sub(done_shards);
    let all_done = total_shards > 0 && active_shards == 0;
    RecoveryStatusResponse {
        cluster_status,
        snapshot_only,
        summary: RecoverySummaryView {
            total_indices: indices.len(),
            total_shards,
            done_shards,
            active_shards,
            total_bytes,
            recovered_bytes,
            bytes_percent: calc_percent(recovered_bytes, total_bytes, all_done),
            total_files,
            recovered_files,
            files_percent: calc_percent(recovered_files, total_files, all_done),
        },
        indices,
    }
}

pub fn validate_repository_name(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || trimmed.starts_with('_')
        || trimmed.starts_with('+')
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        return Err("快照仓库名称格式无效，只能包含字母、数字、下划线、连字符和点");
    }
    Ok(trimmed)
}

pub fn validate_snapshot_name(value: &str) -> Result<&str, &'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed == ".."
        || trimmed.starts_with('-')
        || trimmed.starts_with('_')
        || trimmed.starts_with('+')
        || !trimmed.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
    {
        return Err("快照名称必须为小写字母、数字、下划线、连字符或点，长度 1-128");
    }
    Ok(trimmed)
}

pub fn generate_snapshot_name() -> String {
    format!("nm-manual-{}", Utc::now().format("%Y%m%d-%H%M%S"))
}

pub fn normalize_remark(value: Option<&str>) -> Result<Option<String>, &'static str> {
    let trimmed = value.map(str::trim).filter(|value| !value.is_empty());
    match trimmed {
        Some(value) if value.chars().count() > 500 => Err("备注不能超过 500 个字符"),
        Some(value) => Ok(Some(value.to_owned())),
        None => Ok(None),
    }
}

pub fn sanitize_repository_settings(settings: &Value) -> Value {
    match settings {
        Value::Object(map) => {
            let mut clean = Map::new();
            for (key, value) in map {
                let lower = key.to_ascii_lowercase();
                if lower.contains("secret")
                    || lower.contains("password")
                    || lower.contains("token")
                    || lower.contains("credential")
                    || lower.contains("private_key")
                    || lower.contains("access_key")
                {
                    clean.insert(key.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    clean.insert(key.clone(), sanitize_repository_settings(value));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(sanitize_repository_settings).collect())
        }
        other => other.clone(),
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotRepositoryView {
    pub name: String,
    pub repo_type: String,
    pub settings: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotShardsView {
    pub total: i64,
    pub successful: i64,
    pub failed: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotSummaryView {
    pub snapshot: String,
    pub uuid: Option<String>,
    pub repository: String,
    pub state: String,
    pub version: Option<String>,
    pub start_time: Option<String>,
    pub start_time_in_millis: Option<i64>,
    pub end_time: Option<String>,
    pub end_time_in_millis: Option<i64>,
    pub duration_in_millis: Option<i64>,
    pub indices_count: usize,
    pub data_streams_count: usize,
    pub include_global_state: Option<bool>,
    pub shards: SnapshotShardsView,
    pub failures_count: usize,
    pub metadata: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotIndexStatView {
    pub index: String,
    pub managed: bool,
    pub shards_total: i64,
    pub shards_done: i64,
    pub total_size_in_bytes: i64,
    pub incremental_size_in_bytes: i64,
    pub total_file_count: i64,
    pub incremental_file_count: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotStatsView {
    pub total_size_in_bytes: i64,
    pub incremental_size_in_bytes: i64,
    pub total_file_count: i64,
    pub incremental_file_count: i64,
    pub indices_stats: Vec<SnapshotIndexStatView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedIndexCoverage {
    pub label: &'static str,
    pub pattern: String,
    pub covered: bool,
    pub matched_names: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotDetailView {
    pub snapshot: String,
    pub uuid: Option<String>,
    pub repository: String,
    pub state: String,
    pub version: Option<String>,
    pub reason: Option<String>,
    pub start_time: Option<String>,
    pub start_time_in_millis: Option<i64>,
    pub end_time: Option<String>,
    pub end_time_in_millis: Option<i64>,
    pub duration_in_millis: Option<i64>,
    pub include_global_state: Option<bool>,
    pub indices: Vec<String>,
    pub data_streams: Vec<String>,
    pub shards: SnapshotShardsView,
    pub failures: Vec<Value>,
    pub metadata: Value,
    pub stats: Option<SnapshotStatsView>,
    pub managed_coverage: Vec<ManagedIndexCoverage>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RunningSnapshotView {
    pub repository: String,
    pub snapshot: String,
    pub state: String,
    pub shards_total: i64,
    pub shards_done: i64,
    pub total_size_in_bytes: i64,
    pub processed_size_in_bytes: i64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlmPolicyStatsView {
    pub snapshots_taken: i64,
    pub snapshots_failed: i64,
    pub snapshots_deleted: i64,
    pub snapshot_deletion_failures: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlmStatusView {
    pub operation_mode: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlmStatsSummaryView {
    pub retention_runs: i64,
    pub retention_failed: i64,
    pub retention_timed_out: i64,
    pub retention_deletion_time: Option<String>,
    pub retention_deletion_time_millis: i64,
    pub total_snapshots_taken: i64,
    pub total_snapshots_failed: i64,
    pub total_snapshots_deleted: i64,
    pub total_snapshot_deletion_failures: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlmPolicyView {
    pub name: String,
    pub version: Option<i64>,
    pub modified_date: Option<String>,
    pub modified_date_millis: Option<i64>,
    pub schedule: Option<String>,
    pub repository: Option<String>,
    pub snapshot_name: Option<String>,
    pub config: Value,
    pub next_execution: Option<String>,
    pub next_execution_millis: Option<i64>,
    pub last_success: Option<Value>,
    pub last_failure: Option<Value>,
    pub in_progress: Option<Value>,
    pub retention: Option<Value>,
    pub stats: Option<SlmPolicyStatsView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterIndexView {
    pub name: String,
    pub managed: bool,
    pub is_data_stream: bool,
    pub status: String,
    pub health: Option<String>,
    pub docs_count: Option<i64>,
    pub store_size: Option<String>,
    pub primary_shards: Option<i64>,
}

pub fn parse_repositories(raw: &Value) -> Vec<SnapshotRepositoryView> {
    let Some(map) = raw.as_object() else {
        return Vec::new();
    };
    let mut items: Vec<_> = map
        .iter()
        .map(|(name, value)| SnapshotRepositoryView {
            name: name.clone(),
            repo_type: value
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            settings: value
                .get("settings")
                .map(sanitize_repository_settings)
                .unwrap_or_else(|| json!({})),
        })
        .collect();
    items.sort_by(|left, right| left.name.cmp(&right.name));
    items
}

pub fn parse_running_snapshots(raw: &Value) -> Vec<RunningSnapshotView> {
    let Some(snapshots) = raw.get("snapshots").and_then(Value::as_array) else {
        return Vec::new();
    };
    snapshots
        .iter()
        .map(|item| RunningSnapshotView {
            repository: item
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            snapshot: item
                .get("snapshot")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            state: item
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_owned(),
            shards_total: item
                .pointer("/shards_stats/total")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            shards_done: item
                .pointer("/shards_stats/done")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            total_size_in_bytes: item
                .pointer("/stats/total/size_in_bytes")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            processed_size_in_bytes: item
                .pointer("/stats/processed/size_in_bytes")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        })
        .collect()
}

pub fn parse_slm_status(raw: &Value) -> SlmStatusView {
    SlmStatusView {
        operation_mode: raw
            .get("operation_mode")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned(),
    }
}

pub fn parse_slm_stats(
    raw: &Value,
) -> (
    SlmStatsSummaryView,
    std::collections::HashMap<String, SlmPolicyStatsView>,
) {
    let summary = SlmStatsSummaryView {
        retention_runs: raw
            .get("retention_runs")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        retention_failed: raw
            .get("retention_failed")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        retention_timed_out: raw
            .get("retention_timed_out")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        retention_deletion_time: raw
            .get("retention_deletion_time")
            .and_then(Value::as_str)
            .map(str::to_owned),
        retention_deletion_time_millis: raw
            .get("retention_deletion_time_millis")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        total_snapshots_taken: raw
            .get("total_snapshots_taken")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        total_snapshots_failed: raw
            .get("total_snapshots_failed")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        total_snapshots_deleted: raw
            .get("total_snapshots_deleted")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        total_snapshot_deletion_failures: raw
            .get("total_snapshot_deletion_failures")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    };
    let mut by_policy = std::collections::HashMap::new();
    if let Some(items) = raw.get("policy_stats").and_then(Value::as_array) {
        for item in items {
            let Some(policy) = item.get("policy").and_then(Value::as_str) else {
                continue;
            };
            by_policy.insert(
                policy.to_owned(),
                SlmPolicyStatsView {
                    snapshots_taken: item
                        .get("snapshots_taken")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    snapshots_failed: item
                        .get("snapshots_failed")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    snapshots_deleted: item
                        .get("snapshots_deleted")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    snapshot_deletion_failures: item
                        .get("snapshot_deletion_failures")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                },
            );
        }
    }
    (summary, by_policy)
}

pub fn parse_slm_policies(
    raw: &Value,
    policy_stats: Option<&std::collections::HashMap<String, SlmPolicyStatsView>>,
) -> Vec<SlmPolicyView> {
    let Some(map) = raw.as_object() else {
        return Vec::new();
    };
    let mut policies: Vec<_> = map
        .iter()
        .map(|(name, value)| SlmPolicyView {
            name: name.clone(),
            version: value.get("version").and_then(Value::as_i64),
            modified_date: value
                .get("modified_date")
                .and_then(Value::as_str)
                .map(str::to_owned),
            modified_date_millis: value.get("modified_date_millis").and_then(Value::as_i64),
            schedule: value
                .pointer("/policy/schedule")
                .and_then(Value::as_str)
                .map(str::to_owned),
            repository: value
                .pointer("/policy/repository")
                .and_then(Value::as_str)
                .map(str::to_owned),
            snapshot_name: value
                .pointer("/policy/name")
                .and_then(Value::as_str)
                .map(str::to_owned),
            config: value
                .pointer("/policy/config")
                .cloned()
                .unwrap_or_else(|| json!({})),
            next_execution: value
                .get("next_execution")
                .and_then(Value::as_str)
                .map(str::to_owned),
            next_execution_millis: value.get("next_execution_millis").and_then(Value::as_i64),
            last_success: value.get("last_success").cloned(),
            last_failure: value.get("last_failure").cloned(),
            in_progress: value.get("in_progress").cloned(),
            retention: value.pointer("/policy/retention").cloned(),
            stats: policy_stats.and_then(|stats| stats.get(name).cloned()),
        })
        .collect();
    policies.sort_by(|left, right| left.name.cmp(&right.name));
    policies
}

pub fn parse_cluster_indices(
    config: &ElasticsearchConfig,
    raw_indices: &Value,
    raw_data_streams: Option<&Value>,
) -> Vec<ClusterIndexView> {
    let mut items = Vec::new();
    let mut seen = std::collections::HashSet::new();

    if let Some(streams) = raw_data_streams
        .and_then(|value| value.get("data_streams"))
        .and_then(Value::as_array)
    {
        for stream in streams {
            let Some(name) = stream.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.starts_with('.') || !seen.insert(name.to_owned()) {
                continue;
            }
            let health = stream
                .get("status")
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase());
            items.push(ClusterIndexView {
                name: name.to_owned(),
                managed: is_managed_index(config, name),
                is_data_stream: true,
                status: "open".to_owned(),
                health,
                docs_count: None,
                store_size: None,
                primary_shards: None,
            });
        }
    }

    if let Some(rows) = raw_indices.as_array() {
        for row in rows {
            let Some(name) = row.get("index").and_then(Value::as_str) else {
                continue;
            };
            if name.starts_with('.') || !seen.insert(name.to_owned()) {
                continue;
            }
            let docs_count = row
                .get("docs.count")
                .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()));
            let primary_shards = row
                .get("pri")
                .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse::<i64>().ok()));
            items.push(ClusterIndexView {
                name: name.to_owned(),
                managed: is_managed_index(config, name),
                is_data_stream: false,
                status: row
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("open")
                    .to_owned(),
                health: row.get("health").and_then(Value::as_str).map(str::to_owned),
                docs_count,
                store_size: row
                    .get("store.size")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                primary_shards,
            });
        }
    }

    items.sort_by(|left, right| {
        right
            .managed
            .cmp(&left.managed)
            .then_with(|| right.is_data_stream.cmp(&left.is_data_stream))
            .then_with(|| left.name.cmp(&right.name))
    });
    items
}

fn parse_shards(item: &Value) -> SnapshotShardsView {
    SnapshotShardsView {
        total: item
            .pointer("/shards/total")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        successful: item
            .pointer("/shards/successful")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        failed: item
            .pointer("/shards/failed")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    }
}

pub fn parse_snapshot_list(repository: &str, raw: &Value) -> Vec<SnapshotSummaryView> {
    let Some(snapshots) = raw.get("snapshots").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut items: Vec<_> = snapshots
        .iter()
        .map(|item| SnapshotSummaryView {
            snapshot: item
                .get("snapshot")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            uuid: item.get("uuid").and_then(Value::as_str).map(str::to_owned),
            repository: item
                .get("repository")
                .and_then(Value::as_str)
                .unwrap_or(repository)
                .to_owned(),
            state: item
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("UNKNOWN")
                .to_owned(),
            version: item
                .get("version")
                .and_then(Value::as_str)
                .map(str::to_owned),
            start_time: item
                .get("start_time")
                .and_then(Value::as_str)
                .map(str::to_owned),
            start_time_in_millis: item.get("start_time_in_millis").and_then(Value::as_i64),
            end_time: item
                .get("end_time")
                .and_then(Value::as_str)
                .map(str::to_owned),
            end_time_in_millis: item.get("end_time_in_millis").and_then(Value::as_i64),
            duration_in_millis: item.get("duration_in_millis").and_then(Value::as_i64),
            indices_count: item
                .get("indices")
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            data_streams_count: item
                .get("data_streams")
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            include_global_state: item.get("include_global_state").and_then(Value::as_bool),
            shards: parse_shards(item),
            failures_count: item
                .get("failures")
                .and_then(Value::as_array)
                .map_or(0, Vec::len),
            metadata: item.get("metadata").cloned().unwrap_or_else(|| json!({})),
        })
        .collect();
    items.sort_by(|left, right| {
        let right_ts = right
            .end_time_in_millis
            .or(right.start_time_in_millis)
            .unwrap_or(0);
        let left_ts = left
            .end_time_in_millis
            .or(left.start_time_in_millis)
            .unwrap_or(0);
        right_ts
            .cmp(&left_ts)
            .then_with(|| left.snapshot.cmp(&right.snapshot))
    });
    items
}

pub fn is_managed_index(config: &ElasticsearchConfig, name: &str) -> bool {
    let obs_prefix = format!("{}-", config.observation_index_prefix);
    let ds_backing_prefix = format!(".ds-{}-", config.dns_observation_data_stream);
    let discovery_index = format!("{}-discovery-v1", config.dns_record_index);
    let domain_asset_index = format!("{}-domain-asset-v1", config.dns_record_index);
    name.starts_with(&obs_prefix)
        || name == config.execution_endpoint_index
        || name == config.current_endpoint_index
        || name == config.dns_observation_data_stream
        || name.starts_with(&ds_backing_prefix)
        || name == config.dns_record_index
        || name == discovery_index
        || name == domain_asset_index
}

pub fn compute_managed_coverage(
    config: &ElasticsearchConfig,
    indices: &[String],
    data_streams: &[String],
) -> Vec<ManagedIndexCoverage> {
    let obs_prefix = format!("{}-", config.observation_index_prefix);
    let ds_backing_prefix = format!(".ds-{}-", config.dns_observation_data_stream);
    let discovery_index = format!("{}-discovery-v1", config.dns_record_index);
    let domain_asset_index = format!("{}-domain-asset-v1", config.dns_record_index);

    let obs_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.starts_with(&obs_prefix))
        .cloned()
        .collect();
    let exec_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.as_str() == config.execution_endpoint_index)
        .cloned()
        .collect();
    let current_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.as_str() == config.current_endpoint_index)
        .cloned()
        .collect();
    let mut dns_obs_matches: Vec<String> = data_streams
        .iter()
        .filter(|name| name.as_str() == config.dns_observation_data_stream)
        .cloned()
        .collect();
    dns_obs_matches.extend(
        indices
            .iter()
            .filter(|name| name.starts_with(&ds_backing_prefix))
            .cloned(),
    );
    let dns_rec_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.as_str() == config.dns_record_index)
        .cloned()
        .collect();
    let discovery_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.as_str() == discovery_index)
        .cloned()
        .collect();
    let domain_asset_matches: Vec<String> = indices
        .iter()
        .filter(|name| name.as_str() == domain_asset_index)
        .cloned()
        .collect();

    vec![
        ManagedIndexCoverage {
            label: "原始扫描观察索引",
            pattern: format!("{}-*", config.observation_index_prefix),
            covered: !obs_matches.is_empty(),
            matched_names: obs_matches,
        },
        ManagedIndexCoverage {
            label: "执行端点投影索引",
            pattern: config.execution_endpoint_index.clone(),
            covered: !exec_matches.is_empty(),
            matched_names: exec_matches,
        },
        ManagedIndexCoverage {
            label: "当前端点投影索引",
            pattern: config.current_endpoint_index.clone(),
            covered: !current_matches.is_empty(),
            matched_names: current_matches,
        },
        ManagedIndexCoverage {
            label: "DNS 观察数据流",
            pattern: config.dns_observation_data_stream.clone(),
            covered: !dns_obs_matches.is_empty(),
            matched_names: dns_obs_matches,
        },
        ManagedIndexCoverage {
            label: "DNS 记录索引",
            pattern: config.dns_record_index.clone(),
            covered: !dns_rec_matches.is_empty(),
            matched_names: dns_rec_matches,
        },
        ManagedIndexCoverage {
            label: "域名发现快照索引",
            pattern: discovery_index,
            covered: !discovery_matches.is_empty(),
            matched_names: discovery_matches,
        },
        ManagedIndexCoverage {
            label: "域名资产索引",
            pattern: domain_asset_index,
            covered: !domain_asset_matches.is_empty(),
            matched_names: domain_asset_matches,
        },
    ]
}

fn parse_snapshot_stats(config: &ElasticsearchConfig, raw: &Value) -> Option<SnapshotStatsView> {
    let entry = raw.get("snapshots")?.as_array()?.first()?;
    let total_size_in_bytes = entry
        .pointer("/stats/total/size_in_bytes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let incremental_size_in_bytes = entry
        .pointer("/stats/incremental/size_in_bytes")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let total_file_count = entry
        .pointer("/stats/total/file_count")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let incremental_file_count = entry
        .pointer("/stats/incremental/file_count")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut indices_stats = Vec::new();
    if let Some(indices_map) = entry.get("indices").and_then(Value::as_object) {
        for (index, info) in indices_map {
            indices_stats.push(SnapshotIndexStatView {
                index: index.clone(),
                managed: is_managed_index(config, index),
                shards_total: info
                    .pointer("/shards_stats/total")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                shards_done: info
                    .pointer("/shards_stats/done")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                total_size_in_bytes: info
                    .pointer("/stats/total/size_in_bytes")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                incremental_size_in_bytes: info
                    .pointer("/stats/incremental/size_in_bytes")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                total_file_count: info
                    .pointer("/stats/total/file_count")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
                incremental_file_count: info
                    .pointer("/stats/incremental/file_count")
                    .and_then(Value::as_i64)
                    .unwrap_or(0),
            });
        }
        indices_stats.sort_by(|left, right| {
            right
                .total_size_in_bytes
                .cmp(&left.total_size_in_bytes)
                .then_with(|| left.index.cmp(&right.index))
        });
    }
    Some(SnapshotStatsView {
        total_size_in_bytes,
        incremental_size_in_bytes,
        total_file_count,
        incremental_file_count,
        indices_stats,
    })
}

pub fn parse_snapshot_detail(
    config: &ElasticsearchConfig,
    repository: &str,
    raw: &Value,
    status_raw: Option<&Value>,
) -> Option<SnapshotDetailView> {
    let item = raw.get("snapshots")?.as_array()?.first()?;
    let mut indices: Vec<String> = item
        .get("indices")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    indices.sort();
    let mut data_streams: Vec<String> = item
        .get("data_streams")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    data_streams.sort();
    let failures = item
        .get("failures")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let managed_coverage = compute_managed_coverage(config, &indices, &data_streams);
    let stats = status_raw.and_then(|value| parse_snapshot_stats(config, value));

    Some(SnapshotDetailView {
        snapshot: item
            .get("snapshot")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        uuid: item.get("uuid").and_then(Value::as_str).map(str::to_owned),
        repository: item
            .get("repository")
            .and_then(Value::as_str)
            .unwrap_or(repository)
            .to_owned(),
        state: item
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN")
            .to_owned(),
        version: item
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned),
        reason: item
            .get("reason")
            .and_then(Value::as_str)
            .map(str::to_owned),
        start_time: item
            .get("start_time")
            .and_then(Value::as_str)
            .map(str::to_owned),
        start_time_in_millis: item.get("start_time_in_millis").and_then(Value::as_i64),
        end_time: item
            .get("end_time")
            .and_then(Value::as_str)
            .map(str::to_owned),
        end_time_in_millis: item.get("end_time_in_millis").and_then(Value::as_i64),
        duration_in_millis: item.get("duration_in_millis").and_then(Value::as_i64),
        include_global_state: item.get("include_global_state").and_then(Value::as_bool),
        indices,
        data_streams,
        shards: parse_shards(item),
        failures,
        metadata: item.get("metadata").cloned().unwrap_or_else(|| json!({})),
        stats,
        managed_coverage,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_repository_and_snapshot_names_strictly() {
        assert_eq!(
            validate_repository_name("es_repo-1.prod"),
            Ok("es_repo-1.prod")
        );
        assert!(validate_repository_name("../etc").is_err());
        assert!(validate_repository_name("_all").is_err());
        assert!(validate_repository_name("repo/name").is_err());
        assert!(validate_repository_name("").is_err());

        assert_eq!(
            validate_snapshot_name("nm-manual-20261224-120000"),
            Ok("nm-manual-20261224-120000")
        );
        assert!(validate_snapshot_name("UpperCase").is_err());
        assert!(validate_snapshot_name("snap*").is_err());
        assert!(validate_snapshot_name("..").is_err());
    }

    #[test]
    fn redacts_sensitive_repository_settings() {
        let input = json!({
            "bucket": "nm-backups",
            "secret_key": "do-not-leak",
            "nested": {
                "access_key": "ak",
                "endpoint": "https://s3.internal"
            }
        });
        let sanitized = sanitize_repository_settings(&input);
        assert_eq!(sanitized["bucket"], "nm-backups");
        assert_eq!(sanitized["secret_key"], "[REDACTED]");
        assert_eq!(sanitized["nested"]["access_key"], "[REDACTED]");
        assert_eq!(sanitized["nested"]["endpoint"], "https://s3.internal");
    }

    #[test]
    fn parses_snapshot_detail_and_managed_coverage() {
        let config = ElasticsearchConfig::default();
        let raw = json!({
            "snapshots": [{
                "snapshot": "snap-1",
                "uuid": "u-1",
                "state": "SUCCESS",
                "version": "9.5.0",
                "indices": [
                    "network-mapping-scan-observations-v1-2026.12",
                    "network-mapping-execution-endpoints-v2",
                    "network-mapping-endpoints-current-v3",
                    ".ds-network-mapping-dns-observations-2026.12.24-000001",
                    "network-mapping-dns-records-v1",
                    "other-index"
                ],
                "data_streams": ["network-mapping-dns-observations"],
                "include_global_state": false,
                "start_time": "2026-12-24T01:00:00.000Z",
                "start_time_in_millis": 1798074000000_i64,
                "end_time": "2026-12-24T01:01:00.000Z",
                "end_time_in_millis": 1798074060000_i64,
                "duration_in_millis": 60000,
                "shards": {"total": 6, "successful": 6, "failed": 0},
                "failures": [],
                "metadata": {"remark": "before upgrade"}
            }]
        });
        let status = json!({
            "snapshots": [{
                "stats": {
                    "total": {"size_in_bytes": 10240, "file_count": 12},
                    "incremental": {"size_in_bytes": 2048, "file_count": 3}
                },
                "indices": {
                    "network-mapping-endpoints-current-v3": {
                        "shards_stats": {"total": 1, "done": 1},
                        "stats": {
                            "total": {"size_in_bytes": 8192, "file_count": 8},
                            "incremental": {"size_in_bytes": 1024, "file_count": 2}
                        }
                    }
                }
            }]
        });
        let detail = parse_snapshot_detail(&config, "backup_repo", &raw, Some(&status)).unwrap();
        assert_eq!(detail.snapshot, "snap-1");
        assert_eq!(detail.state, "SUCCESS");
        assert_eq!(detail.stats.as_ref().unwrap().total_size_in_bytes, 10240);
        assert!(detail.stats.as_ref().unwrap().indices_stats[0].managed);
        let covered = detail
            .managed_coverage
            .iter()
            .filter(|item| item.covered)
            .count();
        assert_eq!(covered, 5);
    }

    #[test]
    fn online_restore_mode_only_allows_close_or_rename() {
        assert_eq!(
            OnlineRestoreMode::parse("close_and_restore"),
            Ok(OnlineRestoreMode::CloseAndRestore)
        );
        assert_eq!(
            OnlineRestoreMode::parse("rename_restore"),
            Ok(OnlineRestoreMode::RenameRestore)
        );
        assert!(OnlineRestoreMode::parse("delete_and_restore").is_err());
        assert!(OnlineRestoreMode::parse("overwrite").is_err());
    }

    #[test]
    fn compute_renamed_indices_validates_pattern_conflicts_and_identity() {
        let indices = vec![
            "network-mapping-endpoints-current-v3".to_owned(),
            "network-mapping-dns-records-v1".to_owned(),
        ];
        let pairs = compute_renamed_indices(&indices, "(.+)", "restored-$1").unwrap();
        assert_eq!(
            pairs[0],
            (
                "network-mapping-endpoints-current-v3".to_owned(),
                "restored-network-mapping-endpoints-current-v3".to_owned()
            )
        );
        // Identity rename must be rejected to avoid overwriting live indices.
        assert!(compute_renamed_indices(&indices, "(.+)", "$1").is_err());
        // Colliding rename targets must be rejected.
        assert!(compute_renamed_indices(&indices, "(.+)", "same-index").is_err());
        // Invalid uppercase rename target must be rejected.
        assert!(compute_renamed_indices(&indices, "(.+)", "RESTORED-$1").is_err());
    }

    #[test]
    fn parses_recovery_status_with_snapshot_filter() {
        let raw = json!({
            "restored-idx": {
                "shards": [
                    {
                        "id": 0,
                        "type": "SNAPSHOT",
                        "stage": "INDEX",
                        "primary": true,
                        "total_time_in_millis": 1200,
                        "source": { "repository": "backup-test", "snapshot": "snap-1", "index": "orig-idx" },
                        "target": { "name": "es-node-1", "host": "127.0.0.1" },
                        "index": {
                            "size": { "total_in_bytes": 1000, "recovered_in_bytes": 500, "percent": "50.0%" },
                            "files": { "total": 10, "recovered": 5, "percent": "50.0%" }
                        },
                        "translog": { "recovered": 0, "total": 0, "percent": "100.0%" },
                        "verify_index": { "total_time_in_millis": 0 }
                    },
                    {
                        "id": 1,
                        "type": "EXISTING_STORE",
                        "stage": "DONE",
                        "primary": true,
                        "total_time_in_millis": 50
                    }
                ]
            }
        });
        let health = json!({
            "status": "yellow",
            "indices": { "restored-idx": { "status": "yellow" } }
        });
        let snapshot_only = parse_recovery_status(&raw, Some(&health), true);
        assert_eq!(snapshot_only.cluster_status.as_deref(), Some("yellow"));
        assert_eq!(snapshot_only.summary.total_shards, 1);
        assert_eq!(snapshot_only.summary.active_shards, 1);
        assert_eq!(snapshot_only.summary.bytes_percent, 50.0);
        assert_eq!(
            snapshot_only.indices[0].source_repository.as_deref(),
            Some("backup-test")
        );

        let all = parse_recovery_status(&raw, Some(&health), false);
        assert_eq!(all.summary.total_shards, 2);
        assert_eq!(all.summary.done_shards, 1);
    }

    #[test]
    fn validates_slm_policy_fields_and_index_patterns() {
        assert_eq!(
            validate_slm_policy_id("nm-daily-snapshots"),
            Ok("nm-daily-snapshots")
        );
        assert!(validate_slm_policy_id("../bad").is_err());
        assert!(validate_slm_policy_id("_internal").is_err());
        assert!(validate_slm_policy_id("").is_err());

        assert_eq!(
            validate_slm_snapshot_name_pattern("<nm-daily-{now/d}>"),
            Ok("<nm-daily-{now/d}>")
        );
        assert!(validate_slm_snapshot_name_pattern("has space").is_err());
        assert!(validate_slm_snapshot_name_pattern("").is_err());

        assert_eq!(validate_slm_schedule("0 30 2 * * ?"), Ok("0 30 2 * * ?"));
        assert_eq!(validate_slm_schedule("0 0 3 * * ? *"), Ok("0 0 3 * * ? *"));
        assert!(validate_slm_schedule("0 30 2 * *").is_err());
        assert!(validate_slm_schedule("0 30 2 * * ?; rm -rf").is_err());

        assert_eq!(validate_es_duration("30d"), Ok("30d"));
        assert_eq!(validate_es_duration("12h"), Ok("12h"));
        assert!(validate_es_duration("0d").is_err());
        assert!(validate_es_duration("30w").is_err());
        assert!(validate_es_duration("abc").is_err());

        assert_eq!(
            validate_index_or_pattern("network-mapping-scan-observations-v1-*"),
            Ok("network-mapping-scan-observations-v1-*")
        );
        assert_eq!(validate_index_or_pattern("*"), Ok("*"));
        assert!(validate_index_or_pattern("UpperCase-*").is_err());
        assert!(validate_index_or_pattern("../etc").is_err());
    }

    #[test]
    fn parses_slm_policies_stats_and_cluster_indices() {
        let stats_raw = json!({
            "retention_runs": 4,
            "retention_failed": 0,
            "retention_timed_out": 0,
            "retention_deletion_time": "12ms",
            "retention_deletion_time_millis": 12,
            "total_snapshots_taken": 10,
            "total_snapshots_failed": 1,
            "total_snapshots_deleted": 2,
            "total_snapshot_deletion_failures": 0,
            "policy_stats": [{
                "policy": "nm-daily",
                "snapshots_taken": 10,
                "snapshots_failed": 1,
                "snapshots_deleted": 2,
                "snapshot_deletion_failures": 0
            }]
        });
        let (summary, by_policy) = parse_slm_stats(&stats_raw);
        assert_eq!(summary.total_snapshots_taken, 10);
        assert_eq!(summary.retention_runs, 4);

        let policies_raw = json!({
            "nm-daily": {
                "version": 3,
                "modified_date": "2026-12-25T01:00:00.000Z",
                "modified_date_millis": 1798160400000_i64,
                "next_execution": "2026-12-26T02:30:00.000Z",
                "next_execution_millis": 1798252200000_i64,
                "policy": {
                    "name": "<nm-daily-{now/d}>",
                    "schedule": "0 30 2 * * ?",
                    "repository": "prod_repo",
                    "config": {
                        "indices": ["network-mapping-endpoints-current-v3"],
                        "ignore_unavailable": true,
                        "include_global_state": false
                    },
                    "retention": {
                        "expire_after": "30d",
                        "min_count": 7,
                        "max_count": 60
                    }
                }
            }
        });
        let policies = parse_slm_policies(&policies_raw, Some(&by_policy));
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].version, Some(3));
        assert_eq!(policies[0].stats.as_ref().unwrap().snapshots_taken, 10);

        let status = parse_slm_status(&json!({"operation_mode": "RUNNING"}));
        assert_eq!(status.operation_mode, "RUNNING");

        let config = ElasticsearchConfig::default();
        let indices_raw = json!([
            {"index": ".kibana_1", "status": "open", "health": "green", "docs.count": "5", "store.size": "1kb", "pri": "1"},
            {"index": "other-index", "status": "open", "health": "yellow", "docs.count": "12", "store.size": "2kb", "pri": "1"},
            {"index": "network-mapping-endpoints-current-v3", "status": "open", "health": "green", "docs.count": "100", "store.size": "1mb", "pri": "2"}
        ]);
        let streams_raw = json!({
            "data_streams": [
                {"name": ".logs-internal", "status": "GREEN"},
                {"name": "network-mapping-dns-observations", "status": "GREEN"}
            ]
        });
        let parsed = parse_cluster_indices(&config, &indices_raw, Some(&streams_raw));
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "network-mapping-dns-observations");
        assert!(parsed[0].managed && parsed[0].is_data_stream);
        assert_eq!(parsed[1].name, "network-mapping-endpoints-current-v3");
        assert!(parsed[1].managed && !parsed[1].is_data_stream);
        assert_eq!(parsed[2].name, "other-index");
        assert!(!parsed[2].managed);
    }
}
