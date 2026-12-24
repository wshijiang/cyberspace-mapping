//! Elasticsearch snapshot backup inspection, manual snapshot creation, and restore mode.
//! Deleting snapshots or repositories is intentionally unsupported.

pub mod cli;
pub mod handlers;
pub mod restore_mode;

use chrono::Utc;
use serde::Serialize;
use serde_json::{Map, Value, json};

use crate::config::ElasticsearchConfig;

pub const ES_RESTORE_MODE_CODE: &str = "elasticsearch_restore_mode";
pub const ES_RESTORE_MODE_HEADER: &str = "NM-ES-Restore-Mode";
pub const ES_RESTORE_MODE_MESSAGE: &str = "Elasticsearch 当前处于备份恢复模式，所有与 Elasticsearch 相关的操作已被禁止，请待退出该模式后重试。";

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

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlmPolicyView {
    pub name: String,
    pub schedule: Option<String>,
    pub repository: Option<String>,
    pub snapshot_name: Option<String>,
    pub next_execution: Option<String>,
    pub last_success: Option<Value>,
    pub last_failure: Option<Value>,
    pub retention: Option<Value>,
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

pub fn parse_slm_policies(raw: &Value) -> Vec<SlmPolicyView> {
    let Some(map) = raw.as_object() else {
        return Vec::new();
    };
    let mut policies: Vec<_> = map
        .iter()
        .map(|(name, value)| SlmPolicyView {
            name: name.clone(),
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
            next_execution: value
                .get("next_execution")
                .and_then(Value::as_str)
                .map(str::to_owned),
            last_success: value.get("last_success").cloned(),
            last_failure: value.get("last_failure").cloned(),
            retention: value.pointer("/policy/retention").cloned(),
        })
        .collect();
    policies.sort_by(|left, right| left.name.cmp(&right.name));
    policies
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
}
