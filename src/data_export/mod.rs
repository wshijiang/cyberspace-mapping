//! 数据管理 · 后台导出：按搜索语句匹配本地资产索引，后台写 CSV，Web 下载。
//!
//! 任务模型与 `data_import` 一致（PostgreSQL 台账 + 租约认领 + 进程内 worker），
//! 但导出是只读短任务，状态机简化为 pending/running/completed/error/cancelled。

pub mod cli;
pub mod csv;
pub mod domain;
pub mod fields;
pub mod management;
pub mod settings;
pub mod storage;
pub mod task;
pub mod worker;

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct DataExportConfig {
    pub enabled: bool,
    /// CSV 存放目录（相对路径相对配置文件目录解析）。
    pub directory: PathBuf,
    /// 单任务「全部」导出行数上限（创建时按预览 count 校验，worker 兜底）。
    pub max_rows: u64,
    /// 导出逻辑批次行数；ES 请求分段读取，每个逻辑批次更新进度。
    pub batch_size: u32,
    pub lease_seconds: u64,
    /// 终态任务文件与记录保留天数。
    pub retention_days: u32,
    /// S3 连接由部署配置指定，凭据由 AWS 凭据链提供。
    pub s3: Option<storage::S3Config>,
}

impl Default for DataExportConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            directory: PathBuf::from("./data-export"),
            max_rows: 1_000_000,
            batch_size: 2000,
            lease_seconds: 120,
            retention_days: 30,
            s3: None,
        }
    }
}

impl DataExportConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_rows == 0 {
            return Err("data_export.max_rows 必须大于 0".into());
        }
        if self.batch_size == 0 || self.batch_size > settings::MAX_BATCH_SIZE {
            return Err(format!(
                "data_export.batch_size 须在 1..={}",
                settings::MAX_BATCH_SIZE
            ));
        }
        if self.lease_seconds < 10 {
            return Err("data_export.lease_seconds 不能小于 10".into());
        }
        if self.retention_days == 0 {
            return Err("data_export.retention_days 必须大于 0".into());
        }
        if let Some(s3) = &self.s3 {
            s3.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        DataExportConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_invalid_limits() {
        assert!(
            DataExportConfig {
                max_rows: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DataExportConfig {
                batch_size: settings::MAX_BATCH_SIZE + 1,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DataExportConfig {
                lease_seconds: 5,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }
}
