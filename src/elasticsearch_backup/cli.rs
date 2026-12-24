//! CLI management commands for Elasticsearch backup restore mode (PostgreSQL-only).

use std::io::{self, IsTerminal, Write};

use clap::Subcommand;
use deadpool_postgres::Pool;
use serde_json::json;

use crate::audit::AuditContext;
use crate::config::OutputFormat;
use crate::elasticsearch_backup::restore_mode::{
    RestoreModeSnapshot, RestoreModeTransitionError, StartupRestoreSource,
    enter_runtime_restore_mode, exit_runtime_restore_mode, load_restore_mode_history,
    load_runtime_record,
};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Debug, Subcommand)]
pub enum EsBackupCommand {
    /// 管理 Elasticsearch 备份恢复模式（仅需 PostgreSQL，不连接 Elasticsearch）
    #[command(name = "restore-mode")]
    RestoreMode {
        #[command(subcommand)]
        command: RestoreModeCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum RestoreModeCommand {
    /// 查看当前 Elasticsearch 备份恢复模式状态
    Status {
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
    /// 进入 Elasticsearch 备份恢复模式（运行中服务会自动生效，禁止所有 ES 操作）
    Enter {
        /// 操作说明（1-500 字）
        #[arg(long, default_value = "CLI 管理员手动进入 ES 备份恢复模式")]
        reason: String,
    },
    /// 退出 Elasticsearch 备份恢复模式
    Exit {
        /// 跳过交互确认
        #[arg(long)]
        yes: bool,
    },
    /// 查看 Elasticsearch 备份恢复模式变更历史
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
}

pub async fn execute(
    command: &EsBackupCommand,
    pool: &Pool,
    startup_source: Option<StartupRestoreSource>,
) -> CliResult {
    match command {
        EsBackupCommand::RestoreMode { command } => match command {
            RestoreModeCommand::Status { format } => {
                let record = load_runtime_record(pool).await.map_err(|e| e.to_string())?;
                let snapshot = RestoreModeSnapshot::from_parts(startup_source, &record);
                print_status(&snapshot, *format)
            }
            RestoreModeCommand::Enter { reason } => {
                match enter_runtime_restore_mode(
                    pool,
                    "cli",
                    reason,
                    None,
                    "cli",
                    &AuditContext::cli("es-backup restore-mode enter"),
                    "cli.backup.es.restore_mode.enter",
                    None,
                )
                .await
                {
                    Ok(record) => {
                        let snapshot = RestoreModeSnapshot::from_parts(startup_source, &record);
                        println!(
                            "已进入 Elasticsearch 备份恢复模式（revision={}，会话={}）。",
                            snapshot.revision,
                            snapshot
                                .session_id
                                .map(|id| id.to_string())
                                .unwrap_or_else(|| "-".to_owned())
                        );
                        println!("运行中的服务将在数秒内停止全部 Elasticsearch 操作。");
                        Ok(())
                    }
                    Err(RestoreModeTransitionError::AlreadyActive) => {
                        println!("Elasticsearch 备份恢复模式（运行时状态）已经处于开启状态。");
                        Ok(())
                    }
                    Err(RestoreModeTransitionError::InvalidReason(msg)) => Err(msg.into()),
                    Err(RestoreModeTransitionError::Database(msg)) => Err(msg.into()),
                    Err(
                        RestoreModeTransitionError::NotActive
                        | RestoreModeTransitionError::Conflict,
                    ) => Err("状态发生冲突，请重试".into()),
                }
            }
            RestoreModeCommand::Exit { yes } => {
                confirm_exit(*yes)?;
                match exit_runtime_restore_mode(
                    pool,
                    "cli",
                    None,
                    None,
                    "cli",
                    &AuditContext::cli("es-backup restore-mode exit"),
                    "cli.backup.es.restore_mode.exit",
                    None,
                )
                .await
                {
                    Ok(record) => {
                        println!(
                            "已关闭数据库中的 Elasticsearch 备份恢复模式（revision={}）。",
                            record.revision
                        );
                        if let Some(source) = startup_source {
                            println!(
                                "注意：当前配置/环境仍通过 {} 锁定恢复模式，请移除对应配置或环境变量并重启服务后才会完全恢复 ES 访问。",
                                source.label()
                            );
                        } else {
                            println!(
                                "运行中的服务将自动重新校验 Elasticsearch 索引并恢复正常操作。"
                            );
                        }
                        Ok(())
                    }
                    Err(RestoreModeTransitionError::NotActive) => {
                        if let Some(source) = startup_source {
                            println!(
                                "数据库运行时恢复模式未开启，但当前仍通过 {} 锁定恢复模式；请移除对应配置或环境变量并重启服务。",
                                source.label()
                            );
                            Ok(())
                        } else {
                            println!("Elasticsearch 当前未处于备份恢复模式。");
                            Ok(())
                        }
                    }
                    Err(RestoreModeTransitionError::Database(msg)) => Err(msg.into()),
                    Err(
                        RestoreModeTransitionError::AlreadyActive
                        | RestoreModeTransitionError::Conflict
                        | RestoreModeTransitionError::InvalidReason(_),
                    ) => Err("状态发生冲突，请重试".into()),
                }
            }
            RestoreModeCommand::History { limit, format } => {
                let limit = i64::try_from(*limit).unwrap_or(100).clamp(1, 200);
                let (items, total) = load_restore_mode_history(pool, limit, 0)
                    .await
                    .map_err(|e| e.to_string())?;
                match format {
                    OutputFormat::Json => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "total": total,
                                "items": items,
                            }))?
                        );
                    }
                    OutputFormat::Csv => {
                        println!(
                            "session_id,source,started_at,ended_at,duration_seconds,started_by,ended_by,reason"
                        );
                        for item in &items {
                            println!(
                                "{},{},{},{},{},{},{},\"{}\"",
                                item.session_id,
                                item.source,
                                item.started_at.to_rfc3339(),
                                item.ended_at
                                    .map(|value| value.to_rfc3339())
                                    .unwrap_or_default(),
                                item.actual_duration_seconds,
                                item.started_by_username,
                                item.ended_by_username.as_deref().unwrap_or_default(),
                                item.reason.replace('"', "\"\""),
                            );
                        }
                    }
                    OutputFormat::Table => {
                        if items.is_empty() {
                            println!("暂无 Elasticsearch 备份恢复模式历史记录。");
                        } else {
                            println!("共 {total} 条记录（显示前 {} 条）：", items.len());
                            for item in &items {
                                println!(
                                    "- [{}] source={} started={} ended={} duration={}s by={} reason={}",
                                    item.session_id,
                                    item.source,
                                    item.started_at.to_rfc3339(),
                                    item.ended_at
                                        .map(|value| value.to_rfc3339())
                                        .unwrap_or_else(|| "进行中".to_owned()),
                                    item.actual_duration_seconds,
                                    item.started_by_username,
                                    item.reason
                                );
                            }
                        }
                    }
                }
                Ok(())
            }
        },
    }
}

fn confirm_exit(yes: bool) -> CliResult {
    if yes {
        return Ok(());
    }
    if !io::stdin().is_terminal() {
        return Err("非交互环境退出备份恢复模式必须指定 --yes".into());
    }
    eprint!("确认退出 Elasticsearch 备份恢复模式并恢复所有 ES 操作？[y/N] ");
    io::stderr().flush()?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err("操作已取消".into());
    }
    Ok(())
}

fn print_status(snapshot: &RestoreModeSnapshot, format: OutputFormat) -> CliResult {
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string_pretty(snapshot)?);
        }
        OutputFormat::Csv => {
            println!("active,startup_locked,runtime_enabled,source,revision,reason");
            println!(
                "{},{},{},{},{},\"{}\"",
                snapshot.active,
                snapshot.startup_locked,
                snapshot.runtime_enabled,
                snapshot.source,
                snapshot.revision,
                snapshot.reason.replace('"', "\"\""),
            );
        }
        OutputFormat::Table => {
            println!(
                "生效状态        : {}",
                if snapshot.active {
                    "已开启（所有 ES 操作已禁用）"
                } else {
                    "未开启（正常运行）"
                }
            );
            println!(
                "启动锁定        : {}",
                snapshot
                    .startup_source
                    .map(|source| source.label())
                    .unwrap_or("无")
            );
            println!(
                "运行时开关      : {}",
                if snapshot.runtime_enabled {
                    "开启"
                } else {
                    "关闭"
                }
            );
            println!("来源            : {}", snapshot.source);
            println!("版本            : {}", snapshot.revision);
            if let Some(started_at) = snapshot.started_at {
                println!("开始时间        : {}", started_at.to_rfc3339());
            }
            if let Some(actor) = snapshot.started_by_name.as_deref() {
                println!("操作者          : {actor}");
            }
            if !snapshot.reason.is_empty() {
                println!("说明            : {}", snapshot.reason);
            }
        }
    }
    Ok(())
}
