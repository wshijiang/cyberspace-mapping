//! Runtime admission limits for resource event streams.
use clap::{Args, Subcommand};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::{AuditContext, AuditEvent, write_standalone};
use crate::runtime_config::{RuntimeConfig, load_namespace, persist_with_actor};

pub(crate) const NAMESPACE: &str = "sse";

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SseLimits {
    #[serde(alias = "per_user")]
    pub per_session: u32,
    pub per_instance: u32,
}

impl Default for SseLimits {
    fn default() -> Self {
        Self {
            per_session: 32,
            per_instance: 512,
        }
    }
}

impl SseLimits {
    fn validate(&self) -> Result<(), String> {
        if self.per_instance != 0 && self.per_session > self.per_instance {
            return Err("每会话连接上限不能超过每实例连接总上限".into());
        }
        Ok(())
    }
}

pub(crate) fn parse(document: Value) -> Result<SseLimits, String> {
    let limits: SseLimits = serde_json::from_value(document).map_err(|error| error.to_string())?;
    limits.validate()?;
    Ok(limits)
}

pub(crate) async fn initialize(
    pool: &Pool,
) -> Result<RuntimeConfig<SseLimits>, Box<dyn std::error::Error + Send + Sync>> {
    load_namespace(
        pool,
        NAMESPACE,
        Default::default(),
        Default::default(),
        SseLimits::validate,
    )
    .await
}

pub(crate) async fn refresh(
    pool: &Pool,
    config: &RuntimeConfig<SseLimits>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let current = config.get().await;
    let client = pool.get().await?;
    if let Some(row) = client
        .query_opt(
            "SELECT document, revision FROM runtime_configuration WHERE namespace = $1 AND revision > $2",
            &[&NAMESPACE, &current.revision],
        )
        .await?
    {
        config.replace(parse(row.get("document")).map_err(std::io::Error::other)?, row.get("revision")).await;
    }
    Ok(())
}

#[derive(Debug, Args)]
#[group(required = true, multiple = true)]
pub struct SseLimitsPatch {
    /// 每个登录会话在同一服务实例中的并发 SSE 连接上限（0 不限）
    #[arg(long, alias = "per-user")]
    per_session: Option<u32>,
    /// 每个服务实例的并发 SSE 连接总上限（0 不限）
    #[arg(long)]
    per_instance: Option<u32>,
}

#[derive(Debug, Subcommand)]
pub enum SseCommand {
    /// 查看当前 SSE 连接上限和修订号
    Show,
    /// 更新指定的 SSE 连接上限
    Set {
        #[command(flatten)]
        patch: SseLimitsPatch,
        #[arg(long, default_value = "")]
        change_reason: String,
    },
}

pub(crate) async fn execute(
    pool: &Pool,
    command: &SseCommand,
) -> Result<(), Box<dyn std::error::Error>> {
    let current = initialize(pool)
        .await
        .map_err(std::io::Error::other)?
        .get()
        .await;
    let (value, revision) = match command {
        SseCommand::Show => (current.value, current.revision),
        SseCommand::Set {
            patch,
            change_reason,
        } => {
            let value = SseLimits {
                per_session: patch.per_session.unwrap_or(current.value.per_session),
                per_instance: patch.per_instance.unwrap_or(current.value.per_instance),
            };
            value.validate()?;
            if change_reason.len() > 500 || change_reason.chars().any(char::is_control) {
                return Err("变更原因最多 500 字节，且不能包含控制字符".into());
            }
            let revision = persist_with_actor(
                pool,
                NAMESPACE,
                current.revision,
                &value,
                change_reason,
                None,
            )
            .await?;
            let mut event = AuditEvent::system("configuration", "runtime_config_update", "success")
                .resource("setting", NAMESPACE);
            event.metadata = json!({"namespace": NAMESPACE, "revision": revision, "change_reason": change_reason});
            write_standalone(pool, &AuditContext::cli("sse set"), &event).await;
            (value, revision)
        }
    };
    println!(
        "{}",
        serde_json::to_string_pretty(
            &json!({"namespace": NAMESPACE, "revision": revision, "document": value})
        )?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn validates_connection_budgets() {
        assert_eq!(
            parse(json!({"per_session": 32, "per_instance": 512})),
            Ok(SseLimits::default())
        );
        assert!(parse(json!({"per_session": 4096, "per_instance": 4096})).is_ok());
        for (session, instance) in [(0, 512), (32, 0), (0, 0), (5000, 100000), (0, u32::MAX)] {
            assert!(parse(json!({"per_session":session,"per_instance":instance})).is_ok());
        }
        for document in [
            json!({"per_session": -1, "per_instance": 512}),
            json!({"per_session": 16, "per_instance": 8}),
            json!({"per_session": 8, "per_instance": 4294967296_u64}),
            json!({"per_session": 8.5, "per_instance": 512}),
            json!({"per_session": 8, "per_instance": 512, "unlimited": true}),
        ] {
            assert!(parse(document.clone()).is_err(), "{document}");
        }
    }

    #[test]
    fn keeps_saved_limits_from_the_previous_document_format() {
        let value = parse(json!({"per_user": 8, "per_instance": 512})).unwrap();
        assert_eq!(
            serde_json::to_value(value).unwrap(),
            json!({"per_session": 8, "per_instance": 512})
        );
    }

    #[test]
    fn parses_cli_partial_updates_and_requires_a_limit() {
        use crate::config::{Clis, ServerCommand};
        let args = Clis::try_parse_from(["networkm", "sse", "set", "--per-session", "24"]).unwrap();
        let Some(ServerCommand::Sse {
            command: SseCommand::Set { patch, .. },
        }) = args.command
        else {
            panic!("expected an SSE settings command");
        };
        assert_eq!(patch.per_session, Some(24));
        assert_eq!(patch.per_instance, None);
        assert!(
            Clis::try_parse_from([
                "networkm",
                "sse",
                "set",
                "--per-session",
                "0",
                "--per-instance",
                "100000"
            ])
            .is_ok()
        );
        assert!(Clis::try_parse_from(["networkm", "sse", "set"]).is_err());
        assert!(
            Clis::try_parse_from(["networkm", "sse", "set", "--per-instance", "4294967296"])
                .is_err()
        );
    }
}
