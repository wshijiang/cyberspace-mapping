use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use deadpool_postgres::Pool;

use super::{Actor, Change, Revision, SECRET_LIMIT, history, read, save, validate};
use super::{
    lifecycle::{self, Activation, BIND, TRIAL},
    provider::{Provider, TrustConfig},
};
use crate::audit::AuditContext;

#[derive(Debug, Args)]
pub struct Edit {
    #[arg(long)]
    expected_revision: i64,
    #[arg(long, default_value = "")]
    reason: String,
}

impl From<&Edit> for Revision {
    fn from(edit: &Edit) -> Self {
        Self {
            expected_revision: edit.expected_revision,
            change_reason: edit.reason.clone(),
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SecretCommand {
    /// 废弃草稿和生效修订均未使用的密钥
    Retire {
        #[arg(long)]
        version: i64,
        #[command(flatten)]
        edit: Edit,
    },
    /// 从标准输入保存新的客户端密钥版本
    Set {
        #[arg(long, required = true)]
        stdin: bool,
        #[command(flatten)]
        edit: Edit,
    },
}

#[derive(Clone, Debug, clap::ValueEnum)]
pub enum ShowFormat {
    Json,
}

#[derive(Debug, Subcommand)]
pub enum TestCommand {
    Start {
        #[arg(long)]
        revision: i64,
        #[arg(long)]
        user: String,
    },
    Status {
        id: uuid::Uuid,
    },
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    Show {
        username: String,
    },
    Invite {
        username: String,
        #[arg(long)]
        revision: i64,
    },
    Revoke {
        username: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 查看当前草稿与生效状态
    Show {
        #[arg(long, value_enum, default_value = "json")]
        format: ShowFormat,
    },
    /// 从 JSON 文件保存 SSO 草稿
    Set {
        #[arg(long)]
        file: PathBuf,
        #[command(flatten)]
        edit: Edit,
    },
    /// 管理只写客户端密钥
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// 在本机校验指定草稿及客户端密钥
    Validate {
        #[arg(long)]
        revision: Option<i64>,
        #[arg(long)]
        probe: bool,
    },
    /// 查看最近 50 个草稿修订
    History,
    /// 生成指定账号的一次性试登邀请或查看结果
    Test {
        #[command(subcommand)]
        command: TestCommand,
    },
    /// 激活已完成试登的草稿
    Activate {
        #[arg(long)]
        revision: i64,
        #[command(flatten)]
        edit: Edit,
    },
    /// 回滚到已完成试登且密钥可用的修订
    Rollback {
        revision: i64,
        #[command(flatten)]
        edit: Edit,
    },
    /// 暂停新的企业登录
    Disable {
        #[command(flatten)]
        edit: Edit,
    },
    /// 按签发者撤销企业登录会话
    RevokeSessions {
        #[arg(long)]
        issuer: String,
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// 管理现有本地账号的企业身份绑定
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
}

pub(crate) async fn storage_initialized(pool: &Pool) -> io::Result<bool> {
    let client = pool.get().await.map_err(io::Error::other)?;
    let row = client
        .query_one("SELECT to_regclass('sso_client_secret') IS NOT NULL", &[])
        .await
        .map_err(io::Error::other)?;
    Ok(row.get(0))
}

pub(crate) async fn execute(
    pool: &Pool,
    command: &Command,
    encryption_key: &str,
    trust: &TrustConfig,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    {
        let client = pool.get().await?;
        let ready: bool = client
            .query_one("SELECT to_regclass('sso_activation') IS NOT NULL", &[])
            .await?
            .get(0);
        if !ready {
            client.batch_execute(super::LOGIN_SCHEMA).await?;
        }
    }
    let provider = Provider::new(trust.clone());
    let result = match command {
        Command::Show {
            format: ShowFormat::Json,
        } => read(pool).await,
        Command::History => history(pool).await,
        Command::RevokeSessions { issuer, reason } => {
            lifecycle::revoke_issuer(
                pool,
                issuer,
                reason,
                Actor::Cli,
                &AuditContext::cli("sso revoke-sessions"),
            )
            .await
        }
        Command::Secret {
            command: SecretCommand::Retire { version, edit },
        } => {
            lifecycle::retire_secret(
                pool,
                *version,
                edit.into(),
                Actor::Cli,
                &AuditContext::cli("sso secret retire"),
            )
            .await
        }
        Command::Validate { revision, probe } => {
            probe_revision(pool, &provider, *revision, *probe, encryption_key).await
        }
        Command::Test {
            command: TestCommand::Start { revision, user },
        } => {
            let id = user_id(pool, user).await?;
            lifecycle::invitation(
                pool,
                &provider,
                id,
                *revision,
                TRIAL,
                Actor::Cli,
                &AuditContext::cli("sso test start"),
            )
            .await
        }
        Command::Test {
            command: TestCommand::Status { id },
        } => lifecycle::trial_status(pool, *id).await,
        Command::Activate { revision, edit } => {
            lifecycle::change_activation(
                pool,
                &provider,
                encryption_key,
                edit.into(),
                Activation::Enable(*revision),
                Actor::Cli,
                &AuditContext::cli("sso activate"),
            )
            .await
        }
        Command::Rollback { revision, edit } => {
            lifecycle::change_activation(
                pool,
                &provider,
                encryption_key,
                edit.into(),
                Activation::Rollback(*revision),
                Actor::Cli,
                &AuditContext::cli("sso rollback"),
            )
            .await
        }
        Command::Disable { edit } => {
            lifecycle::change_activation(
                pool,
                &provider,
                encryption_key,
                edit.into(),
                Activation::Disable,
                Actor::Cli,
                &AuditContext::cli("sso disable"),
            )
            .await
        }
        Command::User { command } => match command {
            UserCommand::Show { username } => {
                lifecycle::identity_status(pool, user_id(pool, username).await?).await
            }
            UserCommand::Invite { username, revision } => {
                lifecycle::invitation(
                    pool,
                    &provider,
                    user_id(pool, username).await?,
                    *revision,
                    BIND,
                    Actor::Cli,
                    &AuditContext::cli("sso user invite"),
                )
                .await
            }
            UserCommand::Revoke { username } => {
                lifecycle::unbind(
                    pool,
                    user_id(pool, username).await?,
                    Actor::Cli,
                    &AuditContext::cli("sso user revoke"),
                )
                .await
            }
        },
        Command::Set { file, edit } => {
            const MAX_SETTINGS_BYTES: u64 = 16 * 1024;
            let mut bytes = Vec::new();
            File::open(file)?
                .take(MAX_SETTINGS_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_SETTINGS_BYTES {
                return Err("配置文件超过 16 KiB".into());
            }
            let settings = serde_json::from_slice(&bytes).map_err(|_| "SSO 配置文件格式无效")?;
            save(
                pool,
                edit.into(),
                Change::Settings(settings),
                encryption_key,
                Actor::Cli,
                &AuditContext::cli("sso set"),
            )
            .await
        }
        Command::Secret {
            command: SecretCommand::Set { stdin, edit },
        } => {
            let input = io::stdin();
            if !stdin || input.is_terminal() {
                return Err("请通过标准输入管道传入客户端密钥".into());
            }
            let mut secret = String::new();
            input
                .take(SECRET_LIMIT as u64 + 3)
                .read_to_string(&mut secret)
                .map_err(|_| "无法读取客户端密钥")?;
            if secret.len() > SECRET_LIMIT + 2 {
                return Err("客户端密钥超过 2048 字节".into());
            }
            if secret.ends_with('\n') {
                secret.pop();
                if secret.ends_with('\r') {
                    secret.pop();
                }
            }
            save(
                pool,
                edit.into(),
                Change::Secret(secret),
                encryption_key,
                Actor::Cli,
                &AuditContext::cli("sso secret set"),
            )
            .await
        }
    };
    let value = result.map_err(|error| io::Error::other(error.message))?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

async fn user_id(
    pool: &Pool,
    username: &str,
) -> std::result::Result<i32, Box<dyn std::error::Error>> {
    let client = pool.get().await?;
    let row=client.query_opt("SELECT id FROM users WHERE username=$1 AND deleted_at IS NULL AND role BETWEEN 1 AND 4",&[&username]).await?
        .ok_or("本地用户不存在")?;
    Ok(row.get(0))
}

pub(super) async fn probe_revision(
    pool: &Pool,
    provider: &Provider,
    revision: Option<i64>,
    probe: bool,
    key: &str,
) -> crate::open_api::Result<serde_json::Value> {
    let mut outcome = validate(pool, revision, key).await?;
    if probe {
        let client = pool.get().await?;
        let revision = outcome["revision"]
            .as_i64()
            .ok_or_else(crate::open_api::ApiError::unavailable)?;
        let candidate = lifecycle::candidate(&client, revision).await?;
        drop(client);
        provider.metadata(&candidate.settings, false).await?;
        outcome["validation"] = serde_json::json!("discovery");
    }
    Ok(outcome)
}
