use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;

use clap::{Args, Subcommand};
use deadpool_postgres::Pool;

use super::{Actor, Change, Revision, SECRET_LIMIT, history, read, save, validate};
use crate::audit::AuditContext;

#[derive(Debug, Args)]
pub struct Edit {
    #[arg(long)]
    expected_revision: i64,
    #[arg(long)]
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
    },
    /// 查看最近 50 个草稿修订
    History,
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
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    let result = match command {
        Command::Show {
            format: ShowFormat::Json,
        } => read(pool).await,
        Command::History => history(pool).await,
        Command::Validate { revision } => validate(pool, *revision, encryption_key).await,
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
