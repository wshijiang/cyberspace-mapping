//! `cyberspace-mapping-server domain-scope …`: inspect scopes and queue module
//! runs from the shell. Needs only PostgreSQL — runs are executed by the
//! server process, exactly like runs queued from the web console.
use super::{MODULES, store::Scope};
use clap::Subcommand;
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use uuid::Uuid;

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Subcommand)]
pub enum DomainScopeCommand {
    /// 列出发现范围
    List {
        /// 输出 JSON
        #[arg(long)]
        json: bool,
    },
    /// 显示范围配置（JSON）
    Show { id: Uuid },
    /// 排队立即运行（由运行中的服务器执行）；默认运行已启用的模块
    Run {
        id: Uuid,
        /// 限定模块（可重复）：ct_crtsh、local_inventory、dns_graph、tls_san、web_harvest、inventory_query、federation、bruteforce、permutation、reverse_ptr
        #[arg(long = "module", value_name = "ID")]
        modules: Vec<String>,
    },
    /// 列出关联根域
    Roots {
        id: Uuid,
        /// pending / auto_included / included / ignored / revoked
        #[arg(long)]
        status: Option<String>,
    },
    /// 列出可用的爆破字典
    Wordlists,
}

pub async fn execute(command: &DomainScopeCommand, pool: &Pool) -> CliResult {
    let client = pool.get().await?;
    match command {
        DomainScopeCommand::List { json } => {
            let rows = client
                .query(
                    "SELECT s.id, s.name, s.enabled, s.revision, s.config->>'mode' AS mode, u.username
                     FROM domain_scope s LEFT JOIN users u ON u.id = s.owner_id
                     WHERE s.deleted_at IS NULL ORDER BY s.created_at",
                    &[],
                )
                .await?;
            if *json {
                let items: Vec<Value> = rows
                    .iter()
                    .map(|row| {
                        json!({
                            "id": row.get::<_, Uuid>("id"), "name": row.get::<_, String>("name"),
                            "enabled": row.get::<_, bool>("enabled"), "revision": row.get::<_, i64>("revision"),
                            "mode": row.get::<_, String>("mode"), "owner": row.get::<_, Option<String>>("username"),
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                println!(
                    "{:<36}  {:<8}  {:<8}  {:<4}  {:<12}  名称",
                    "ID", "模式", "启用", "修订", "所有者"
                );
                for row in &rows {
                    println!(
                        "{:<36}  {:<8}  {:<8}  {:<4}  {:<12}  {}",
                        row.get::<_, Uuid>("id"),
                        row.get::<_, String>("mode"),
                        if row.get::<_, bool>("enabled") {
                            "是"
                        } else {
                            "否"
                        },
                        row.get::<_, i64>("revision"),
                        row.get::<_, Option<String>>("username").unwrap_or_default(),
                        row.get::<_, String>("name"),
                    );
                }
            }
        }
        DomainScopeCommand::Show { id } => {
            let row = scope_row(&client, *id).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "id": id, "name": row.get::<_, String>("name"),
                    "enabled": row.get::<_, bool>("enabled"), "revision": row.get::<_, i64>("revision"),
                    "config": row.get::<_, Value>("config"),
                }))?
            );
        }
        DomainScopeCommand::Run { id, modules } => {
            for module in modules {
                if !MODULES.contains(&module.as_str()) {
                    return Err(format!("未知模块：{module}").into());
                }
            }
            let row = scope_row(&client, *id).await?;
            let scope = Scope::from_row(&row).map_err(|_| "范围配置无效")?;
            if !scope.enabled || scope.config.mode == super::config::Mode::Paused {
                return Err("范围已停用或暂停，无法运行".into());
            }
            let selected: Vec<&str> = if modules.is_empty() {
                MODULES
                    .into_iter()
                    .filter(|module| scope.config.modules.get(module).is_some_and(|m| m.enabled))
                    .collect()
            } else {
                modules.iter().map(String::as_str).collect()
            };
            drop(client);
            let mut client = pool.get().await?;
            let tx = client.transaction().await?;
            tx.query_one("SELECT pg_advisory_xact_lock(831918,0)", &[])
                .await?;
            if !super::runtime::read_from(&tx).await?.enabled {
                return Err("域名发现全局调度已暂停".into());
            }
            let passive_roots = super::modules::passive_roots(&tx, scope.id).await?;
            let mut queued = 0;
            for module in selected {
                for seed in super::modules::seeds(&scope.config, module, &passive_roots) {
                    if !super::modules::applicable(&scope.config, module, &seed) {
                        continue;
                    }
                    if super::scheduler::queue_job(&tx, &scope, module, &seed, "manual")
                        .await?
                        .is_some()
                    {
                        queued += 1;
                    }
                }
            }
            let mut event = crate::audit::AuditEvent::system("task", "domain_scope.run", "success")
                .resource("domain_scope", id.to_string());
            event.actor_name = Some("cli".into());
            event.metadata = json!({"jobs": queued});
            let context = crate::audit::AuditContext {
                request_id: Uuid::new_v4(),
                source_ip: None,
                user_agent: None,
                http_method: "CLI".into(),
                request_path: "cli://domain-scope".into(),
            };
            crate::audit::write(&tx, &context, &event).await?;
            tx.commit().await?;
            println!("已排队 {queued} 个作业（由运行中的服务器执行）");
        }
        DomainScopeCommand::Roots { id, status } => {
            let row = scope_row(&client, *id).await?;
            let scope = Scope::from_row(&row).map_err(|_| "范围配置无效")?;
            let listed = super::related::list(
                &client,
                *id,
                status.as_deref(),
                scope.config.root_inclusion,
                1000,
                0,
            )
            .await
            .map_err(|error| error.code)?;
            println!(
                "今日自动纳入：{} / {}",
                listed["quota_used"], scope.config.max_auto_roots_per_day
            );
            for item in listed["items"].as_array().into_iter().flatten() {
                println!(
                    "{:<14}  {:<6}  深度 {}  {}  {}",
                    item["status"].as_str().unwrap_or_default(),
                    if item["strong"] == true { "强" } else { "弱" },
                    item["depth"],
                    item["root"].as_str().unwrap_or_default(),
                    item["pending_reason"].as_str().unwrap_or_default(),
                );
            }
        }
        DomainScopeCommand::Wordlists => {
            println!(
                "内置精简字典  {} 个标签",
                super::enumeration::builtin_words().len()
            );
            for row in client
                .query(
                    "SELECT id, name, line_count FROM discovery_wordlist ORDER BY created_at",
                    &[],
                )
                .await?
            {
                println!(
                    "{}  {} 个标签  {}",
                    row.get::<_, Uuid>("id"),
                    row.get::<_, i32>("line_count"),
                    row.get::<_, String>("name")
                );
            }
        }
    }
    Ok(())
}

async fn scope_row(
    client: &deadpool_postgres::Client,
    id: Uuid,
) -> Result<tokio_postgres::Row, Box<dyn std::error::Error + Send + Sync>> {
    client
        .query_opt(
            "SELECT * FROM domain_scope WHERE id=$1 AND deleted_at IS NULL",
            &[&id],
        )
        .await?
        .ok_or_else(|| "范围不存在".into())
}
