//! Server CLI subcommands: `cyberspace-mapping-server cdn ...`.
use super::store::CustomRuleInput;
use super::{EndpointInput, active_matcher, feeds, infer_domain, infer_endpoint, store};
use chrono::Utc;
use clap::Subcommand;
use deadpool_postgres::Pool;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Debug, Subcommand)]
pub enum CdnCommand {
    /// Query CDN classification for an IP address or domain name
    Lookup {
        target: String,
        #[arg(long)]
        asn: Option<String>,
        #[arg(long)]
        cname: Option<String>,
    },
    /// Manage official/uploaded CDN datasets
    Datasets {
        #[arg(default_value = "list")]
        action: String,
        id: Option<i64>,
    },
    /// Manage custom CDN rules
    Rules {
        #[arg(default_value = "list")]
        action: String,
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        signal: Option<String>,
        #[arg(long, default_value = "strong")]
        strength: String,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        rule_id: Option<String>,
    },
    /// Enqueue a full CDN recomputation job
    Rebuild,
}

pub(crate) async fn execute(
    command: &CdnCommand,
    pool: &Pool,
    encrypt_key: &str,
) -> Result<(), String> {
    store::initialize(pool).await.ok();
    match command {
        CdnCommand::Lookup { target, asn, cname } => {
            let matcher = active_matcher();
            let now = Utc::now().timestamp_millis();
            if let Ok(ip) = target.parse::<IpAddr>() {
                let res = infer_endpoint(
                    &EndpointInput {
                        ip: Some(ip),
                        asn: asn.as_deref(),
                        tls_names: &[],
                        tls_issuer: None,
                        tls_default_cert: None,
                        http_headers: &[],
                        web: None,
                        ip_reverse_hint: None,
                        evaluated_at: now,
                    },
                    &matcher,
                );
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                let chain: Vec<String> = cname
                    .as_deref()
                    .into_iter()
                    .flat_map(|s| s.split(','))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
                let (res, fronting) =
                    infer_domain(target, &chain, &[], &BTreeMap::new(), &matcher, now);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "cdn": res,
                        "cdn_fronting": fronting.as_str()
                    }))
                    .map_err(|e| e.to_string())?
                );
            }
            Ok(())
        }
        CdnCommand::Datasets { action, id } => match action.as_str() {
            "list" => {
                let items = store::list_datasets(pool).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "refresh" => {
                let proxy = crate::outbound_proxy::settings::load(
                    pool,
                    crate::outbound_proxy::settings::GLOBAL_SCOPE,
                )
                .await
                .ok()
                .and_then(|s| s.proxy_config(encrypt_key).ok());
                let reports = feeds::refresh_all(pool, proxy.as_ref(), None).await;
                for r in reports {
                    println!(
                        "{}: entries={} activated={} err={:?}",
                        r.source, r.entry_count, r.activated, r.error
                    );
                }
                Ok(())
            }
            "activate" => {
                let dataset_id = id.ok_or("需要提供数据集 ID")?;
                store::activate_dataset(pool, dataset_id, None).await?;
                println!("activated dataset {dataset_id}");
                Ok(())
            }
            other => Err(format!("未知 datasets 子命令: {other}")),
        },
        CdnCommand::Rules {
            action,
            provider,
            signal,
            strength,
            value,
            rule_id,
        } => match action.as_str() {
            "list" => {
                let items = store::list_rules(pool).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&items).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "add" => {
                let input = CustomRuleInput {
                    provider_id: provider.clone().ok_or("需要 --provider")?,
                    signal: signal.clone().ok_or("需要 --signal")?,
                    strength: strength.clone(),
                    dedicated: false,
                    value: value.clone().unwrap_or_default(),
                    override_rule_id: None,
                    enabled: true,
                    note: Some("cli".into()),
                };
                let rec = store::create_rule(pool, &input, 0).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            "disable" => {
                let target = rule_id.clone().ok_or("需要 --rule-id")?;
                let prov = provider.clone().unwrap_or_else(|| "cloudflare".into());
                let input = CustomRuleInput {
                    provider_id: prov,
                    signal: "ip_range".into(),
                    strength: "weak".into(),
                    dedicated: false,
                    value: String::new(),
                    override_rule_id: Some(target),
                    enabled: true,
                    note: Some("disabled via cli".into()),
                };
                let rec = store::create_rule(pool, &input, 0).await?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rec).map_err(|e| e.to_string())?
                );
                Ok(())
            }
            other => Err(format!("未知 rules 子命令: {other}")),
        },
        CdnCommand::Rebuild => {
            if store::enqueue_full_rebuild(pool).await? {
                println!("CDN rebuild jobs enqueued");
            } else {
                println!("Full CDN rebuild already queued or running");
            }
            Ok(())
        }
    }
}
