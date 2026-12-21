//! PostgreSQL persistence for CDN providers, datasets, custom rules, and rebuild jobs.
use super::install_matcher;
use super::matcher::{CdnMatcher, RebuildSelector, builtin_providers, builtin_rules};
use super::model::{CdnKind, CdnSignal, EvidenceStrength, ProviderDef, RuleDef};
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct CdnRebuildStatus {
    pub active: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_completed_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_percent: Option<u8>,
    pub visited: i64,
    pub written: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_total: Option<i64>,
    pub legacy_visited: i64,
    pub pending_jobs: i64,
    pub completed_jobs: i64,
    pub total_jobs: i64,
    pub targets: Vec<String>,
    pub attempts: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl CdnRebuildStatus {
    fn idle(last_completed_at: Option<DateTime<Utc>>) -> Self {
        Self {
            active: false,
            status: "idle",
            scope: None,
            start_at: None,
            end_at: None,
            revision: None,
            requested_at: None,
            updated_at: None,
            failed_at: None,
            last_completed_at,
            progress_percent: None,
            visited: 0,
            written: 0,
            estimated_total: None,
            legacy_total: None,
            legacy_visited: 0,
            pending_jobs: 0,
            completed_jobs: 0,
            total_jobs: 0,
            targets: Vec::new(),
            attempts: 0,
            last_error: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DatasetSummary {
    pub id: i64,
    pub source: String,
    pub status: String,
    pub sha256: String,
    pub entry_count: i32,
    pub diff_summary: Value,
    pub fetched_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub activated_by: Option<i32>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct UnifiedRuleView {
    pub id: String,
    pub custom_id: Option<i64>,
    pub provider_id: String,
    pub kind: String,
    pub signal: String,
    pub strength: String,
    pub dedicated: bool,
    pub values: Vec<String>,
    pub value_count: usize,
    pub source: String,
    pub override_rule_id: Option<String>,
    pub enabled: bool,
    pub disabled_by_override: bool,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct CustomRuleRecord {
    pub id: i64,
    pub provider_id: String,
    pub signal: String,
    pub strength: String,
    pub dedicated: bool,
    pub value: String,
    pub override_rule_id: Option<String>,
    pub enabled: bool,
    pub note: Option<String>,
    pub created_by: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct CustomRuleInput {
    pub provider_id: String,
    pub signal: String,
    pub strength: String,
    #[serde(default)]
    pub dedicated: bool,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub override_rule_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CustomRuleBatch {
    #[serde(flatten)]
    pub rule: CustomRuleInput,
    pub values: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct CustomRuleBatchResult {
    pub created: Vec<CustomRuleRecord>,
    pub failed: Vec<RuleBatchFailure>,
}

#[derive(Serialize)]
pub(crate) struct RuleBatchFailure {
    value: String,
    message: String,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct ProviderInput {
    pub id: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub self_operated: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct ProviderUpdateInput {
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub self_operated: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn validate_provider_id(raw: &str) -> Result<String, String> {
    let id = raw.trim().to_ascii_lowercase();
    if id.len() < 2 || id.len() > 64 {
        return Err("厂商 ID 长度需在 2-64 字符之间".into());
    }
    let mut chars = id.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if !first_ok || !rest_ok {
        return Err("厂商 ID 仅支持小写字母、数字、下划线和连字符，且须以字母或数字开头".into());
    }
    Ok(id)
}

fn validate_provider_fields(name: &str, kind: &str) -> Result<(String, CdnKind), String> {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() || trimmed_name.len() > 128 {
        return Err("厂商名称不能为空且不超过 128 字符".into());
    }
    let parsed_kind = CdnKind::parse(kind).ok_or_else(|| format!("无效的厂商类型: {kind}"))?;
    Ok((trimmed_name.to_owned(), parsed_kind))
}

impl CustomRuleInput {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.provider_id.trim().is_empty() || self.provider_id.len() > 64 {
            return Err("provider_id 无效".into());
        }
        let signal = CdnSignal::parse(&self.signal)
            .ok_or_else(|| format!("不支持的 signal: {}", self.signal))?;
        if !matches!(
            signal,
            CdnSignal::IpRange
                | CdnSignal::Asn
                | CdnSignal::CnameSuffix
                | CdnSignal::Header
                | CdnSignal::TlsName
                | CdnSignal::TlsIssuer
                | CdnSignal::PortProfile
        ) {
            return Err("自定义规则不支持该 signal".into());
        }
        EvidenceStrength::parse(&self.strength)
            .ok_or_else(|| format!("无效的 strength: {}", self.strength))?;
        let value = self.value.trim();
        let is_disable_only = self
            .override_rule_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            && value.is_empty();
        if !is_disable_only {
            if value.is_empty() || value.len() > 512 {
                return Err("value 不能为空且不超过 512 字符".into());
            }
            match signal {
                CdnSignal::IpRange => {
                    value
                        .parse::<ipnet::IpNet>()
                        .map_err(|_| format!("无效 CIDR: {value}"))?;
                }
                CdnSignal::Asn => {
                    super::matcher::parse_asn_number(value)
                        .ok_or_else(|| format!("无效 ASN: {value}"))?;
                }
                CdnSignal::Header => {
                    super::matcher::parse_header_rule(value).ok_or_else(|| {
                        format!(
                            "无效请求头/响应头规则: {value}（示例：cf-ray、x-akamai-* 或 server: *cloudflare*）"
                        )
                    })?;
                }
                _ => {}
            }
        }
        if let Some(note) = &self.note
            && note.len() > 1000
        {
            return Err("note 不能超过 1000 字符".into());
        }
        Ok(())
    }
}

/// Seed built-in providers and compile the active matcher snapshot from PG.
pub(crate) async fn initialize(pool: &Pool) -> Result<(), String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    // Ensure existing databases accept the `header` signal in `cdn_custom_rule`
    // and the `cdn_probe` stage in `domain_scope_task`.
    let _ = client
        .batch_execute(
            "ALTER TABLE cdn_custom_rule DROP CONSTRAINT IF EXISTS cdn_custom_rule_signal_check; \
             ALTER TABLE cdn_custom_rule ADD CONSTRAINT cdn_custom_rule_signal_check \
             CHECK (signal IN ('ip_range', 'asn', 'cname_suffix', 'header', 'tls_name', 'tls_issuer', 'port_profile')); \
             ALTER TABLE domain_scope_task DROP CONSTRAINT IF EXISTS domain_scope_task_stage_check; \
             ALTER TABLE domain_scope_task ADD CONSTRAINT domain_scope_task_stage_check \
             CHECK (stage IN ('dns', 'port', 'enum', 'cdn_probe'));",
        )
        .await;
    for provider in builtin_providers() {
        client
            .execute(
                "INSERT INTO cdn_provider (id, name, kind, builtin, self_operated, enabled) \
                 VALUES ($1, $2, $3, TRUE, $4, $5) \
                 ON CONFLICT (id) DO NOTHING",
                &[
                    &provider.id,
                    &provider.name,
                    &provider.kind.as_str(),
                    &provider.self_operated,
                    &provider.enabled,
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
    }
    drop(client);
    initialize_matcher(pool).await?;
    Ok(())
}

async fn initialize_matcher(pool: &Pool) -> Result<(), String> {
    let mut client = pool.get().await.map_err(|error| error.to_string())?;
    let tx = client
        .transaction()
        .await
        .map_err(|error| error.to_string())?;
    let revision = locked_revision(&tx).await?;
    let first_upgrade = tx
        .execute(
            "UPDATE cdn_matcher_revision SET official_feed_precedence_applied = TRUE \
             WHERE singleton AND NOT official_feed_precedence_applied",
            &[],
        )
        .await
        .map_err(|error| error.to_string())?
        != 0;
    let mut matcher = compile_from_db(&tx, revision).await?;
    if first_upgrade {
        // Reconcile materialized evidence written when official feeds were additive.
        let old = compile_matcher(&tx, revision, false).await?;
        let selectors = old.changed_selectors(&matcher);
        if !selectors.is_empty() {
            let revision = bump_revision(&tx).await?;
            enqueue_diff_jobs(&tx, revision, selectors).await?;
            matcher.range_revision = revision;
            matcher.rule_revision = revision;
        }
    }
    tx.commit().await.map_err(|error| error.to_string())?;
    install_matcher(Arc::new(matcher));
    Ok(())
}

async fn locked_revision(tx: &Transaction<'_>) -> Result<i64, String> {
    tx.query_one(
        "SELECT revision FROM cdn_matcher_revision WHERE singleton FOR UPDATE",
        &[],
    )
    .await
    .map(|row| row.get(0))
    .map_err(|error| error.to_string())
}

async fn matcher_before_write(tx: &Transaction<'_>) -> Result<Arc<CdnMatcher>, String> {
    let revision = locked_revision(tx).await?;
    let active = super::active_matcher();
    if revision == active.rule_revision {
        return Ok(active);
    }
    Ok(Arc::new(compile_from_db(tx, revision).await?))
}

pub(crate) async fn refresh_matcher(pool: &Pool, force: bool) -> Result<(), String> {
    let mut client = pool.get().await.map_err(|error| error.to_string())?;
    let revision: i64 = client
        .query_one(
            "SELECT revision FROM cdn_matcher_revision WHERE singleton",
            &[],
        )
        .await
        .map_err(|error| error.to_string())?
        .get(0);
    if force || revision > super::active_matcher().rule_revision {
        let tx = client
            .transaction()
            .await
            .map_err(|error| error.to_string())?;
        let revision = locked_revision(&tx).await?;
        let matcher = compile_from_db(&tx, revision).await?;
        tx.commit().await.map_err(|error| error.to_string())?;
        install_matcher(Arc::new(matcher));
    }
    Ok(())
}

async fn publish_matcher(tx: Transaction<'_>, old: Arc<CdnMatcher>) -> Result<(), String> {
    let revision = bump_revision(&tx).await?;
    let new = Arc::new(compile_from_db(&tx, revision).await?);
    enqueue_diff_jobs(&tx, revision, old.changed_selectors(&new)).await?;
    tx.commit().await.map_err(|error| error.to_string())?;
    install_matcher(new);
    Ok(())
}

async fn bump_revision(tx: &Transaction<'_>) -> Result<i64, String> {
    tx
        .query_one("UPDATE cdn_matcher_revision SET revision = revision + 1 WHERE singleton RETURNING revision", &[])
        .await
        .map(|row| row.get(0))
        .map_err(|error| error.to_string())
}

async fn compile_from_db(client: &impl GenericClient, revision: i64) -> Result<CdnMatcher, String> {
    compile_matcher(client, revision, true).await
}

fn load_dataset_rules(source: &str, content: &[u8], apply_precedence: bool) -> Vec<RuleDef> {
    let Ok(mut rules) = serde_json::from_slice::<Vec<RuleDef>>(content) else {
        return Vec::new();
    };
    if !apply_precedence {
        return rules;
    }
    for rule in &mut rules {
        let (snapshot, ipv6) = match (source, rule.id.as_str(), rule.provider.as_str()) {
            ("cloudflare_ipv4", "cloudflare_ipv4", "cloudflare") => {
                ("cloudflare-ipv4-official", Some(false))
            }
            ("cloudflare_ipv6", "cloudflare_ipv6", "cloudflare") => {
                ("cloudflare-ipv6-official", Some(true))
            }
            ("aws_ip_ranges", "aws-cloudfront-feed", "cloudfront") => {
                ("cloudfront-ip-snapshot", None)
            }
            ("fastly_ips", "fastly-feed", "fastly") => ("fastly-ip-snapshot", None),
            _ => continue,
        };
        if rule.enabled
            && rule.signal == CdnSignal::IpRange
            && rule.override_rule_id.is_none()
            && !rule.values.is_empty()
            && rule.values.iter().all(|value| {
                value.parse::<ipnet::IpNet>().is_ok_and(|net| {
                    ipv6.is_none_or(|expected| matches!(net, ipnet::IpNet::V6(_)) == expected)
                })
            })
        {
            rule.override_rule_id = Some(snapshot.to_owned());
        }
    }
    rules
}

async fn compile_matcher(
    client: &impl GenericClient,
    revision: i64,
    apply_precedence: bool,
) -> Result<CdnMatcher, String> {
    let mut providers: Vec<ProviderDef> = builtin_providers();
    let provider_rows = client
        .query(
            "SELECT id, name, kind, builtin, self_operated, enabled FROM cdn_provider ORDER BY id",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    if !provider_rows.is_empty() {
        providers = provider_rows
            .into_iter()
            .filter_map(|row| {
                let kind_str: String = row.get("kind");
                let kind = CdnKind::parse(&kind_str)?;
                Some(ProviderDef {
                    id: row.get("id"),
                    name: row.get("name"),
                    kind,
                    builtin: row.get("builtin"),
                    self_operated: row.get("self_operated"),
                    enabled: row.get("enabled"),
                })
            })
            .collect();
    }

    let mut rules: Vec<RuleDef> = builtin_rules();

    // Load active official/uploaded datasets and supersede corresponding builtin IP-range rules.
    let dataset_rows = client
        .query(
            "SELECT source, content FROM cdn_dataset WHERE status = 'active' ORDER BY id ASC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    for row in dataset_rows {
        let source: String = row.get("source");
        let content: Vec<u8> = row.get("content");
        rules.extend(load_dataset_rules(&source, &content, apply_precedence));
    }

    // Load custom rules (enabled overrides or additions).
    let custom_rows = client
        .query(
            "SELECT r.id, r.provider_id, p.kind, r.signal, r.strength, r.dedicated, r.value, \
                    r.override_rule_id, r.enabled, r.note \
             FROM cdn_custom_rule r JOIN cdn_provider p ON p.id = r.provider_id \
             WHERE r.enabled = TRUE ORDER BY r.id ASC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    for row in custom_rows {
        let id: i64 = row.get("id");
        let kind_str: String = row.get("kind");
        let sig_str: String = row.get("signal");
        let str_str: String = row.get("strength");
        let (Some(kind), Some(signal), Some(strength)) = (
            CdnKind::parse(&kind_str),
            CdnSignal::parse(&sig_str),
            EvidenceStrength::parse(&str_str),
        ) else {
            continue;
        };
        let value: String = row.get("value");
        let values = if value.trim().is_empty() {
            Vec::new()
        } else {
            vec![value]
        };
        rules.push(RuleDef {
            id: format!("custom-{id}"),
            provider: row.get("provider_id"),
            kind,
            signal,
            strength,
            dedicated: row.get("dedicated"),
            values,
            source: "custom".to_owned(),
            note: row.get::<_, Option<String>>("note").unwrap_or_default(),
            override_rule_id: row.get("override_rule_id"),
            enabled: row.get("enabled"),
        });
    }

    tokio::task::spawn_blocking(move || CdnMatcher::compile(&providers, &rules, revision, revision))
        .await
        .map_err(|error| error.to_string())
}

pub(crate) async fn list_providers(pool: &Pool) -> Result<Vec<ProviderDef>, String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let rows = client
        .query(
            "SELECT id, name, kind, builtin, self_operated, enabled FROM cdn_provider ORDER BY id",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            let kind_str: String = row.get("kind");
            Some(ProviderDef {
                id: row.get("id"),
                name: row.get("name"),
                kind: CdnKind::parse(&kind_str)?,
                builtin: row.get("builtin"),
                self_operated: row.get("self_operated"),
                enabled: row.get("enabled"),
            })
        })
        .collect())
}

pub(crate) async fn create_provider(
    pool: &Pool,
    input: &ProviderInput,
) -> Result<ProviderDef, String> {
    let id = validate_provider_id(&input.id)?;
    let (name, kind) = validate_provider_fields(&input.name, &input.kind)?;
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let row = tx
        .query_one(
            "INSERT INTO cdn_provider (id, name, kind, builtin, self_operated, enabled) \
             VALUES ($1, $2, $3, FALSE, $4, $5) \
             RETURNING id, name, kind, builtin, self_operated, enabled",
            &[
                &id,
                &name,
                &kind.as_str(),
                &input.self_operated,
                &input.enabled,
            ],
        )
        .await
        .map_err(|e| {
            if e.as_db_error()
                .is_some_and(|db| db.code().code() == "23505")
            {
                format!("厂商 ID `{id}` 已存在")
            } else {
                e.to_string()
            }
        })?;
    publish_matcher(tx, old_matcher).await?;
    Ok(ProviderDef {
        id: row.get("id"),
        name: row.get("name"),
        kind,
        builtin: row.get("builtin"),
        self_operated: row.get("self_operated"),
        enabled: row.get("enabled"),
    })
}

pub(crate) async fn update_provider(
    pool: &Pool,
    raw_id: &str,
    input: &ProviderUpdateInput,
) -> Result<Option<ProviderDef>, String> {
    let id = raw_id.trim().to_ascii_lowercase();
    let (name, kind) = validate_provider_fields(&input.name, &input.kind)?;
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let row = tx
        .query_opt(
            "UPDATE cdn_provider \
             SET name = $2, kind = $3, self_operated = $4, enabled = $5, updated_at = NOW() \
             WHERE id = $1 \
             RETURNING id, name, kind, builtin, self_operated, enabled",
            &[
                &id,
                &name,
                &kind.as_str(),
                &input.self_operated,
                &input.enabled,
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    publish_matcher(tx, old_matcher).await?;
    Ok(Some(ProviderDef {
        id: row.get("id"),
        name: row.get("name"),
        kind,
        builtin: row.get("builtin"),
        self_operated: row.get("self_operated"),
        enabled: row.get("enabled"),
    }))
}

pub(crate) async fn delete_provider(pool: &Pool, raw_id: &str) -> Result<bool, String> {
    let id = raw_id.trim().to_ascii_lowercase();
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let existing = tx
        .query_opt("SELECT builtin FROM cdn_provider WHERE id = $1", &[&id])
        .await
        .map_err(|e| e.to_string())?;
    let Some(existing) = existing else {
        return Ok(false);
    };
    let builtin: bool = existing.get("builtin");
    if builtin {
        return Err("内置厂商不可删除，可将其停用".into());
    }
    let rule_count: i64 = tx
        .query_one(
            "SELECT COUNT(*) FROM cdn_custom_rule WHERE provider_id = $1",
            &[&id],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);
    if rule_count > 0 {
        return Err(format!(
            "该厂商仍关联 {rule_count} 条自定义规则，请先删除关联规则"
        ));
    }
    let deleted = tx
        .execute("DELETE FROM cdn_provider WHERE id = $1", &[&id])
        .await
        .map_err(|e| e.to_string())?;
    if deleted == 0 {
        return Ok(false);
    }
    publish_matcher(tx, old_matcher).await?;
    Ok(true)
}

pub(crate) async fn list_rules(pool: &Pool) -> Result<Vec<CustomRuleRecord>, String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let rows = client
        .query(
            "SELECT id, provider_id, signal, strength, dedicated, value, override_rule_id, \
                    enabled, note, created_by, created_at, updated_at \
             FROM cdn_custom_rule ORDER BY id DESC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(row_to_rule).collect())
}

pub(crate) async fn list_all_rules(pool: &Pool) -> Result<Vec<UnifiedRuleView>, String> {
    let custom_rules = list_rules(pool).await?;
    let mut disabled_ids: HashSet<String> = custom_rules
        .iter()
        .filter(|r| r.enabled)
        .filter_map(|r| r.override_rule_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    let providers_list = list_providers(pool)
        .await
        .unwrap_or_else(|_| builtin_providers());
    let provider_map: std::collections::HashMap<String, ProviderDef> = providers_list
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();

    let mut out = Vec::new();

    // 1. Custom rules first (most recently added/edited at top).
    for r in custom_rules {
        let kind = provider_map
            .get(&r.provider_id)
            .map_or("cdn", |p| p.kind.as_str())
            .to_owned();
        let values = if r.value.trim().is_empty() {
            Vec::new()
        } else {
            vec![r.value.clone()]
        };
        out.push(UnifiedRuleView {
            id: format!("custom-{}", r.id),
            custom_id: Some(r.id),
            provider_id: r.provider_id,
            kind,
            signal: r.signal,
            strength: r.strength,
            dedicated: r.dedicated,
            value_count: values.len(),
            values,
            source: "custom".to_owned(),
            override_rule_id: r.override_rule_id,
            enabled: r.enabled,
            disabled_by_override: false,
            note: r.note.unwrap_or_default(),
        });
    }

    // 2. Active official / uploaded dataset rules.
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let dataset_rows = client
        .query(
            "SELECT source, content FROM cdn_dataset WHERE status = 'active' ORDER BY id DESC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut dataset_rules = Vec::new();
    for row in dataset_rows {
        let ds_source: String = row.get("source");
        let content: Vec<u8> = row.get("content");
        for rule in load_dataset_rules(&ds_source, &content, true) {
            if rule.enabled
                && let Some(target) = rule.override_rule_id.as_deref()
                && !target.trim().is_empty()
            {
                disabled_ids.insert(target.trim().to_owned());
            }
            dataset_rules.push((ds_source.clone(), rule));
        }
    }
    for (ds_source, r) in dataset_rules {
        let disabled_by_override = disabled_ids.contains(&r.id);
        let kind = provider_map
            .get(&r.provider)
            .map_or(r.kind.as_str(), |p| p.kind.as_str())
            .to_owned();
        let value_count = r.values.len();
        out.push(UnifiedRuleView {
            id: r.id,
            custom_id: None,
            provider_id: r.provider,
            kind,
            signal: r.signal.as_str().to_owned(),
            strength: r.strength.as_str().to_owned(),
            dedicated: r.dedicated,
            values: r.values,
            value_count,
            source: "official_feed".to_owned(),
            override_rule_id: r.override_rule_id,
            enabled: r.enabled && !disabled_by_override,
            disabled_by_override,
            note: if r.note.is_empty() {
                format!("dataset:{ds_source}")
            } else {
                r.note
            },
        });
    }

    // 3. Built-in CDN rules (IP ranges, ASN, CNAME, TLS, headers).
    for r in builtin_rules() {
        let disabled_by_override = disabled_ids.contains(&r.id);
        let kind = provider_map
            .get(&r.provider)
            .map_or(r.kind.as_str(), |p| p.kind.as_str())
            .to_owned();
        let value_count = r.values.len();
        out.push(UnifiedRuleView {
            id: r.id,
            custom_id: None,
            provider_id: r.provider,
            kind,
            signal: r.signal.as_str().to_owned(),
            strength: r.strength.as_str().to_owned(),
            dedicated: r.dedicated,
            values: r.values,
            value_count,
            source: "builtin".to_owned(),
            override_rule_id: r.override_rule_id,
            enabled: r.enabled && !disabled_by_override,
            disabled_by_override,
            note: r.note,
        });
    }

    // 4. Built-in web_detection CDN/WAF HTTP marker rules.
    for wr in crate::web_detection::cdn_marker_rules() {
        let kind = provider_map
            .get(&wr.provider)
            .map_or(if wr.category == "waf" { "waf" } else { "cdn" }, |p| {
                p.kind.as_str()
            })
            .to_owned();
        let enabled = provider_map.get(&wr.provider).is_none_or(|p| p.enabled);
        let value_count = wr.conditions.len();
        out.push(UnifiedRuleView {
            id: wr.id,
            custom_id: None,
            provider_id: wr.provider,
            kind,
            signal: "header".to_owned(),
            strength: wr.strength,
            dedicated: false,
            values: wr.conditions,
            value_count,
            source: "web_detection".to_owned(),
            override_rule_id: None,
            enabled,
            disabled_by_override: false,
            note: format!("Web 检测内置规则：{}", wr.name),
        });
    }

    Ok(out)
}

fn row_to_rule(row: tokio_postgres::Row) -> CustomRuleRecord {
    CustomRuleRecord {
        id: row.get("id"),
        provider_id: row.get("provider_id"),
        signal: row.get("signal"),
        strength: row.get("strength"),
        dedicated: row.get("dedicated"),
        value: row.get("value"),
        override_rule_id: row.get("override_rule_id"),
        enabled: row.get("enabled"),
        note: row.get("note"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

pub(crate) async fn create_rule(
    pool: &Pool,
    input: &CustomRuleInput,
    user_id: i32,
) -> Result<CustomRuleRecord, String> {
    input.validate()?;
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let row = tx
        .query_one(
            "INSERT INTO cdn_custom_rule \
             (provider_id, signal, strength, dedicated, value, override_rule_id, enabled, note, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             RETURNING id, provider_id, signal, strength, dedicated, value, override_rule_id, \
                       enabled, note, created_by, created_at, updated_at",
            &[
                &input.provider_id.trim(),
                &input.signal.trim().to_ascii_lowercase(),
                &input.strength.trim().to_ascii_lowercase(),
                &input.dedicated,
                &input.value.trim(),
                &input.override_rule_id,
                &input.enabled,
                &input.note,
                &user_id,
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
    publish_matcher(tx, old_matcher).await?;
    Ok(row_to_rule(row))
}

pub(crate) async fn create_rule_batch(
    pool: &Pool,
    batch: CustomRuleBatch,
    user_id: i32,
) -> Result<CustomRuleBatchResult, String> {
    let CustomRuleBatch { mut rule, values } = batch;
    if values.is_empty() || values.len() > 500 {
        return Err("每批需包含 1 到 500 条规则".into());
    }
    if !matches!(
        CdnSignal::parse(&rule.signal),
        Some(CdnSignal::IpRange | CdnSignal::Asn)
    ) {
        return Err("仅支持批量添加 IP 网段或 ASN 规则".into());
    }
    let mut seen = HashSet::new();
    let mut valid = Vec::new();
    let mut result = CustomRuleBatchResult {
        created: Vec::new(),
        failed: Vec::new(),
    };
    for value in values {
        let value = value.trim();
        if !seen.insert(value.to_owned()) {
            continue;
        }
        value.clone_into(&mut rule.value);
        // An empty value is only meaningful for the single-rule override API.
        match rule.validate().and_then(|()| {
            if value.is_empty() {
                Err("value 不能为空".into())
            } else {
                Ok(())
            }
        }) {
            Ok(()) => valid.push(value.to_owned()),
            Err(message) => result.failed.push(RuleBatchFailure {
                value: value.to_owned(),
                message,
            }),
        }
    }
    if valid.is_empty() {
        return Ok(result);
    }

    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old = matcher_before_write(&tx).await?;
    let rows = tx.query(
        "INSERT INTO cdn_custom_rule \
           (provider_id, signal, strength, dedicated, value, override_rule_id, enabled, note, created_by) \
         SELECT $1, $2, $3, $4, value, $6, $7, $8, $9 FROM unnest($5::text[]) WITH ORDINALITY AS input(value, pos) \
         ORDER BY pos ON CONFLICT (provider_id, signal, value) DO NOTHING \
         RETURNING id, provider_id, signal, strength, dedicated, value, override_rule_id, \
                   enabled, note, created_by, created_at, updated_at",
        &[
            &rule.provider_id.trim(), &rule.signal.trim().to_ascii_lowercase(),
            &rule.strength.trim().to_ascii_lowercase(), &rule.dedicated, &valid,
            &rule.override_rule_id, &rule.enabled, &rule.note, &user_id,
        ],
    ).await.map_err(|error| error.to_string())?;
    result.created = rows.into_iter().map(row_to_rule).collect();
    let inserted: HashSet<&str> = result
        .created
        .iter()
        .map(|record| record.value.as_str())
        .collect();
    result.failed.extend(
        valid
            .into_iter()
            .filter(|value| !inserted.contains(value.as_str()))
            .map(|value| RuleBatchFailure {
                value,
                message: "规则已存在".to_owned(),
            }),
    );
    if !result.created.is_empty() {
        publish_matcher(tx, old).await?;
    }
    Ok(result)
}

pub(crate) async fn update_rule(
    pool: &Pool,
    id: i64,
    input: &CustomRuleInput,
) -> Result<Option<CustomRuleRecord>, String> {
    input.validate()?;
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let row = tx
        .query_opt(
            "UPDATE cdn_custom_rule SET provider_id = $2, signal = $3, strength = $4, \
             dedicated = $5, value = $6, override_rule_id = $7, enabled = $8, note = $9, \
             updated_at = NOW() WHERE id = $1 \
             RETURNING id, provider_id, signal, strength, dedicated, value, override_rule_id, \
                       enabled, note, created_by, created_at, updated_at",
            &[
                &id,
                &input.provider_id.trim(),
                &input.signal.trim().to_ascii_lowercase(),
                &input.strength.trim().to_ascii_lowercase(),
                &input.dedicated,
                &input.value.trim(),
                &input.override_rule_id,
                &input.enabled,
                &input.note,
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(None);
    };
    publish_matcher(tx, old_matcher).await?;
    Ok(Some(row_to_rule(row)))
}

pub(crate) async fn delete_rule(pool: &Pool, id: i64) -> Result<bool, String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let count = tx
        .execute("DELETE FROM cdn_custom_rule WHERE id = $1", &[&id])
        .await
        .map_err(|e| e.to_string())?;
    if count == 0 {
        return Ok(false);
    }
    publish_matcher(tx, old_matcher).await?;
    Ok(true)
}

pub(crate) async fn list_datasets(pool: &Pool) -> Result<Vec<DatasetSummary>, String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let rows = client
        .query(
            "SELECT id, source, status, sha256, entry_count, diff_summary, fetched_at, \
                    activated_at, activated_by \
             FROM cdn_dataset ORDER BY fetched_at DESC, id DESC LIMIT 200",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(rows.into_iter().map(row_to_dataset).collect())
}

pub(crate) async fn stage_dataset(
    pool: &Pool,
    source: &str,
    rules: &[RuleDef],
    auto_activate: bool,
    max_change_ratio: f64,
    actor_user_id: Option<i32>,
) -> Result<(DatasetSummary, bool), String> {
    let content = serde_json::to_vec(rules).map_err(|e| e.to_string())?;
    let sha256 = hex::encode(Sha256::digest(&content));
    let entry_count: i32 = rules
        .iter()
        .map(|r| r.values.len())
        .sum::<usize>()
        .min(i32::MAX as usize) as i32;

    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let active = client
        .query_opt(
            "SELECT id, source, status, sha256, entry_count, diff_summary, fetched_at, activated_at, activated_by \
             FROM cdn_dataset WHERE source = $1 AND status = 'active'",
            &[&source],
        )
        .await
        .map_err(|error| error.to_string())?
        .map(row_to_dataset);
    if auto_activate && let Some(active) = active.as_ref().filter(|active| active.sha256 == sha256)
    {
        return Ok((active.clone(), false));
    }
    let prev = active.map(|active| active.entry_count);

    let change_ratio = prev.and_then(|old| {
        if old > 0 {
            Some(((entry_count - old).unsigned_abs() as f64) / (old as f64))
        } else {
            None
        }
    });
    let within_ratio = change_ratio.is_none_or(|ratio| ratio <= max_change_ratio);
    let diff_summary = json!({
        "previous_count": prev,
        "new_count": entry_count,
        "change_ratio": change_ratio,
        "auto_activation_blocked": !within_ratio,
    });

    let row = client
        .query_one(
            "INSERT INTO cdn_dataset (source, status, sha256, entry_count, content, diff_summary) \
             VALUES ($1, 'staged', $2, $3, $4, $5) \
             RETURNING id, source, status, sha256, entry_count, diff_summary, fetched_at, \
                       activated_at, activated_by",
            &[&source, &sha256, &entry_count, &content, &diff_summary],
        )
        .await
        .map_err(|e| e.to_string())?;

    let dataset_id: i64 = row.get("id");
    if auto_activate && within_ratio {
        drop(client);
        activate_dataset(pool, dataset_id, actor_user_id).await?;
        client = pool.get().await.map_err(|e| e.to_string())?;
        let updated = client
            .query_one(
                "SELECT id, source, status, sha256, entry_count, diff_summary, fetched_at, \
                        activated_at, activated_by FROM cdn_dataset WHERE id = $1",
                &[&dataset_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        return Ok((row_to_dataset(updated), true));
    }

    Ok((row_to_dataset(row), false))
}

fn row_to_dataset(row: tokio_postgres::Row) -> DatasetSummary {
    DatasetSummary {
        id: row.get("id"),
        source: row.get("source"),
        status: row.get("status"),
        sha256: row.get("sha256"),
        entry_count: row.get("entry_count"),
        diff_summary: row.get("diff_summary"),
        fetched_at: row.get("fetched_at"),
        activated_at: row.get("activated_at"),
        activated_by: row.get("activated_by"),
    }
}

pub(crate) async fn activate_dataset(
    pool: &Pool,
    id: i64,
    actor_user_id: Option<i32>,
) -> Result<(), String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let old_matcher = matcher_before_write(&tx).await?;
    let Some(row) = tx
        .query_opt(
            "SELECT source, status FROM cdn_dataset WHERE id = $1 FOR UPDATE",
            &[&id],
        )
        .await
        .map_err(|e| e.to_string())?
    else {
        return Err("数据集不存在".into());
    };
    let source: String = row.get("source");
    let status: String = row.get("status");
    if status == "active" {
        return Ok(());
    }
    tx.execute(
        "UPDATE cdn_dataset SET status = 'superseded' WHERE source = $1 AND status = 'active'",
        &[&source],
    )
    .await
    .map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE cdn_dataset SET status = 'active', activated_at = NOW(), activated_by = $2 WHERE id = $1",
        &[&id, &actor_user_id],
    )
    .await
    .map_err(|e| e.to_string())?;
    publish_matcher(tx, old_matcher).await?;
    Ok(())
}

pub(crate) async fn reject_dataset(pool: &Pool, id: i64) -> Result<bool, String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let updated = client
        .execute(
            "UPDATE cdn_dataset SET status = 'rejected' WHERE id = $1 AND status = 'staged'",
            &[&id],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(updated > 0)
}

pub(crate) async fn enqueue_full_rebuild(pool: &Pool) -> Result<bool, String> {
    enqueue_full_rebuild_with_range(pool, None, None).await
}

pub(crate) async fn enqueue_full_rebuild_with_range(
    pool: &Pool,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Result<bool, String> {
    enqueue_manual_rebuild(pool, RebuildSelector::All, start_at, end_at).await
}

pub(crate) async fn enqueue_web_cdn_backfill(pool: &Pool) -> Result<bool, String> {
    enqueue_manual_rebuild(pool, RebuildSelector::MissingWebCdn, None, None).await
}

async fn enqueue_manual_rebuild(
    pool: &Pool,
    selector: RebuildSelector,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Result<bool, String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let revision = locked_revision(&tx).await?;
    let full = selector == RebuildSelector::All;
    let selectors = [selector];
    let pending: bool = tx
        .query_one(
            "SELECT EXISTS (
                SELECT 1 FROM cdn_revision_job
                WHERE NOT done AND failed_at IS NULL AND cancelled_at IS NULL
                  AND (selectors = $1 OR ($2 AND selectors = $3 AND start_at IS NULL AND end_at IS NULL))
            )",
            &[&json!(selectors), &!full, &json!([RebuildSelector::All])],
        )
        .await
        .map_err(|error| error.to_string())?
        .get(0);
    if pending {
        return Ok(false);
    }
    tx.execute(
        "UPDATE cdn_revision_job
         SET cancelled_at = clock_timestamp(), updated_at = clock_timestamp()
         WHERE failed_at IS NOT NULL AND cancelled_at IS NULL AND ($1 OR selectors = $2)",
        &[&full, &json!(selectors)],
    )
    .await
    .map_err(|error| error.to_string())?;
    let batch_id = Uuid::new_v4();
    insert_job(
        &tx,
        revision,
        "current_endpoint",
        &selectors,
        batch_id,
        start_at,
        end_at,
    )
    .await?;
    if full {
        insert_job(
            &tx,
            revision,
            "domain_asset",
            &selectors,
            batch_id,
            start_at,
            end_at,
        )
        .await?;
    }
    tx.commit().await.map_err(|error| error.to_string())?;
    Ok(true)
}

#[derive(Clone, Debug)]
struct RebuildJobSnapshot {
    revision: i64,
    target: String,
    selectors: Vec<RebuildSelector>,
    cursor_offset: usize,
    cursor_total_chunks: Option<usize>,
    cursor_chunk_visited: i64,
    cursor_chunk_total: Option<i64>,
    legacy_total: Option<i64>,
    legacy_visited: i64,
    done: bool,
    visited: i64,
    written: i64,
    estimated_total: Option<i64>,
    attempts: i32,
    last_error: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    failed_at: Option<DateTime<Utc>>,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
}

fn job_snapshot_from_row(row: &tokio_postgres::Row) -> RebuildJobSnapshot {
    let selectors: Vec<RebuildSelector> = row
        .get::<_, Option<Value>>("selectors")
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();
    let cursor_val = row.get::<_, Option<Value>>("cursor");
    let cursor_offset = cursor_val
        .as_ref()
        .and_then(|v| v.get("offset").and_then(Value::as_u64))
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(0);
    let cursor_total_chunks = cursor_val
        .as_ref()
        .and_then(|v| v.get("total_chunks").and_then(Value::as_u64))
        .and_then(|v| usize::try_from(v).ok());
    let cursor_chunk_visited = cursor_val
        .as_ref()
        .and_then(|v| v.get("chunk_visited").and_then(Value::as_i64))
        .unwrap_or(0);
    let cursor_chunk_total = cursor_val
        .as_ref()
        .and_then(|v| v.get("chunk_total").and_then(Value::as_i64));
    RebuildJobSnapshot {
        revision: cursor_val
            .as_ref()
            .and_then(|value| value.pointer("/plan/rule_revision"))
            .and_then(Value::as_i64)
            .unwrap_or_else(|| row.get("revision")),
        target: row.get("target"),
        selectors,
        cursor_offset,
        cursor_total_chunks,
        cursor_chunk_visited,
        cursor_chunk_total,
        legacy_total: cursor_val
            .as_ref()
            .and_then(|value| value.get("legacy_total"))
            .and_then(Value::as_i64),
        legacy_visited: cursor_val
            .as_ref()
            .and_then(|value| value.get("legacy_visited"))
            .and_then(Value::as_i64)
            .unwrap_or_default(),
        done: row.get("done"),
        visited: row.get("visited_count"),
        written: row.get("written_count"),
        estimated_total: row.get("estimated_total"),
        attempts: row.get("attempts"),
        last_error: row.get("last_error"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        failed_at: row.get("failed_at"),
        start_at: row.get("start_at"),
        end_at: row.get("end_at"),
    }
}

fn summarize_rebuild_cohort(
    cohort: &[RebuildJobSnapshot],
    is_failed: bool,
    last_completed_at: Option<DateTime<Utc>>,
) -> CdnRebuildStatus {
    const SELECTORS_PER_QUERY: usize = 128;
    let total_jobs = cohort.len() as i64;
    let mut pending_jobs = 0_i64;
    let mut completed_jobs = 0_i64;
    let mut visited = 0_i64;
    let mut written = 0_i64;
    let mut estimated_total_sum = 0_i64;
    let mut has_estimated_total = false;
    let mut legacy_total = None::<i64>;
    let mut legacy_visited = 0_i64;
    let mut max_revision = None::<i64>;
    let mut requested_at = None::<DateTime<Utc>>;
    let mut updated_at = None::<DateTime<Utc>>;
    let mut failed_at = None::<DateTime<Utc>>;
    let mut start_at = None::<DateTime<Utc>>;
    let mut end_at = None::<DateTime<Utc>>;
    let mut max_attempts = 0_i32;
    let mut last_error = None::<String>;
    let mut is_full = false;
    let mut is_web_backfill = false;
    let mut target_set = BTreeSet::new();

    let mut unweighted_sum = 0.0_f64;
    let mut weighted_done = 0.0_f64;
    let mut weighted_total = 0.0_f64;
    let mut all_have_weight = true;
    let mut has_known_fraction = false;

    for job in cohort {
        visited = visited.saturating_add(job.visited);
        written = written.saturating_add(job.written);
        legacy_visited = legacy_visited.saturating_add(job.legacy_visited);
        if let Some(total) = job.legacy_total {
            legacy_total = Some(legacy_total.unwrap_or_default().saturating_add(total));
        }
        if let Some(est) = job.estimated_total {
            estimated_total_sum = estimated_total_sum.saturating_add(est);
            has_estimated_total = true;
        }
        max_revision = Some(max_revision.map_or(job.revision, |r| r.max(job.revision)));
        requested_at = Some(requested_at.map_or(job.created_at, |t| t.min(job.created_at)));
        updated_at = Some(updated_at.map_or(job.updated_at, |t| t.max(job.updated_at)));
        if let Some(ft) = job.failed_at {
            failed_at = Some(failed_at.map_or(ft, |t| t.max(ft)));
        }
        if let Some(st) = job.start_at {
            start_at = Some(start_at.map_or(st, |t| t.min(st)));
        }
        if let Some(et) = job.end_at {
            end_at = Some(end_at.map_or(et, |t| t.max(et)));
        }
        if job.attempts > max_attempts {
            max_attempts = job.attempts;
        }
        if job.last_error.is_some() {
            last_error = job.last_error.clone();
        }
        if job
            .selectors
            .iter()
            .any(|s| matches!(s, RebuildSelector::All))
        {
            is_full = true;
        }
        is_web_backfill |= job.selectors.contains(&RebuildSelector::MissingWebCdn);
        target_set.insert(job.target.clone());

        let job_fraction = if job.done && job.failed_at.is_none() {
            completed_jobs += 1;
            has_known_fraction = true;
            1.0
        } else {
            if !job.done {
                pending_jobs += 1;
            }
            if let Some(total_chunks) = job.cursor_total_chunks
                && total_chunks > 1
            {
                let chunk_visited = if job.cursor_chunk_visited > 0 {
                    job.cursor_chunk_visited
                } else if job.cursor_offset == 0 {
                    job.visited
                } else {
                    0
                };
                if let Some(chunk_total) = job.cursor_chunk_total {
                    has_known_fraction = true;
                    let intra = if chunk_total > 0 {
                        (chunk_visited as f64 / chunk_total as f64).clamp(0.0, 0.99)
                    } else {
                        0.99
                    };
                    ((job.cursor_offset as f64 + intra) / total_chunks as f64).clamp(0.0, 0.99)
                } else if job.cursor_offset > 0 {
                    has_known_fraction = true;
                    (job.cursor_offset as f64 / total_chunks as f64).clamp(0.0, 0.99)
                } else {
                    0.0
                }
            } else if let Some(est) = job.estimated_total {
                has_known_fraction = true;
                if est > 0 {
                    (job.visited as f64 / est as f64).clamp(0.0, 0.99)
                } else {
                    0.99
                }
            } else if job.selectors.len() > SELECTORS_PER_QUERY {
                has_known_fraction = true;
                (job.cursor_offset as f64 / job.selectors.len() as f64).clamp(0.0, 0.99)
            } else {
                0.0
            }
        };
        unweighted_sum += job_fraction;

        let job_weight = if job.done && job.failed_at.is_none() {
            Some(job.estimated_total.unwrap_or(job.visited).max(0) as f64)
        } else {
            job.estimated_total
                .or(job.cursor_chunk_total)
                .map(|v| v.max(0) as f64)
        };
        if let Some(w) = job_weight {
            weighted_total += w;
            weighted_done += w * job_fraction;
        } else {
            all_have_weight = false;
        }
    }

    let progress_percent = if has_known_fraction && total_jobs > 0 {
        let ratio = if all_have_weight && weighted_total > 0.0 {
            weighted_done / weighted_total
        } else {
            unweighted_sum / total_jobs as f64
        };
        let pct = (ratio * 100.0).round() as i64;
        Some(pct.clamp(0, 99) as u8)
    } else {
        None
    };

    let status = if is_failed {
        "failed"
    } else if last_error.is_some() || max_attempts > 0 {
        "retrying"
    } else {
        "running"
    };

    let scope = if is_full {
        if start_at.is_some() && end_at.is_some() {
            "range"
        } else {
            "all"
        }
    } else if is_web_backfill {
        "web_backfill"
    } else {
        "incremental"
    };

    CdnRebuildStatus {
        active: !is_failed,
        status,
        scope: Some(scope),
        start_at,
        end_at,
        revision: max_revision,
        requested_at,
        updated_at,
        failed_at,
        last_completed_at,
        progress_percent,
        visited,
        written,
        legacy_total,
        legacy_visited,
        estimated_total: has_estimated_total.then_some(estimated_total_sum),
        pending_jobs,
        completed_jobs,
        total_jobs,
        targets: target_set.into_iter().collect(),
        attempts: max_attempts,
        last_error,
    }
}

pub(crate) async fn rebuild_status(pool: &Pool) -> Result<CdnRebuildStatus, String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let last_completed_at: Option<DateTime<Utc>> = client
        .query_one(
            "SELECT MAX(completed_at)
             FROM cdn_revision_job
             WHERE completed_at IS NOT NULL AND failed_at IS NULL AND cancelled_at IS NULL",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?
        .get(0);

    let active_rows = client
        .query(
            "SELECT id, revision, target, selectors, cursor, done, visited_count, written_count,
                    estimated_total, attempts, last_error, created_at, updated_at, failed_at, batch_id,
                    start_at, end_at
             FROM cdn_revision_job
             WHERE NOT done AND failed_at IS NULL AND cancelled_at IS NULL
             ORDER BY id ASC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;

    if !active_rows.is_empty() {
        let mut cohort: Vec<RebuildJobSnapshot> =
            active_rows.iter().map(job_snapshot_from_row).collect();
        let batch_ids: Vec<Uuid> = active_rows
            .iter()
            .filter_map(|row| row.get::<_, Option<Uuid>>("batch_id"))
            .collect();
        if !batch_ids.is_empty() {
            let sibling_rows = client
                .query(
                    "SELECT id, revision, target, selectors, cursor, done, visited_count, written_count,
                            estimated_total, attempts, last_error, created_at, updated_at, failed_at, batch_id,
                            start_at, end_at
                     FROM cdn_revision_job
                     WHERE batch_id = ANY($1) AND done = TRUE AND failed_at IS NULL AND cancelled_at IS NULL",
                    &[&batch_ids],
                )
                .await
                .map_err(|e| e.to_string())?;
            cohort.extend(sibling_rows.iter().map(job_snapshot_from_row));
        }
        return Ok(summarize_rebuild_cohort(&cohort, false, last_completed_at));
    }

    let failed_rows = client
        .query(
            "SELECT id, revision, target, selectors, cursor, done, visited_count, written_count,
                    estimated_total, attempts, last_error, created_at, updated_at, failed_at, batch_id,
                    start_at, end_at
             FROM cdn_revision_job
             WHERE failed_at IS NOT NULL AND cancelled_at IS NULL
             ORDER BY failed_at DESC, id DESC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;

    if !failed_rows.is_empty() {
        let mut cohort: Vec<RebuildJobSnapshot> =
            failed_rows.iter().map(job_snapshot_from_row).collect();
        let batch_ids: Vec<Uuid> = failed_rows
            .iter()
            .filter_map(|row| row.get::<_, Option<Uuid>>("batch_id"))
            .collect();
        if !batch_ids.is_empty() {
            let sibling_rows = client
                .query(
                    "SELECT id, revision, target, selectors, cursor, done, visited_count, written_count,
                            estimated_total, attempts, last_error, created_at, updated_at, failed_at, batch_id,
                            start_at, end_at
                     FROM cdn_revision_job
                     WHERE batch_id = ANY($1) AND done = TRUE AND failed_at IS NULL AND cancelled_at IS NULL",
                    &[&batch_ids],
                )
                .await
                .map_err(|e| e.to_string())?;
            cohort.extend(sibling_rows.iter().map(job_snapshot_from_row));
        }
        return Ok(summarize_rebuild_cohort(&cohort, true, last_completed_at));
    }

    Ok(CdnRebuildStatus::idle(last_completed_at))
}

pub(crate) async fn cancel_rebuild(pool: &Pool) -> Result<u64, String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let _ = locked_revision(&tx).await?;
    let cancelled = tx
        .execute(
            "UPDATE cdn_revision_job
             SET done = TRUE,
                 cancelled_at = clock_timestamp(),
                 claim_token = NULL,
                 lease_expires_at = NULL,
                 updated_at = clock_timestamp()
             WHERE cancelled_at IS NULL AND (NOT done OR failed_at IS NOT NULL)",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(cancelled)
}

pub(crate) async fn restart_rebuild(pool: &Pool) -> Result<bool, String> {
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
    let revision = locked_revision(&tx).await?;
    let cancelled_rows = tx
        .query(
            "UPDATE cdn_revision_job
             SET done = TRUE,
                 cancelled_at = clock_timestamp(),
                 claim_token = NULL,
                 lease_expires_at = NULL,
                 updated_at = clock_timestamp()
             WHERE cancelled_at IS NULL AND (NOT done OR failed_at IS NOT NULL)
             RETURNING target, selectors, start_at, end_at",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;

    let mut is_full = cancelled_rows.is_empty();
    let mut restart_web_backfill = false;
    let mut start_at = None::<DateTime<Utc>>;
    let mut end_at = None::<DateTime<Utc>>;
    let mut endpoint_selectors = BTreeSet::new();
    let mut domain_selectors = BTreeSet::new();
    for row in &cancelled_rows {
        let target: String = row.get("target");
        let row_start: Option<DateTime<Utc>> = row.get("start_at");
        let row_end: Option<DateTime<Utc>> = row.get("end_at");
        if let Some(st) = row_start {
            start_at = Some(start_at.map_or(st, |t| t.min(st)));
        }
        if let Some(et) = row_end {
            end_at = Some(end_at.map_or(et, |t| t.max(et)));
        }
        let mut selectors: Vec<RebuildSelector> = row
            .get::<_, Option<Value>>("selectors")
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        if selectors.iter().any(|s| matches!(s, RebuildSelector::All)) || selectors.is_empty() {
            is_full = true;
            continue;
        }
        selectors.retain(|selector| {
            if *selector == RebuildSelector::MissingWebCdn {
                restart_web_backfill = true;
                false
            } else {
                true
            }
        });
        if target == "domain_asset" {
            domain_selectors.extend(selectors);
        } else {
            endpoint_selectors.extend(selectors);
        }
    }

    let batch_id = Uuid::new_v4();
    if is_full {
        let selectors = [RebuildSelector::All];
        insert_job(
            &tx,
            revision,
            "current_endpoint",
            &selectors,
            batch_id,
            start_at,
            end_at,
        )
        .await?;
        insert_job(
            &tx,
            revision,
            "domain_asset",
            &selectors,
            batch_id,
            start_at,
            end_at,
        )
        .await?;
    } else {
        let endpoints: Vec<RebuildSelector> = endpoint_selectors.into_iter().collect();
        let domains: Vec<RebuildSelector> = domain_selectors.into_iter().collect();
        insert_job(
            &tx,
            revision,
            "current_endpoint",
            &endpoints,
            batch_id,
            start_at,
            end_at,
        )
        .await?;
        insert_job(
            &tx,
            revision,
            "domain_asset",
            &domains,
            batch_id,
            start_at,
            end_at,
        )
        .await?;
    }
    if restart_web_backfill && (!is_full || start_at.is_some() || end_at.is_some()) {
        insert_job(
            &tx,
            revision,
            "current_endpoint",
            &[RebuildSelector::MissingWebCdn],
            Uuid::new_v4(),
            None,
            None,
        )
        .await?;
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(true)
}

async fn enqueue_diff_jobs(
    client: &impl GenericClient,
    revision: i64,
    selectors: BTreeSet<RebuildSelector>,
) -> Result<(), String> {
    let mut endpoints = Vec::new();
    let mut domains = Vec::new();
    let mut networks = Vec::new();
    for selector in selectors {
        match selector {
            RebuildSelector::Ip(cidr) => networks.push(
                cidr.parse()
                    .map_err(|error| format!("invalid compiled CDN CIDR {cidr}: {error}"))?,
            ),
            RebuildSelector::Cname(_) => domains.push(selector),
            _ => endpoints.push(selector),
        }
    }
    for network in ipnet::IpNet::aggregate(&networks) {
        let selector = RebuildSelector::Ip(network.to_string());
        endpoints.push(selector.clone());
        domains.push(selector);
    }
    let batch_id = Uuid::new_v4();
    insert_job(
        client,
        revision,
        "current_endpoint",
        &endpoints,
        batch_id,
        None,
        None,
    )
    .await?;
    insert_job(
        client,
        revision,
        "domain_asset",
        &domains,
        batch_id,
        None,
        None,
    )
    .await?;
    Ok(())
}

async fn insert_job(
    client: &impl GenericClient,
    revision: i64,
    target: &str,
    selectors: &[RebuildSelector],
    batch_id: Uuid,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
) -> Result<(), String> {
    if !selectors.is_empty() {
        client
            .execute(
                "INSERT INTO cdn_revision_job (kind, revision, target, selectors, batch_id, start_at, end_at)
                 VALUES ('rule', $1, $2, $3, $4, $5, $6)",
                &[&revision, &target, &json!(selectors), &batch_id, &start_at, &end_at],
            )
            .await
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdn::feeds::{parse_aws_cloudfront, parse_fastly_json, parse_plain_cidrs};

    #[test]
    fn official_feeds_replace_only_their_own_builtin_ranges() {
        let rules = parse_plain_cidrs(
            "173.245.48.0/21\n192.0.2.0/24",
            "cloudflare_ipv4",
            "cloudflare",
            CdnKind::Cdn,
        )
        .unwrap();
        let content = serde_json::to_vec(&rules).unwrap();
        let compile = |source, apply_precedence| {
            let mut rules = builtin_rules();
            rules.extend(load_dataset_rules(source, &content, apply_precedence));
            CdnMatcher::compile(&builtin_providers(), &rules, 1, 1)
        };
        let old = compile("cloudflare_ipv4", false);
        let new = compile("cloudflare_ipv4", true);
        let removed = "173.245.56.2".parse().unwrap();
        assert!(old.match_ip(removed).is_some());
        assert!(new.match_ip(removed).is_none());
        assert!(compile("manual_upload", true).match_ip(removed).is_some());
        assert_eq!(
            new.match_ip("173.245.48.1".parse().unwrap()).unwrap().id,
            "cloudflare_ipv4"
        );
        assert_eq!(
            new.match_ip("2400:cb00::1".parse().unwrap()).unwrap().id,
            "cloudflare-ipv6-official"
        );
        assert!(!new.match_asn(13335).is_empty());
        assert!(
            old.changed_selectors(&new)
                .contains(&RebuildSelector::Ip("173.245.48.0/20".into()))
        );
        assert!(
            new.changed_selectors(&compile("cloudflare_ipv4", true))
                .is_empty()
        );
    }

    #[test]
    fn existing_fastly_and_cloudfront_feeds_supersede_their_snapshots() {
        let datasets = [
            (
                "fastly_ips",
                parse_fastly_json(br#"{"addresses":["192.0.2.0/24"]}"#).unwrap(),
                "23.235.32.1",
            ),
            (
                "aws_ip_ranges",
                parse_aws_cloudfront(
                    br#"{"prefixes":[{"ip_prefix":"192.0.2.0/24","service":"CLOUDFRONT"}]}"#,
                )
                .unwrap(),
                "13.32.0.1",
            ),
        ];
        for (source, dataset, removed) in datasets {
            let removed = removed.parse().unwrap();
            let content = serde_json::to_vec(&dataset).unwrap();
            let mut rules = builtin_rules();
            rules.extend(load_dataset_rules(source, &content, true));
            let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 1, 1);
            assert!(CdnMatcher::builtin().match_ip(removed).is_some());
            assert!(matcher.match_ip(removed).is_none());
        }
    }

    #[tokio::test]
    #[ignore = "requires CDN_TEST_DATABASE_URL with permission to create a disposable schema"]
    async fn upgrades_existing_feeds_once_without_a_full_rebuild() {
        let mut pg: tokio_postgres::Config = std::env::var("CDN_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("cdn_test_{}", uuid::Uuid::new_v4().simple());
        pg.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(pg, tokio_postgres::NoTls))
            .max_size(4)
            .build()
            .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!(
                "../../source/database/migrate_cdn_identification.sql"
            ))
            .await
            .unwrap();
        let rules = parse_plain_cidrs(
            "173.245.48.0/21",
            "cloudflare_ipv4",
            "cloudflare",
            CdnKind::Cdn,
        )
        .unwrap();
        let (dataset, _) = stage_dataset(&pool, "cloudflare_ipv4", &rules, false, 0.5, None)
            .await
            .unwrap();
        client
            .execute(
                "UPDATE cdn_dataset SET status = 'active' WHERE id = $1",
                &[&dataset.id],
            )
            .await
            .unwrap();
        for _ in 0..2 {
            initialize_matcher(&pool).await.unwrap();
        }
        let (_, activated) = stage_dataset(&pool, "cloudflare_ipv4", &rules, true, 0.5, None)
            .await
            .unwrap();
        assert!(!activated);
        let jobs = client
            .query(
                "SELECT target, revision, selectors FROM cdn_revision_job ORDER BY target",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(jobs.len(), 2);
        let retired_ip: std::net::IpAddr = "173.245.56.1".parse().unwrap();
        for (job, target) in jobs.iter().zip(["current_endpoint", "domain_asset"]) {
            assert_eq!(job.get::<_, &str>("target"), target);
            assert_eq!(job.get::<_, i64>("revision"), 2);
            let selectors: Vec<RebuildSelector> =
                serde_json::from_value(job.get("selectors")).unwrap();
            assert!(
                selectors
                    .iter()
                    .all(|selector| matches!(selector, RebuildSelector::Ip(_)))
            );
            assert!(selectors.iter().any(|selector| match selector {
                RebuildSelector::Ip(cidr) =>
                    cidr.parse::<ipnet::IpNet>().unwrap().contains(&retired_ip),
                _ => false,
            }));
        }
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[test]
    fn summarize_rebuild_cohort_reports_running_retrying_failed_and_progress() {
        let now = Utc::now();
        let make = |target: &str,
                    done: bool,
                    visited: i64,
                    written: i64,
                    estimated_total: Option<i64>,
                    attempts: i32,
                    last_error: Option<&str>,
                    failed_at: Option<DateTime<Utc>>| RebuildJobSnapshot {
            revision: 5,
            target: target.to_owned(),
            selectors: vec![RebuildSelector::All],
            cursor_offset: 0,
            cursor_total_chunks: None,
            cursor_chunk_visited: 0,
            cursor_chunk_total: None,
            legacy_total: None,
            legacy_visited: 0,
            done,
            visited,
            written,
            estimated_total,
            attempts,
            last_error: last_error.map(str::to_owned),
            created_at: now,
            updated_at: now,
            failed_at,
            start_at: None,
            end_at: None,
        };

        let running = summarize_rebuild_cohort(
            &[
                make("current_endpoint", true, 100, 12, Some(100), 0, None, None),
                make("domain_asset", false, 50, 4, Some(100), 0, None, None),
            ],
            false,
            Some(now),
        );
        assert_eq!(running.status, "running");
        assert!(running.active);
        assert_eq!(running.scope, Some("all"));
        assert_eq!(running.progress_percent, Some(75));
        assert_eq!(running.visited, 150);
        assert_eq!(running.written, 16);
        assert_eq!(running.estimated_total, Some(200));
        assert_eq!(running.pending_jobs, 1);
        assert_eq!(running.completed_jobs, 1);
        assert_eq!(running.total_jobs, 2);

        let retrying = summarize_rebuild_cohort(
            &[make(
                "current_endpoint",
                false,
                10,
                1,
                None,
                2,
                Some("ES timeout"),
                None,
            )],
            false,
            None,
        );
        assert_eq!(retrying.status, "retrying");
        assert!(retrying.active);
        assert_eq!(retrying.attempts, 2);
        assert_eq!(retrying.progress_percent, None);
        assert_eq!(retrying.last_error.as_deref(), Some("ES timeout"));

        let failed = summarize_rebuild_cohort(
            &[make(
                "domain_asset",
                true,
                20,
                0,
                Some(100),
                5,
                Some("cluster blocked"),
                Some(now),
            )],
            true,
            None,
        );
        assert_eq!(failed.status, "failed");
        assert!(!failed.active);
        assert_eq!(failed.failed_at, Some(now));
        assert_eq!(failed.progress_percent, Some(20));

        // Multi-chunk job with an empty completed sibling should reflect intra-chunk progress
        // instead of stalling at 50%.
        let mut big_endpoint = make(
            "current_endpoint",
            false,
            3_000_000,
            2_900_000,
            Some(4_000_000),
            0,
            None,
            None,
        );
        big_endpoint.cursor_total_chunks = Some(2);
        big_endpoint.cursor_chunk_visited = 3_000_000;
        big_endpoint.cursor_chunk_total = Some(4_000_000);
        let empty_domains = make("domain_asset", true, 0, 0, Some(0), 0, None, None);
        let multi = summarize_rebuild_cohort(&[empty_domains, big_endpoint], false, None);
        assert_eq!(multi.progress_percent, Some(38));
    }
}
