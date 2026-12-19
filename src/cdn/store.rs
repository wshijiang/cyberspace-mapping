//! PostgreSQL persistence for CDN providers, datasets, custom rules, and rebuild jobs.
use super::install_matcher;
use super::matcher::{CdnMatcher, builtin_providers, builtin_rules};
use super::model::{BUILTIN_REVISION, CdnKind, CdnSignal, EvidenceStrength, ProviderDef, RuleDef};
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;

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
    pub value: String,
    #[serde(default)]
    pub override_rule_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub note: Option<String>,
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
    let matcher = compile_from_db(&client).await?;
    install_matcher(Arc::new(matcher));
    Ok(())
}

pub(crate) async fn compile_from_db(client: &impl GenericClient) -> Result<CdnMatcher, String> {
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
            "SELECT id, source, content FROM cdn_dataset WHERE status = 'active' ORDER BY id ASC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    let mut range_revision = BUILTIN_REVISION;
    for row in dataset_rows {
        let id: i64 = row.get("id");
        range_revision = range_revision.max(BUILTIN_REVISION + id);
        let content: Vec<u8> = row.get("content");
        if let Ok(dataset_rules) = serde_json::from_slice::<Vec<RuleDef>>(&content) {
            rules.extend(dataset_rules);
        }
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
    let mut rule_revision = BUILTIN_REVISION;
    for row in custom_rows {
        let id: i64 = row.get("id");
        rule_revision = rule_revision.max(BUILTIN_REVISION + id);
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

    Ok(CdnMatcher::compile(
        &providers,
        &rules,
        range_revision,
        rule_revision,
    ))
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
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let row = client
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
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    install_matcher(new_matcher);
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
    let old_matcher = super::active_matcher();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let row = client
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
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    enqueue_diff_jobs(&client, &old_matcher, &new_matcher).await?;
    install_matcher(new_matcher);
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
    let old_matcher = super::active_matcher();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let existing = client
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
    let rule_count: i64 = client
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
    let deleted = client
        .execute("DELETE FROM cdn_provider WHERE id = $1", &[&id])
        .await
        .map_err(|e| e.to_string())?;
    if deleted == 0 {
        return Ok(false);
    }
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    enqueue_diff_jobs(&client, &old_matcher, &new_matcher).await?;
    install_matcher(new_matcher);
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
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let custom_rules = list_rules(pool).await?;
    let disabled_ids: std::collections::HashSet<String> = custom_rules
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
    let dataset_rows = client
        .query(
            "SELECT source, content FROM cdn_dataset WHERE status = 'active' ORDER BY id DESC",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    for row in dataset_rows {
        let ds_source: String = row.get("source");
        let content: Vec<u8> = row.get("content");
        if let Ok(dataset_rules) = serde_json::from_slice::<Vec<RuleDef>>(&content) {
            for r in dataset_rules {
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
        }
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
    let old_matcher = super::active_matcher();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let row = client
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
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    enqueue_diff_jobs(&client, &old_matcher, &new_matcher).await?;
    install_matcher(new_matcher);
    Ok(row_to_rule(row))
}

pub(crate) async fn update_rule(
    pool: &Pool,
    id: i64,
    input: &CustomRuleInput,
) -> Result<Option<CustomRuleRecord>, String> {
    input.validate()?;
    let old_matcher = super::active_matcher();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let row = client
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
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    enqueue_diff_jobs(&client, &old_matcher, &new_matcher).await?;
    install_matcher(new_matcher);
    Ok(Some(row_to_rule(row)))
}

pub(crate) async fn delete_rule(pool: &Pool, id: i64) -> Result<bool, String> {
    let old_matcher = super::active_matcher();
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let count = client
        .execute("DELETE FROM cdn_custom_rule WHERE id = $1", &[&id])
        .await
        .map_err(|e| e.to_string())?;
    if count == 0 {
        return Ok(false);
    }
    let new_matcher = Arc::new(compile_from_db(&client).await?);
    enqueue_diff_jobs(&client, &old_matcher, &new_matcher).await?;
    install_matcher(new_matcher);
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
    Ok(rows
        .into_iter()
        .map(|row| DatasetSummary {
            id: row.get("id"),
            source: row.get("source"),
            status: row.get("status"),
            sha256: row.get("sha256"),
            entry_count: row.get("entry_count"),
            diff_summary: row.get("diff_summary"),
            fetched_at: row.get("fetched_at"),
            activated_at: row.get("activated_at"),
            activated_by: row.get("activated_by"),
        })
        .collect())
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
    let prev: Option<i32> = client
        .query_opt(
            "SELECT entry_count FROM cdn_dataset WHERE source = $1 AND status = 'active'",
            &[&source],
        )
        .await
        .map_err(|e| e.to_string())?
        .map(|r| r.get(0));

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
    let mut activated = false;
    if auto_activate && within_ratio {
        drop(client);
        activate_dataset(pool, dataset_id, actor_user_id).await?;
        activated = true;
        client = pool.get().await.map_err(|e| e.to_string())?;
        let updated = client
            .query_one(
                "SELECT id, source, status, sha256, entry_count, diff_summary, fetched_at, \
                        activated_at, activated_by FROM cdn_dataset WHERE id = $1",
                &[&dataset_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        return Ok((
            DatasetSummary {
                id: updated.get("id"),
                source: updated.get("source"),
                status: updated.get("status"),
                sha256: updated.get("sha256"),
                entry_count: updated.get("entry_count"),
                diff_summary: updated.get("diff_summary"),
                fetched_at: updated.get("fetched_at"),
                activated_at: updated.get("activated_at"),
                activated_by: updated.get("activated_by"),
            },
            activated,
        ));
    }

    Ok((
        DatasetSummary {
            id: dataset_id,
            source: row.get("source"),
            status: row.get("status"),
            sha256: row.get("sha256"),
            entry_count: row.get("entry_count"),
            diff_summary: row.get("diff_summary"),
            fetched_at: row.get("fetched_at"),
            activated_at: row.get("activated_at"),
            activated_by: row.get("activated_by"),
        },
        activated,
    ))
}

pub(crate) async fn activate_dataset(
    pool: &Pool,
    id: i64,
    actor_user_id: Option<i32>,
) -> Result<(), String> {
    let old_matcher = super::active_matcher();
    let mut client = pool.get().await.map_err(|e| e.to_string())?;
    let tx = client.transaction().await.map_err(|e| e.to_string())?;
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
    let new_matcher = Arc::new(compile_from_db(&tx).await?);
    enqueue_diff_jobs(&tx, &old_matcher, &new_matcher).await?;
    tx.commit().await.map_err(|e| e.to_string())?;
    install_matcher(new_matcher);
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

pub(crate) async fn enqueue_full_rebuild(pool: &Pool) -> Result<(), String> {
    let client = pool.get().await.map_err(|e| e.to_string())?;
    let matcher = super::active_matcher();
    let all_v4: Vec<String> = matcher
        .dedicated_cidrs_v4()
        .iter()
        .map(ToString::to_string)
        .collect();
    let cidrs = json!(all_v4);
    for target in ["current_endpoint", "domain_asset"] {
        client
            .execute(
                "INSERT INTO cdn_revision_job (kind, revision, changed_cidrs, target) \
                 VALUES ('range', $1, $2, $3)",
                &[&matcher.range_revision, &cidrs, &target],
            )
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

async fn enqueue_diff_jobs(
    client: &impl GenericClient,
    old_matcher: &CdnMatcher,
    new_matcher: &CdnMatcher,
) -> Result<(), String> {
    let changed_cidrs = old_matcher.diff_cidrs(new_matcher);
    if !changed_cidrs.is_empty() {
        let payload = json!(changed_cidrs);
        for target in ["current_endpoint", "domain_asset"] {
            client
                .execute(
                    "INSERT INTO cdn_revision_job (kind, revision, changed_cidrs, target) \
                     VALUES ('range', $1, $2, $3)",
                    &[&new_matcher.range_revision, &payload, &target],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    let changed_suffixes = old_matcher.diff_suffixes(new_matcher);
    if !changed_suffixes.is_empty() {
        let payload = json!(changed_suffixes);
        for target in ["current_endpoint", "domain_asset"] {
            client
                .execute(
                    "INSERT INTO cdn_revision_job (kind, revision, changed_suffixes, target) \
                     VALUES ('rule', $1, $2, $3)",
                    &[&new_matcher.rule_revision, &payload, &target],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}
