//! Runtime configuration for the `cdn` namespace stored in `runtime_configuration`.
use deadpool_postgres::{GenericClient, Pool};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const NAMESPACE: &str = "cdn";

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanPolicyMode {
    Full,
    #[default]
    WebPorts,
    Skip,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct CdnScanPolicyConfig {
    pub manual: ScanPolicyMode,
    pub domain_scope: ScanPolicyMode,
    pub automatic: ScanPolicyMode,
    pub monitor: ScanPolicyMode,
}

impl Default for CdnScanPolicyConfig {
    fn default() -> Self {
        Self {
            manual: ScanPolicyMode::Full,
            domain_scope: ScanPolicyMode::WebPorts,
            automatic: ScanPolicyMode::WebPorts,
            monitor: ScanPolicyMode::WebPorts,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct MultiViewDnsConfig {
    pub enabled: bool,
    pub client_subnets: Vec<String>,
    pub max_active_tasks: u32,
    pub max_domains_per_task: u32,
}

impl Default for MultiViewDnsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            client_subnets: vec![
                "1.1.1.0/24".into(),
                "8.8.8.0/24".into(),
                "114.114.114.0/24".into(),
                "195.46.39.0/24".into(),
            ],
            max_active_tasks: 50,
            max_domains_per_task: 2_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CdnRuntimeSettings {
    pub feeds_enabled: bool,
    pub refresh_interval_hours: u32,
    pub auto_activate: bool,
    pub max_change_ratio: f64,
    pub scan_policy: CdnScanPolicyConfig,
    pub multi_view_dns: MultiViewDnsConfig,
}

impl Default for CdnRuntimeSettings {
    fn default() -> Self {
        Self {
            feeds_enabled: false,
            refresh_interval_hours: 24,
            auto_activate: true,
            max_change_ratio: 0.5,
            scan_policy: CdnScanPolicyConfig::default(),
            multi_view_dns: MultiViewDnsConfig::default(),
        }
    }
}

impl CdnRuntimeSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=720).contains(&self.refresh_interval_hours) {
            return Err("refresh_interval_hours 须在 1..=720 之间".into());
        }
        if !self.max_change_ratio.is_finite() || !(0.0..=1.0).contains(&self.max_change_ratio) {
            return Err("max_change_ratio 须在 0.0..=1.0 之间".into());
        }
        if self.multi_view_dns.client_subnets.len() > 8 {
            return Err("client_subnets 最多 8 个网段".into());
        }
        for subnet in &self.multi_view_dns.client_subnets {
            let parsed: ipnet::IpNet = subnet
                .parse()
                .map_err(|_| format!("client_subnets 含无效 CIDR: {subnet}"))?;
            match parsed {
                ipnet::IpNet::V4(v4) if v4.prefix_len() > 24 => {
                    return Err(format!("IPv4 子网掩码不应大于 /24: {subnet}"));
                }
                ipnet::IpNet::V6(v6) if v6.prefix_len() > 64 => {
                    return Err(format!("IPv6 子网掩码不应大于 /64: {subnet}"));
                }
                _ => {}
            }
        }
        if !(1..=200).contains(&self.multi_view_dns.max_active_tasks) {
            return Err("max_active_tasks 须在 1..=200 之间".into());
        }
        if !(1..=10_000).contains(&self.multi_view_dns.max_domains_per_task) {
            return Err("max_domains_per_task 须在 1..=10000 之间".into());
        }
        Ok(())
    }
}

pub(crate) async fn read(pool: &Pool) -> CdnRuntimeSettings {
    let Ok(client) = pool.get().await else {
        return CdnRuntimeSettings::default();
    };
    read_from(&client).await.unwrap_or_default()
}

pub(crate) async fn read_from(client: &impl GenericClient) -> Result<CdnRuntimeSettings, String> {
    let row = client
        .query_opt(
            "SELECT document FROM runtime_configuration WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await
        .map_err(|e| e.to_string())?;
    let Some(row) = row else {
        return Ok(CdnRuntimeSettings::default());
    };
    let doc: Value = row.get("document");
    let settings: CdnRuntimeSettings = serde_json::from_value(doc).map_err(|e| e.to_string())?;
    settings.validate()?;
    Ok(settings)
}

pub(crate) async fn save(
    client: &impl GenericClient,
    settings: &CdnRuntimeSettings,
    updated_by: i32,
) -> Result<i64, String> {
    settings.validate()?;
    let doc = serde_json::to_value(settings).map_err(|e| e.to_string())?;
    let row = client
        .query_one(
            "INSERT INTO runtime_configuration (namespace, document, revision, updated_by) \
             VALUES ($1, $2, 1, $3) \
             ON CONFLICT (namespace) DO UPDATE \
             SET document = EXCLUDED.document, revision = runtime_configuration.revision + 1, \
                 updated_by = EXCLUDED.updated_by, updated_at = NOW() \
             RETURNING revision",
            &[&NAMESPACE, &doc, &updated_by],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.get("revision"))
}

#[allow(dead_code)]
pub(crate) fn default_document() -> Value {
    json!(CdnRuntimeSettings::default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_validation_enforces_bounds() {
        let mut s = CdnRuntimeSettings::default();
        assert!(s.validate().is_ok());
        assert_eq!(s.scan_policy.manual, ScanPolicyMode::Full);
        assert_eq!(s.scan_policy.domain_scope, ScanPolicyMode::WebPorts);
        assert_eq!(s.scan_policy.automatic, ScanPolicyMode::WebPorts);

        s.refresh_interval_hours = 0;
        assert!(s.validate().is_err());
        s.refresh_interval_hours = 24;

        s.max_change_ratio = 1.5;
        assert!(s.validate().is_err());
        s.max_change_ratio = 0.5;

        s.multi_view_dns.client_subnets = vec!["1.1.1.1/32".into()];
        assert!(s.validate().is_err());
    }
}
