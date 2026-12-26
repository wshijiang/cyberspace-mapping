//! Authoritative scan-profile registry.
//!
//! Single source of truth for which scan profiles exist, which ones users may
//! create, which may serve as the system-wide default, and how retired
//! compatibility values are normalized at API boundaries. Plan shapes stay in
//! [`super::creation::build_scan_plan`]; the database CHECK constraint keeps
//! every historical value readable.
//!
//! Canonical, user-facing set:
//! - IP/CIDR tasks: `port_only`, `service_inventory`, `vulnerability_scan`, `full_scan`
//! - Domain tasks: `dns_records` parent + server-generated IP follow-up children
//! - UDP tasks: `udp_inventory`
//! - Custom scan presets stored in scan settings (`custom:<id>`)
//!
//! Retired values (accepted at boundaries, normalized before persistence):
//! - `legacy` -> `port_only` (best-effort service detection is no longer a mode)
//! - `dns_ports` / `dns_full` -> `dns_records` parent + `port_only` follow-up
//! - `udp_passive` -> rejected outright (passive engine removed)

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

/// IP/CIDR execution profiles. `legacy` stays listed so historical tasks keep
/// validating in display and dispatch code, but it is not defaultable and new
/// tasks are normalized away from it via [`ip_profile_alias`].
pub const IP_PROFILES: [&str; 5] = [
    "legacy",
    "port_only",
    "service_inventory",
    "vulnerability_scan",
    "full_scan",
];

/// Profiles an operator may select as the system-wide default for new tasks.
pub const DEFAULTABLE_IP_PROFILES: [&str; 4] = [
    "full_scan",
    "vulnerability_scan",
    "port_only",
    "service_inventory",
];

/// The only DNS parent profile; retired `dns_ports`/`dns_full` map onto it.
pub const DNS_PARENT_PROFILE: &str = "dns_records";

/// Active UDP profile. The retired `udp_passive` mode was removed entirely.
pub const UDP_PROFILES: [&str; 1] = ["udp_inventory"];

/// Fallback used when no valid default profile is configured.
pub const FALLBACK_DEFAULT_PROFILE: &str = "port_only";

/// Prefix used when `defaultScanProfile` or a task creation request references
/// a custom scan mode saved in Scan Settings.
pub const CUSTOM_PROFILE_PREFIX: &str = "custom:";

/// Maximum number of saved custom scan modes.
pub const MAX_CUSTOM_SCAN_PROFILES: usize = 32;

fn default_true() -> bool {
    true
}

/// User-defined custom scan mode saved in Scan Settings.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomScanProfile {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub base_profile: String,
    pub protocol_type: String,
    #[serde(default)]
    pub tcp_services: Vec<String>,
    #[serde(default)]
    pub udp_services: Vec<String>,
    #[serde(default)]
    pub ports: String,
    #[serde(default)]
    pub udp_ports: String,
    #[serde(default = "default_true")]
    pub skip_open_tcp: bool,
    #[serde(default = "default_true")]
    pub web_content_enabled: bool,
}

impl CustomScanProfile {
    /// Executable scan profile sent to scanners when this custom mode is used.
    pub fn effective_profile(&self) -> &str {
        if self.protocol_type == "udp" {
            "udp_inventory"
        } else {
            self.base_profile.as_str()
        }
    }

    /// Fallback IP profile for callers that strictly require a defaultable IP
    /// profile (e.g., automatic IP target generation).
    pub fn ip_default_profile(&self) -> &str {
        if is_defaultable_profile(&self.base_profile) {
            self.base_profile.as_str()
        } else {
            FALLBACK_DEFAULT_PROFILE
        }
    }
}

/// Extracts `<id>` from a `"custom:<id>"` profile reference.
pub fn parse_custom_profile_ref(value: &str) -> Option<&str> {
    value
        .trim()
        .strip_prefix(CUSTOM_PROFILE_PREFIX)
        .filter(|id| is_valid_custom_id(id))
}

fn is_valid_custom_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn dedup_preserve_order(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let normalized = item.trim().to_ascii_lowercase();
        if !normalized.is_empty() && seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

/// Validates and normalizes a list of custom scan profiles for persistence.
pub fn validate_custom_scan_profiles(
    profiles: &[CustomScanProfile],
) -> Result<Vec<CustomScanProfile>, String> {
    use super::creation::{TCP_PROBES, UDP_INVENTORY_SERVICES};
    use super::target::check_port;

    if profiles.len() > MAX_CUSTOM_SCAN_PROFILES {
        return Err(format!(
            "自定义扫描模式最多支持 {MAX_CUSTOM_SCAN_PROFILES} 个"
        ));
    }

    let mut seen_ids = HashSet::new();
    let mut seen_names = HashSet::new();
    let mut normalized = Vec::with_capacity(profiles.len());

    for raw in profiles {
        let name = raw.name.trim();
        if name.is_empty() || name.chars().count() > 64 {
            return Err("自定义模式名称长度须为 1 至 64 个字符".into());
        }
        if !seen_names.insert(name.to_lowercase()) {
            return Err(format!("自定义模式名称重复：{name}"));
        }

        let description = raw.description.trim();
        if description.chars().count() > 256 {
            return Err(format!("自定义模式「{name}」说明不能超过 256 个字符"));
        }

        let id = if raw.id.trim().is_empty() {
            format!("custom-{}", Uuid::now_v7().simple())
        } else {
            raw.id.trim().to_ascii_lowercase()
        };
        if !is_valid_custom_id(&id) {
            return Err(format!("自定义模式「{name}」标识无效"));
        }
        if !seen_ids.insert(id.clone()) {
            return Err(format!("自定义模式标识重复：{id}"));
        }

        let base_profile = raw.base_profile.trim().to_ascii_lowercase();
        if !is_defaultable_profile(&base_profile) {
            return Err(format!("自定义模式「{name}」的基础模式不受支持"));
        }

        let protocol_type = raw.protocol_type.trim().to_ascii_lowercase();
        if !matches!(protocol_type.as_str(), "tcp" | "udp" | "both") {
            return Err(format!(
                "自定义模式「{name}」的协议类型必须为 tcp、udp 或 both"
            ));
        }

        if protocol_type == "udp" && base_profile != "service_inventory" {
            return Err(format!(
                "自定义模式「{name}」选择仅 UDP 时，基础模式须为服务识别"
            ));
        }
        if protocol_type == "both"
            && !matches!(base_profile.as_str(), "service_inventory" | "full_scan")
        {
            return Err(format!(
                "自定义模式「{name}」同时选择 TCP 和 UDP 时，基础模式须为服务识别或全部"
            ));
        }

        let tcp_services = if protocol_type == "udp"
            || !matches!(base_profile.as_str(), "service_inventory" | "full_scan")
        {
            Vec::new()
        } else {
            let deduped = dedup_preserve_order(&raw.tcp_services);
            if deduped.iter().any(|s| !TCP_PROBES.contains(&s.as_str())) {
                return Err(format!("自定义模式「{name}」包含不受支持的 TCP 服务类型"));
            }
            if deduped.len() == TCP_PROBES.len() {
                Vec::new()
            } else {
                deduped
            }
        };

        let udp_services = if protocol_type == "tcp" {
            Vec::new()
        } else {
            let deduped = dedup_preserve_order(&raw.udp_services);
            if deduped.is_empty() {
                return Err(format!(
                    "自定义模式「{name}」启用 UDP 时至少需要选择一种 UDP 服务"
                ));
            }
            if deduped
                .iter()
                .any(|s| !UDP_INVENTORY_SERVICES.contains(&s.as_str()))
            {
                return Err(format!("自定义模式「{name}」包含不受支持的 UDP 服务类型"));
            }
            deduped
        };

        let ports = raw.ports.trim().replace(' ', "");
        if !ports.is_empty() && !check_port(&ports) {
            return Err(format!("自定义模式「{name}」的端口表达式无效"));
        }
        let udp_ports = if protocol_type == "both" {
            let cleaned = raw.udp_ports.trim().replace(' ', "");
            if !cleaned.is_empty() && !check_port(&cleaned) {
                return Err(format!("自定义模式「{name}」的独立 UDP 端口表达式无效"));
            }
            cleaned
        } else {
            String::new()
        };

        normalized.push(CustomScanProfile {
            id,
            name: name.to_owned(),
            description: description.to_owned(),
            base_profile,
            protocol_type,
            tcp_services,
            udp_services,
            ports,
            udp_ports,
            skip_open_tcp: raw.skip_open_tcp,
            web_content_enabled: raw.web_content_enabled,
        });
    }

    Ok(normalized)
}

/// Profiles valid for IP/CIDR tasks and historical default settings. DNS
/// profiles require the dedicated domain-task endpoint and must never be
/// inherited by an IP task.
pub fn is_ip_scan_profile(profile: &str) -> bool {
    IP_PROFILES.contains(&profile)
}

/// Profiles selectable as the system-wide default for new tasks.
pub fn is_defaultable_profile(profile: &str) -> bool {
    DEFAULTABLE_IP_PROFILES.contains(&profile)
}

/// Canonical replacement for a retired IP-side profile, if any.
pub fn ip_profile_alias(profile: &str) -> Option<&'static str> {
    match profile {
        "legacy" => Some("port_only"),
        _ => None,
    }
}

/// Canonical replacement for a retired in-scanner DNS profile: the unified
/// `dns_records` parent task plus a `port_only` IP follow-up child.
pub fn dns_profile_alias(profile: &str) -> Option<(&'static str, &'static str)> {
    match profile {
        "dns_ports" | "dns_full" => Some((DNS_PARENT_PROFILE, "port_only")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_sets_are_disjoint_from_retired_values() {
        for profile in DEFAULTABLE_IP_PROFILES {
            assert!(is_ip_scan_profile(profile));
            assert!(ip_profile_alias(profile).is_none());
        }
        assert!(is_defaultable_profile("full_scan"));
        assert!(is_defaultable_profile("vulnerability_scan"));
        assert!(is_defaultable_profile("port_only"));
        assert!(is_defaultable_profile("service_inventory"));
        assert!(is_ip_scan_profile("legacy"));
        assert!(!is_defaultable_profile("legacy"));
        assert_eq!(ip_profile_alias("legacy"), Some("port_only"));
        assert!(!is_defaultable_profile("udp_inventory"));
        assert!(is_defaultable_profile(FALLBACK_DEFAULT_PROFILE));
    }

    #[test]
    fn retired_dns_profiles_map_to_unified_parent_and_follow_up() {
        for profile in ["dns_ports", "dns_full"] {
            assert_eq!(
                dns_profile_alias(profile),
                Some((DNS_PARENT_PROFILE, "port_only"))
            );
        }
        assert_eq!(dns_profile_alias(DNS_PARENT_PROFILE), None);
        assert_eq!(dns_profile_alias("port_only"), None);
    }

    #[test]
    fn validates_custom_profiles_for_tcp_udp_and_both() {
        let valid = vec![
            CustomScanProfile {
                id: "web-fast".into(),
                name: "Web 资产快扫".into(),
                description: "HTTP/HTTPS + HTTP/3".into(),
                base_profile: "service_inventory".into(),
                protocol_type: "both".into(),
                tcp_services: vec!["http".into(), "https".into(), "http".into()],
                udp_services: vec!["http3".into(), "quic".into()],
                ports: "80,443,8080".into(),
                udp_ports: "443".into(),
                skip_open_tcp: false,
                web_content_enabled: true,
            },
            CustomScanProfile {
                id: String::new(),
                name: "UDP 专项".into(),
                description: String::new(),
                base_profile: "service_inventory".into(),
                protocol_type: "udp".into(),
                tcp_services: vec!["ssh".into()],
                udp_services: vec!["dns_udp".into(), "sip".into()],
                ports: "53,5060".into(),
                udp_ports: String::new(),
                skip_open_tcp: true,
                web_content_enabled: false,
            },
            CustomScanProfile {
                id: "full-mixed".into(),
                name: "全量混合".into(),
                description: String::new(),
                base_profile: "full_scan".into(),
                protocol_type: "both".into(),
                tcp_services: vec![],
                udp_services: vec!["dns_udp".into()],
                ports: String::new(),
                udp_ports: "53".into(),
                skip_open_tcp: true,
                web_content_enabled: true,
            },
        ];
        let normalized = validate_custom_scan_profiles(&valid).expect("valid custom profiles");
        assert_eq!(normalized.len(), 3);
        assert_eq!(normalized[0].tcp_services, vec!["http", "https"]);
        assert!(normalized[1].id.starts_with("custom-"));
        assert!(normalized[1].tcp_services.is_empty());
        assert_eq!(normalized[1].effective_profile(), "udp_inventory");
        assert_eq!(normalized[2].effective_profile(), "full_scan");

        // Reject UDP without udp_services or invalid base_profile combination.
        let mut bad = valid[1].clone();
        bad.udp_services.clear();
        assert!(validate_custom_scan_profiles(&[bad]).is_err());

        let mut bad_base = valid[0].clone();
        bad_base.base_profile = "port_only".into();
        assert!(validate_custom_scan_profiles(&[bad_base]).is_err());

        assert_eq!(
            parse_custom_profile_ref("custom:web-fast"),
            Some("web-fast")
        );
        assert_eq!(parse_custom_profile_ref("port_only"), None);
    }

    #[test]
    fn vulnerability_scan_custom_profile_clears_tcp_services() {
        let profile = CustomScanProfile {
            id: "vuln-tcp".into(),
            name: "漏洞扫描模板".into(),
            description: String::new(),
            base_profile: "vulnerability_scan".into(),
            protocol_type: "tcp".into(),
            tcp_services: vec!["http".into(), "https".into()],
            udp_services: vec![],
            ports: "80,443".into(),
            udp_ports: String::new(),
            skip_open_tcp: true,
            web_content_enabled: true,
        };
        let normalized = validate_custom_scan_profiles(&[profile]).expect("valid vuln profile");
        assert!(normalized[0].tcp_services.is_empty());
        assert_eq!(normalized[0].effective_profile(), "vulnerability_scan");
    }
}
