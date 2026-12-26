//! Policy, target construction, and tiered port selection for direct
//! domain-level probing (`domain_probe`, plan version 5).

use crate::cdn::policy::{CDN_WEB_PORTS, CLOUDFLARE_WEB_PORTS};
use crate::dns_follow_up::{DnsFollowUpConfig, safe_automatic_address};
use crate::scan_control::creation::expand_port_set;
use crate::scan_control::target::check_port;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::IpAddr;

pub const NAMESPACE: &str = "domain_probe";
pub const DOMAIN_PROBE_PLAN_VERSION: u16 = 5;
pub const DOMAIN_PROBE_PROFILE: &str = "domain_probe";

pub const DEFAULT_DOMAIN_PROBE_PORTS: &str = "80,443";
pub const DEFAULT_ALLOWED_PUBLIC_PORTS: &str =
    "80,443,8080,8443,8000,8888,9443,2052,2053,2082,2083,2086,2087,2095,2096,8880";

/// Protocols whose response or certificate depends on TLS SNI or HTTP Host.
/// Pure IP-layer services (SSH, MySQL, Redis, SMB, etc.) are intentionally
/// excluded so they stay exclusively in `current_endpoint_index` without
/// per-domain duplication.
pub const DOMAIN_SENSITIVE_SCHEMES: [&str; 15] = [
    "http", "https", "http3", "tls", "dot", "doh", "smtps", "imaps", "pop3s", "ftps", "mqtts",
    "ldaps", "amqps", "dtls", "quic",
];

pub fn is_domain_sensitive_scheme(scheme: &str) -> bool {
    let lower = scheme.trim().to_ascii_lowercase();
    DOMAIN_SENSITIVE_SCHEMES.contains(&lower.as_str())
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct DomainProbeConfig {
    pub enabled: bool,
    pub allow_private_ips: bool,
    pub excluded_cidrs: Vec<String>,
    pub default_ports: String,
    pub allowed_public_ports: String,
    pub max_ports_per_target: u16,
    pub max_targets_per_task: u16,
    pub max_ips_per_family: u8,
    pub max_fallback_ips: u8,
    pub use_svcb_ip_hints: bool,
    pub respect_cdn_port_policy: bool,
    pub auto_from_domain_scope: bool,
}

impl Default for DomainProbeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_private_ips: false,
            excluded_cidrs: Vec::new(),
            default_ports: DEFAULT_DOMAIN_PROBE_PORTS.to_owned(),
            allowed_public_ports: DEFAULT_ALLOWED_PUBLIC_PORTS.to_owned(),
            max_ports_per_target: 16,
            max_targets_per_task: 100,
            max_ips_per_family: 1,
            max_fallback_ips: 2,
            use_svcb_ip_hints: false,
            respect_cdn_port_policy: true,
            auto_from_domain_scope: false,
        }
    }
}

impl DomainProbeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.excluded_cidrs.len() > 256 {
            return Err("domain_probe.excluded_cidrs 最多允许 256 条规则".into());
        }
        for cidr in &self.excluded_cidrs {
            cidr.parse::<IpNet>()
                .map_err(|err| format!("无效的 domain_probe.excluded_cidrs {cidr}: {err}"))?;
        }
        if self.default_ports.trim().is_empty() || !check_port(self.default_ports.trim()) {
            return Err("domain_probe.default_ports 必须是有效的端口表达式".into());
        }
        if self.allowed_public_ports.trim().is_empty()
            || !check_port(self.allowed_public_ports.trim())
        {
            return Err("domain_probe.allowed_public_ports 必须是有效的端口表达式".into());
        }
        if self.max_ports_per_target == 0 || self.max_ports_per_target > 32 {
            return Err("domain_probe.max_ports_per_target 必须在 1 到 32 之间".into());
        }
        if self.max_targets_per_task == 0 || self.max_targets_per_task > 500 {
            return Err("domain_probe.max_targets_per_task 必须在 1 到 500 之间".into());
        }
        if self.max_ips_per_family == 0 || self.max_ips_per_family > 8 {
            return Err("domain_probe.max_ips_per_family 必须在 1 到 8 之间".into());
        }
        if self.max_fallback_ips > 8 {
            return Err("domain_probe.max_fallback_ips 不能超过 8".into());
        }
        Ok(())
    }

    pub fn allows_ip(&self, ip: IpAddr, dns_follow_up: &DnsFollowUpConfig) -> bool {
        if !safe_automatic_address(ip) {
            return false;
        }
        if !self.allow_private_ips
            && is_private_unicast(ip)
            && !(dns_follow_up.enabled && dns_follow_up.allows(ip))
        {
            return false;
        }
        if self.excluded_cidrs.iter().any(|cidr| {
            cidr.parse::<IpNet>()
                .is_ok_and(|network| network.contains(&ip))
        }) {
            return false;
        }
        if dns_follow_up.excluded_cidrs.iter().any(|cidr| {
            cidr.parse::<IpNet>()
                .is_ok_and(|network| network.contains(&ip))
        }) {
            return false;
        }
        true
    }

    /// Resolve the bounded port set to probe for one `(domain, ip)` pair.
    ///
    /// - Authorized non-CDN origin IPs keep the full candidate set (requested
    ///   ports + DNS HTTPS/SVCB/SRV ports + previously discovered open
    ///   Web/TLS ports on that IP), capped by `max_ports_per_target`.
    /// - Dedicated Cloudflare CDN edges intersect/clamp to `CLOUDFLARE_WEB_PORTS`
    ///   (untrusted DNS hint ports remain in `candidates` only and never widen `allowed`).
    /// - Other dedicated CDN edges clamp to `CDN_WEB_PORTS`.
    /// - Unauthorized public IPs clamp to `allowed_public_ports`.
    pub(crate) fn resolve_ports_for_ip(
        &self,
        ip: IpAddr,
        requested_ports: Option<&str>,
        dns_hint_ports: &[u16],
        known_open_ports: &[u16],
        dns_follow_up: &DnsFollowUpConfig,
        cdn_matcher: &crate::cdn::matcher::CdnMatcher,
    ) -> Vec<u16> {
        let mut candidates = BTreeSet::new();
        let base_expr = requested_ports
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(self.default_ports.as_str());
        if let Some(parsed) = expand_port_set(base_expr) {
            candidates.extend(parsed);
        }
        candidates.extend(dns_hint_ports.iter().copied().filter(|&p| p > 0));
        candidates.extend(known_open_ports.iter().copied().filter(|&p| p > 0));
        if candidates.is_empty() {
            candidates.extend([80, 443]);
        }

        let cdn_rule = cdn_matcher
            .match_ip(ip)
            .filter(|rule| rule.dedicated && !rule.self_operated && rule.kind.is_edge());
        let authorized_origin =
            dns_follow_up.enabled && dns_follow_up.allows(ip) && cdn_rule.is_none();

        let filtered: BTreeSet<u16> = if authorized_origin {
            candidates
        } else if self.respect_cdn_port_policy
            && let Some(rule) = cdn_rule
        {
            let policy_expr = if rule.provider == "cloudflare" {
                CLOUDFLARE_WEB_PORTS
            } else {
                CDN_WEB_PORTS
            };
            let allowed = expand_port_set(policy_expr).unwrap_or_default();
            let intersection: BTreeSet<u16> = candidates.intersection(&allowed).copied().collect();
            if intersection.is_empty() {
                BTreeSet::from([80, 443])
            } else {
                intersection
            }
        } else {
            let allowed = expand_port_set(&self.allowed_public_ports).unwrap_or_default();
            let intersection: BTreeSet<u16> = candidates.intersection(&allowed).copied().collect();
            if intersection.is_empty() {
                BTreeSet::from([80, 443])
            } else {
                intersection
            }
        };

        // Prioritize 443 and 80 first if truncation occurs.
        let limit = usize::from(self.max_ports_per_target.clamp(1, 32));
        let mut prioritized = Vec::with_capacity(filtered.len().min(limit));
        for preferred in [443u16, 80u16, 8443u16, 8080u16] {
            if filtered.contains(&preferred) && prioritized.len() < limit {
                prioritized.push(preferred);
            }
        }
        for port in filtered {
            if prioritized.len() >= limit {
                break;
            }
            if !prioritized.contains(&port) {
                prioritized.push(port);
            }
        }
        prioritized.sort_unstable();
        prioritized
    }
}

pub(crate) fn is_private_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (a == 100 && (64..=127).contains(&b)) // CGNAT RFC 6598
        }
        IpAddr::V6(v6) => {
            let bytes = v6.octets();
            // fc00::/7 Unique Local Addresses
            (bytes[0] & 0xfe) == 0xfc
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct DomainProbeTarget {
    pub domain: String,
    pub ip: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_ips: Vec<String>,
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub schemes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cname_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

pub fn build_domain_probe_plan(
    targets: &[DomainProbeTarget],
    web_content_enabled: Option<bool>,
) -> Value {
    let mut plan = json!({
        "version": DOMAIN_PROBE_PLAN_VERSION,
        "profile": DOMAIN_PROBE_PROFILE,
        "stages": [{"type": "domain_probe", "required": true}],
        "domain_probe_targets": targets,
    });
    if let Some(enabled) = web_content_enabled {
        plan["web_content"] = json!({"enabled": enabled});
    }
    plan
}

/// Checks whether a TLS certificate SAN/CN list matches the target domain
/// (supporting standard single-label wildcard certificates `*.example.com`).
pub fn tls_names_match_domain(domain: &str, tls_names: &[String]) -> bool {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return false;
    }
    tls_names.iter().any(|pattern| {
        let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern == domain {
            return true;
        }
        if let Some(suffix) = pattern.strip_prefix("*.") {
            // RFC 6125: wildcard matches exactly one leftmost label.
            if let Some((left, rest)) = domain.split_once('.') {
                return !left.is_empty() && !left.contains('.') && rest == suffix;
            }
        }
        false
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_blocks_private_and_unsafe_ips_but_allows_public_and_cdn() {
        let cfg = DomainProbeConfig::default();
        assert!(cfg.validate().is_ok());
        let follow_up = DnsFollowUpConfig::default();
        assert!(cfg.allows_ip("104.16.132.229".parse().unwrap(), &follow_up));
        assert!(cfg.allows_ip("203.0.113.10".parse().unwrap(), &follow_up));
        assert!(!cfg.allows_ip("127.0.0.1".parse().unwrap(), &follow_up));
        assert!(!cfg.allows_ip("169.254.169.254".parse().unwrap(), &follow_up));
        assert!(!cfg.allows_ip("10.0.0.5".parse().unwrap(), &follow_up));
        assert!(!cfg.allows_ip("192.168.1.10".parse().unwrap(), &follow_up));
        assert!(!cfg.allows_ip("fc00::1".parse().unwrap(), &follow_up));
    }

    #[test]
    fn tiered_port_policy_differentiates_authorized_origin_and_cloudflare_cdn() {
        let cfg = DomainProbeConfig::default();
        let matcher = crate::cdn::matcher::CdnMatcher::builtin();
        let follow_up = DnsFollowUpConfig {
            enabled: true,
            authorized_cidrs: vec!["203.0.113.0/24".into()],
            ..Default::default()
        };
        // Authorized origin keeps nonstandard port 9443 + known open 8883.
        let origin_ports = cfg.resolve_ports_for_ip(
            "203.0.113.10".parse().unwrap(),
            Some("80,443,9443"),
            &[853],
            &[8883],
            &follow_up,
            &matcher,
        );
        assert_eq!(origin_ports, vec![80, 443, 853, 8883, 9443]);

        // Cloudflare edge clamps to CLOUDFLARE_WEB_PORTS; allowlisted DNS hints
        // like 8443 pass, while untrusted hints like 22/3306/9200 are blocked.
        let cf_ports = cfg.resolve_ports_for_ip(
            "104.16.132.229".parse().unwrap(),
            Some("80,443,2053,3306,9999"),
            &[8443, 22, 3306, 9200],
            &[22],
            &follow_up,
            &matcher,
        );
        assert_eq!(cf_ports, vec![80, 443, 2053, 8443]);

        // Empty intersection on CDN falls back strictly to [80, 443] without untrusted DNS hints.
        let cf_fallback = cfg.resolve_ports_for_ip(
            "104.16.132.229".parse().unwrap(),
            Some("9999"),
            &[22, 3306, 9200],
            &[],
            &follow_up,
            &matcher,
        );
        assert_eq!(cf_fallback, vec![80, 443]);

        // Unauthorized public IP clamps to allowed_public_ports and blocks untrusted DNS hints.
        let public_ports = cfg.resolve_ports_for_ip(
            "198.51.100.10".parse().unwrap(),
            Some("80,443,9999"),
            &[8080, 22, 3306, 9200],
            &[3306],
            &follow_up,
            &matcher,
        );
        assert_eq!(public_ports, vec![80, 443, 8080]);
    }

    #[test]
    fn disabled_dns_follow_up_does_not_bypass_private_ip_block() {
        let cfg = DomainProbeConfig {
            allow_private_ips: false,
            ..Default::default()
        };
        let mut follow_up = DnsFollowUpConfig {
            enabled: false,
            authorized_cidrs: vec!["10.0.0.0/8".into()],
            ..Default::default()
        };
        assert!(!cfg.allows_ip("10.0.0.5".parse().unwrap(), &follow_up));

        follow_up.enabled = true;
        assert!(cfg.allows_ip("10.0.0.5".parse().unwrap(), &follow_up));
    }

    #[test]
    fn wildcard_san_matching_follows_single_label_rule() {
        let names = vec!["*.example.com".into(), "api.other.test".into()];
        assert!(tls_names_match_domain("app.example.com", &names));
        assert!(tls_names_match_domain("API.Other.Test.", &names));
        assert!(!tls_names_match_domain("a.b.example.com", &names));
        assert!(!tls_names_match_domain("example.com", &names));
    }
}
