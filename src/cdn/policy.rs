//! Scan scheduling policies and CIDR subtraction helpers for CDN edge IPs.
use super::matcher::CdnMatcher;
use super::settings::ScanPolicyMode;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::Serialize;
use std::net::IpAddr;

pub(crate) const CDN_WEB_PORTS: &str = "80,443,8080,8443";
pub(crate) const CLOUDFLARE_WEB_PORTS: &str =
    "80,443,2052,2053,2082,2083,2086,2087,2095,2096,8080,8443,8880";

#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct PolicyDecision {
    pub normal_ips: Vec<IpAddr>,
    pub web_port_ips: Vec<IpAddr>,
    pub cloudflare_ips: Vec<IpAddr>,
    pub skipped_count: usize,
    pub downgraded_count: usize,
}

impl PolicyDecision {
    pub(crate) fn applied_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "downgraded": self.downgraded_count,
            "skipped": self.skipped_count,
        })
    }
}

/// Classify a list of IP addresses under the configured CDN `ScanPolicyMode`.
pub(crate) fn apply_ip_policy(
    ips: &[IpAddr],
    mode: ScanPolicyMode,
    matcher: &CdnMatcher,
) -> PolicyDecision {
    let mut decision = PolicyDecision::default();
    if mode == ScanPolicyMode::Full {
        decision.normal_ips.extend_from_slice(ips);
        return decision;
    }
    for &ip in ips {
        let Some(rule) = matcher.match_ip(ip) else {
            decision.normal_ips.push(ip);
            continue;
        };
        if !rule.kind.is_edge() || rule.self_operated || !rule.dedicated {
            decision.normal_ips.push(ip);
            continue;
        }
        match mode {
            ScanPolicyMode::Full => decision.normal_ips.push(ip),
            ScanPolicyMode::Skip => {
                decision.skipped_count += 1;
            }
            ScanPolicyMode::WebPorts => {
                decision.downgraded_count += 1;
                if rule.provider == "cloudflare" {
                    decision.cloudflare_ips.push(ip);
                } else {
                    decision.web_port_ips.push(ip);
                }
            }
        }
    }
    decision
}

/// Check if a candidate scan target CIDR is wholly inside or overlaps a dedicated CDN range.
/// Returns `Some("cloudflare")` or `Some(provider)` when matched.
pub(crate) fn matching_dedicated_cdn_provider(net: IpNet, matcher: &CdnMatcher) -> Option<&str> {
    let net = net.trunc();
    if let Some(rule) = matcher.match_ip(net.network())
        && rule.dedicated
        && !rule.self_operated
        && rule.kind.is_edge()
    {
        return Some(rule.provider.as_str());
    }
    if let Some(rule) = matcher.match_ip(net.broadcast())
        && rule.dedicated
        && !rule.self_operated
        && rule.kind.is_edge()
    {
        return Some(rule.provider.as_str());
    }
    None
}

/// Subtract all dedicated non-self-operated CDN CIDRs from `net`.
/// Returns `(remaining_non_cdn_nets, removed_cdn_nets)`.
#[allow(dead_code)]
pub(crate) fn subtract_dedicated_cidrs(
    net: IpNet,
    matcher: &CdnMatcher,
) -> (Vec<IpNet>, Vec<IpNet>) {
    match net.trunc() {
        IpNet::V4(v4) => {
            let mut remaining = vec![v4];
            let mut removed = Vec::new();
            for &cdn in matcher.dedicated_cidrs_v4() {
                let mut next = Vec::new();
                for r in remaining {
                    if let Some(overlap) = intersect_v4(r, cdn) {
                        removed.push(IpNet::V4(overlap));
                        next.extend(subtract_v4(r, overlap));
                    } else {
                        next.push(r);
                    }
                }
                remaining = next;
                if remaining.is_empty() {
                    break;
                }
            }
            (
                Ipv4Net::aggregate(&remaining)
                    .into_iter()
                    .map(IpNet::V4)
                    .collect(),
                removed,
            )
        }
        IpNet::V6(v6) => {
            let mut remaining = vec![v6];
            let mut removed = Vec::new();
            for &cdn in matcher.dedicated_cidrs_v6() {
                let mut next = Vec::new();
                for r in remaining {
                    if let Some(overlap) = intersect_v6(r, cdn) {
                        removed.push(IpNet::V6(overlap));
                        next.extend(subtract_v6(r, overlap));
                    } else {
                        next.push(r);
                    }
                }
                remaining = next;
                if remaining.is_empty() {
                    break;
                }
            }
            (
                Ipv6Net::aggregate(&remaining)
                    .into_iter()
                    .map(IpNet::V6)
                    .collect(),
                removed,
            )
        }
    }
}

fn intersect_v4(a: Ipv4Net, b: Ipv4Net) -> Option<Ipv4Net> {
    if a.contains(&b.network()) {
        Some(b)
    } else if b.contains(&a.network()) {
        Some(a)
    } else {
        None
    }
}

fn intersect_v6(a: Ipv6Net, b: Ipv6Net) -> Option<Ipv6Net> {
    if a.contains(&b.network()) {
        Some(b)
    } else if b.contains(&a.network()) {
        Some(a)
    } else {
        None
    }
}

fn subtract_v4(outer: Ipv4Net, inner: Ipv4Net) -> Vec<Ipv4Net> {
    if outer == inner {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = outer;
    while cur != inner && cur.prefix_len() < 32 {
        let mut halves = cur.subnets(cur.prefix_len() + 1).expect("prefix < 32");
        let left = halves.next().expect("left");
        let right = halves.next().expect("right");
        if left.contains(&inner.network()) {
            out.push(right);
            cur = left;
        } else {
            out.push(left);
            cur = right;
        }
    }
    out
}

fn subtract_v6(outer: Ipv6Net, inner: Ipv6Net) -> Vec<Ipv6Net> {
    if outer == inner {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cur = outer;
    while cur != inner && cur.prefix_len() < 128 {
        let mut halves = cur.subnets(cur.prefix_len() + 1).expect("prefix < 128");
        let left = halves.next().expect("left");
        let right = halves.next().expect("right");
        if left.contains(&inner.network()) {
            out.push(right);
            cur = left;
        } else {
            out.push(left);
            cur = right;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_policy_modes_classify_cloudflare_and_origin() {
        let matcher = CdnMatcher::builtin();
        let cf: IpAddr = "104.16.132.229".parse().unwrap();
        let fastly: IpAddr = "151.101.1.69".parse().unwrap();
        let origin: IpAddr = "203.0.113.10".parse().unwrap();

        let full = apply_ip_policy(&[cf, fastly, origin], ScanPolicyMode::Full, &matcher);
        assert_eq!(full.normal_ips.len(), 3);
        assert_eq!(full.downgraded_count, 0);

        let web = apply_ip_policy(&[cf, fastly, origin], ScanPolicyMode::WebPorts, &matcher);
        assert_eq!(web.normal_ips, vec![origin]);
        assert_eq!(web.cloudflare_ips, vec![cf]);
        assert_eq!(web.web_port_ips, vec![fastly]);
        assert_eq!(web.downgraded_count, 2);

        let skip = apply_ip_policy(&[cf, fastly, origin], ScanPolicyMode::Skip, &matcher);
        assert_eq!(skip.normal_ips, vec![origin]);
        assert_eq!(skip.skipped_count, 2);
    }

    #[test]
    fn subtract_dedicated_cidrs_splits_v4_and_v6() {
        let matcher = CdnMatcher::builtin();
        let net: IpNet = "104.16.0.0/12".parse().unwrap();
        let (rem, removed) = subtract_dedicated_cidrs(net, &matcher);
        assert!(!removed.is_empty());
        let probe: IpAddr = "104.16.0.1".parse().unwrap();
        assert!(rem.iter().all(|n| !n.contains(&probe)));
        assert!(removed.iter().any(|n| n.contains(&probe)));

        let v6: IpNet = "2606:4700::/32".parse().unwrap();
        let (rem_v6, removed_v6) = subtract_dedicated_cidrs(v6, &matcher);
        assert!(rem_v6.is_empty());
        assert_eq!(removed_v6, vec![v6]);
    }
}
