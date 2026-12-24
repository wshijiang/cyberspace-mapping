use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub(crate) const MAX_MATCH_VALUES: usize = 512;
const MAX_VALUE_LEN: usize = 256;
const CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum MatchKind {
    IpCidr,
    AsnRange,
    DomainSuffix,
}

impl MatchKind {
    pub(crate) fn as_str(&self) -> &'static str {
        match self {
            Self::IpCidr => "ip_cidr",
            Self::AsnRange => "asn_range",
            Self::DomainSuffix => "domain_suffix",
        }
    }

    pub(crate) fn parse(raw: &str) -> Result<Self, &'static str> {
        match raw.trim() {
            "ip_cidr" => Ok(Self::IpCidr),
            "asn_range" => Ok(Self::AsnRange),
            "domain_suffix" => Ok(Self::DomainSuffix),
            _ => Err("匹配类型只支持 ip_cidr、asn_range、domain_suffix"),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct RuleOptions {
    #[serde(default)]
    pub skip_cdn: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct RuleSpec {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_kind: MatchKind,
    pub match_values: Vec<String>,
    pub options: RuleOptions,
    pub tag_id: i64,
    pub tag_name: String,
    pub tag_kind: String,
    pub ttl_months: i32,
}

#[derive(Clone, Debug)]
pub(crate) struct AutoTagTarget {
    pub ip: IpAddr,
    pub asn: Option<u32>,
    pub domains: Vec<String>,
    pub is_cdn: bool,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct MatchedAssignment {
    pub rule_id: i64,
    pub rule_name: String,
    pub match_kind: String,
    pub tag_id: i64,
    pub tag_name: String,
    pub tag_kind: String,
    pub ttl_months: i32,
}

#[derive(Clone, Debug)]
struct CompiledRuleMeta {
    id: i64,
    name: String,
    priority: i32,
    match_kind: MatchKind,
    skip_cdn: bool,
    tag_id: i64,
    tag_name: String,
    tag_kind: String,
    ttl_months: i32,
}

#[derive(Clone, Debug)]
struct AsnInterval {
    start: u32,
    end: u32,
    rule_idx: usize,
}

#[derive(Clone, Debug, Default)]
struct DomainTrieNode {
    children: HashMap<String, DomainTrieNode>,
    /// Matches exactly one arbitrary DNS label (`*`), e.g. `.gov.*` matches `gov.cn`
    /// and `www.gov.uk`, but NEVER `gov.example.cn`.
    wildcard_child: Option<Box<DomainTrieNode>>,
    /// Matches exactly one 2-letter ASCII alphabetic DNS label (`??`), e.g. `.gov.??`
    /// matches ccTLDs like `gov.cn` / `gov.uk`, but NOT `gov.com` or `gov.example.cn`.
    cc_tld_child: Option<Box<DomainTrieNode>>,
    rule_indices: Vec<usize>,
}

impl DomainTrieNode {
    fn insert_reversed(&mut self, suffix: &str, rule_idx: usize) {
        let mut node = self;
        for label in suffix.rsplit('.') {
            node = match label {
                "*" => node
                    .wildcard_child
                    .get_or_insert_with(|| Box::new(DomainTrieNode::default())),
                "??" => node
                    .cc_tld_child
                    .get_or_insert_with(|| Box::new(DomainTrieNode::default())),
                exact => node.children.entry(exact.to_owned()).or_default(),
            };
        }
        node.rule_indices.push(rule_idx);
    }

    fn collect_matches(
        &self,
        mut labels_rev: std::str::RSplit<'_, char>,
        rules: &[CompiledRuleMeta],
        is_cdn: bool,
        hits: &mut Vec<usize>,
    ) {
        let Some(label) = labels_rev.next() else {
            return;
        };
        if let Some(child) = self.children.get(label) {
            child.emit_and_recurse(labels_rev.clone(), rules, is_cdn, hits);
        }
        if let Some(child) = self.wildcard_child.as_deref() {
            child.emit_and_recurse(labels_rev.clone(), rules, is_cdn, hits);
        }
        if let Some(child) = self.cc_tld_child.as_deref()
            && label.len() == 2
            && label.bytes().all(|b| b.is_ascii_lowercase())
        {
            child.emit_and_recurse(labels_rev, rules, is_cdn, hits);
        }
    }

    fn emit_and_recurse(
        &self,
        rest: std::str::RSplit<'_, char>,
        rules: &[CompiledRuleMeta],
        is_cdn: bool,
        hits: &mut Vec<usize>,
    ) {
        if !self.rule_indices.is_empty() {
            for &rule_idx in &self.rule_indices {
                if !(is_cdn && rules[rule_idx].skip_cdn) {
                    hits.push(rule_idx);
                }
            }
        }
        self.collect_matches(rest, rules, is_cdn, hits);
    }
}

/// Immutable, pre-compiled in-memory matcher for auto-tagging rules.
///
/// Lookup complexity:
/// - IPv4 / IPv6 CIDR & ranges: O(distinct_prefix_lens) hash lookups, zero allocations.
/// - Single ASN: O(1) hash lookup; ASN ranges: O(log R + K) binary search with prefix_max_end pruning.
/// - Domain suffixes: O(dns_labels) reversed-label Trie walk, zero allocations.
#[derive(Clone, Debug, Default)]
pub(crate) struct CompiledPolicy {
    rules: Vec<CompiledRuleMeta>,
    v4_prefix_lens: Vec<u8>,
    v4_cidrs: HashMap<(u8, u32), Vec<usize>>,
    v6_prefix_lens: Vec<u8>,
    v6_cidrs: HashMap<(u8, u128), Vec<usize>>,
    asn_exact: HashMap<u32, Vec<usize>>,
    asn_ranges: Vec<AsnInterval>,
    asn_prefix_max_end: Vec<u32>,
    domain_trie: DomainTrieNode,
    has_domain_rules: bool,
}

impl CompiledPolicy {
    pub(crate) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(crate) fn compile(specs: &[RuleSpec]) -> Self {
        let mut policy = Self::default();
        let mut v4_lens = BTreeSet::new();
        let mut v6_lens = BTreeSet::new();

        for spec in specs.iter().filter(|rule| rule.enabled) {
            let rule_idx = policy.rules.len();
            policy.rules.push(CompiledRuleMeta {
                id: spec.id,
                name: spec.name.clone(),
                priority: spec.priority,
                match_kind: spec.match_kind.clone(),
                skip_cdn: spec.options.skip_cdn,
                tag_id: spec.tag_id,
                tag_name: spec.tag_name.clone(),
                tag_kind: spec.tag_kind.clone(),
                ttl_months: spec.ttl_months,
            });

            match spec.match_kind {
                MatchKind::IpCidr => {
                    for raw in &spec.match_values {
                        match parse_ip_range(raw) {
                            Ok(ParsedIpRange::V4(start, end)) => {
                                for (prefix, net) in decompose_v4_range(start, end) {
                                    v4_lens.insert(prefix);
                                    policy
                                        .v4_cidrs
                                        .entry((prefix, net))
                                        .or_default()
                                        .push(rule_idx);
                                }
                            }
                            Ok(ParsedIpRange::V6(start, end)) => {
                                for (prefix, net) in decompose_v6_range(start, end) {
                                    v6_lens.insert(prefix);
                                    policy
                                        .v6_cidrs
                                        .entry((prefix, net))
                                        .or_default()
                                        .push(rule_idx);
                                }
                            }
                            Err(_) => continue,
                        }
                    }
                }
                MatchKind::AsnRange => {
                    for raw in &spec.match_values {
                        if let Ok((start, end)) = parse_asn_range(raw) {
                            if start == end {
                                policy.asn_exact.entry(start).or_default().push(rule_idx);
                            } else {
                                policy.asn_ranges.push(AsnInterval {
                                    start,
                                    end,
                                    rule_idx,
                                });
                            }
                        }
                    }
                }
                MatchKind::DomainSuffix => {
                    for raw in &spec.match_values {
                        if let Ok(suffix) = normalize_domain_suffix(raw) {
                            policy.domain_trie.insert_reversed(&suffix, rule_idx);
                            policy.has_domain_rules = true;
                        }
                    }
                }
            }
        }

        policy.v4_prefix_lens = v4_lens.into_iter().collect();
        policy.v6_prefix_lens = v6_lens.into_iter().collect();

        policy
            .asn_ranges
            .sort_unstable_by(|a, b| a.start.cmp(&b.start).then_with(|| a.end.cmp(&b.end)));
        let mut max_end = 0u32;
        policy.asn_prefix_max_end = policy
            .asn_ranges
            .iter()
            .map(|interval| {
                max_end = max_end.max(interval.end);
                max_end
            })
            .collect();

        policy
    }

    pub(crate) fn evaluate(&self, target: &AutoTagTarget) -> Vec<MatchedAssignment> {
        if self.rules.is_empty() {
            return Vec::new();
        }
        let mut hits: Vec<usize> = Vec::new();

        // 1. IP / CIDR lookup: O(distinct_prefix_lens)
        match target.ip {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                for &prefix in &self.v4_prefix_lens {
                    let masked = bits & v4_mask(prefix);
                    if let Some(list) = self.v4_cidrs.get(&(prefix, masked)) {
                        hits.extend_from_slice(list);
                    }
                }
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                for &prefix in &self.v6_prefix_lens {
                    let masked = bits & v6_mask(prefix);
                    if let Some(list) = self.v6_cidrs.get(&(prefix, masked)) {
                        hits.extend_from_slice(list);
                    }
                }
            }
        }

        // 2. ASN / ASN range lookup: O(1) exact + O(log R + K) range
        if let Some(asn) = target.asn {
            if let Some(list) = self.asn_exact.get(&asn) {
                hits.extend_from_slice(list);
            }
            if !self.asn_ranges.is_empty() {
                let hi = self.asn_ranges.partition_point(|iv| iv.start <= asn);
                let mut idx = hi;
                while idx > 0 {
                    idx -= 1;
                    if self.asn_prefix_max_end[idx] < asn {
                        break;
                    }
                    if self.asn_ranges[idx].end >= asn {
                        hits.push(self.asn_ranges[idx].rule_idx);
                    }
                }
            }
        }

        // 3. Domain suffix Trie lookup: O(labels) per domain, zero Vec allocation
        if self.has_domain_rules && !target.domains.is_empty() {
            for domain in &target.domains {
                let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                if normalized.is_empty() {
                    continue;
                }
                self.domain_trie.collect_matches(
                    normalized.rsplit('.'),
                    &self.rules,
                    target.is_cdn,
                    &mut hits,
                );
            }
        }

        if hits.is_empty() {
            return Vec::new();
        }

        // Sort by (priority ASC, rule_id ASC) and deduplicate rules.
        hits.sort_unstable_by(|&a, &b| {
            let ra = &self.rules[a];
            let rb = &self.rules[b];
            ra.priority
                .cmp(&rb.priority)
                .then_with(|| ra.id.cmp(&rb.id))
        });
        hits.dedup();

        // Apply conflict resolution: highest-priority rule wins for duplicate tags
        // and for malicious vs benign mutual exclusion.
        let mut out = Vec::with_capacity(hits.len());
        let mut seen_tags = Vec::with_capacity(hits.len());
        let mut has_malicious = false;
        let mut has_benign = false;

        for idx in hits {
            let rule = &self.rules[idx];
            if seen_tags.contains(&rule.tag_id) {
                continue;
            }
            if rule.tag_kind == "malicious" && has_benign {
                continue;
            }
            if rule.tag_kind == "benign" && has_malicious {
                continue;
            }
            if rule.tag_kind == "malicious" {
                has_malicious = true;
            } else if rule.tag_kind == "benign" {
                has_benign = true;
            }
            seen_tags.push(rule.tag_id);
            out.push(MatchedAssignment {
                rule_id: rule.id,
                rule_name: rule.name.clone(),
                match_kind: rule.match_kind.as_str().to_owned(),
                tag_id: rule.tag_id,
                tag_name: rule.tag_name.clone(),
                tag_kind: rule.tag_kind.clone(),
                ttl_months: rule.ttl_months,
            });
        }
        out
    }
}

struct CachedPolicy {
    compiled: Arc<CompiledPolicy>,
    loaded_at: Option<Instant>,
}

fn cache() -> &'static RwLock<CachedPolicy> {
    static POLICY_CACHE: OnceLock<RwLock<CachedPolicy>> = OnceLock::new();
    POLICY_CACHE.get_or_init(|| {
        RwLock::new(CachedPolicy {
            compiled: Arc::new(CompiledPolicy::default()),
            loaded_at: None,
        })
    })
}

pub(crate) fn cached_policy_if_fresh() -> Option<Arc<CompiledPolicy>> {
    let guard = cache().read().ok()?;
    let loaded_at = guard.loaded_at?;
    if loaded_at.elapsed() < CACHE_TTL {
        Some(Arc::clone(&guard.compiled))
    } else {
        None
    }
}

pub(crate) fn update_cache(compiled: Arc<CompiledPolicy>) {
    if let Ok(mut guard) = cache().write() {
        guard.compiled = compiled;
        guard.loaded_at = Some(Instant::now());
    }
}

pub(crate) fn invalidate_cache() {
    if let Ok(mut guard) = cache().write() {
        guard.loaded_at = None;
    }
}

pub(crate) fn parse_asn_str(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .or_else(|| trimmed.strip_prefix("As"))
        .or_else(|| trimmed.strip_prefix("aS"))
        .unwrap_or(trimmed)
        .trim();
    let num: u32 = digits.parse().ok()?;
    (1..=4_294_967_294).contains(&num).then_some(num)
}

pub(crate) fn validate_and_normalize_values(
    kind: &MatchKind,
    raw_values: &[String],
) -> Result<Vec<String>, String> {
    if raw_values.is_empty() {
        return Err("匹配规则列表不能为空".to_owned());
    }
    if raw_values.len() > MAX_MATCH_VALUES {
        return Err(format!("单条策略最多包含 {MAX_MATCH_VALUES} 项匹配值"));
    }
    let mut normalized = Vec::with_capacity(raw_values.len());
    let mut seen = BTreeSet::new();
    for raw in raw_values {
        let item = raw.trim();
        if item.is_empty() {
            continue;
        }
        if item.len() > MAX_VALUE_LEN {
            return Err(format!("匹配值长度不能超过 {MAX_VALUE_LEN} 字节"));
        }
        let canonical = match kind {
            MatchKind::IpCidr => normalize_ip_range(item)?,
            MatchKind::AsnRange => normalize_asn_range(item)?,
            MatchKind::DomainSuffix => normalize_domain_suffix(item)?,
        };
        if seen.insert(canonical.clone()) {
            normalized.push(canonical);
        }
    }
    if normalized.is_empty() {
        return Err("匹配规则列表不能为空".to_owned());
    }
    Ok(normalized)
}

pub(crate) fn parse_options(raw: Option<Value>) -> RuleOptions {
    raw.and_then(|v| serde_json::from_value::<RuleOptions>(v).ok())
        .unwrap_or_default()
}

enum ParsedIpRange {
    V4(u32, u32),
    V6(u128, u128),
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

fn parse_ip_range(raw: &str) -> Result<ParsedIpRange, String> {
    let s = raw.trim();
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 CIDR 地址：{s}"))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("无效的 CIDR 前缀长度：{s}"))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(format!("IPv4 前缀长度必须在 0-32 之间：{s}"));
                }
                let mask = v4_mask(prefix);
                let start = u32::from(v4) & mask;
                let end = start | !mask;
                Ok(ParsedIpRange::V4(start, end))
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(format!("IPv6 前缀长度必须在 0-128 之间：{s}"));
                }
                let mask = v6_mask(prefix);
                let start = u128::from(v6) & mask;
                let end = start | !mask;
                Ok(ParsedIpRange::V6(start, end))
            }
        }
    } else if let Some((left, right)) = s.split_once('-') {
        let start_ip: IpAddr = left
            .trim()
            .parse()
            .map_err(|_| format!("无效的起始 IP：{s}"))?;
        let end_ip: IpAddr = right
            .trim()
            .parse()
            .map_err(|_| format!("无效的结束 IP：{s}"))?;
        match (start_ip, end_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                let sa = u32::from(a);
                let sb = u32::from(b);
                if sa > sb {
                    return Err(format!("起始 IP 不能大于结束 IP：{s}"));
                }
                Ok(ParsedIpRange::V4(sa, sb))
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                let sa = u128::from(a);
                let sb = u128::from(b);
                if sa > sb {
                    return Err(format!("起始 IP 不能大于结束 IP：{s}"));
                }
                Ok(ParsedIpRange::V6(sa, sb))
            }
            _ => Err(format!("IP 段起止地址协议族必须一致：{s}")),
        }
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| format!("无效的 IP 地址或网段：{s}"))?;
        match ip {
            IpAddr::V4(v4) => {
                let n = u32::from(v4);
                Ok(ParsedIpRange::V4(n, n))
            }
            IpAddr::V6(v6) => {
                let n = u128::from(v6);
                Ok(ParsedIpRange::V6(n, n))
            }
        }
    }
}

fn normalize_ip_range(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    match parse_ip_range(s)? {
        ParsedIpRange::V4(start, end) => {
            if let Some((_, prefix_part)) = s.split_once('/') {
                let prefix: u8 = prefix_part.trim().parse().unwrap_or(32);
                Ok(format!("{}/{prefix}", Ipv4Addr::from(start)))
            } else if start == end {
                Ok(format!("{}/32", Ipv4Addr::from(start)))
            } else {
                Ok(format!("{}-{}", Ipv4Addr::from(start), Ipv4Addr::from(end)))
            }
        }
        ParsedIpRange::V6(start, end) => {
            if let Some((_, prefix_part)) = s.split_once('/') {
                let prefix: u8 = prefix_part.trim().parse().unwrap_or(128);
                Ok(format!("{}/{prefix}", Ipv6Addr::from(start)))
            } else if start == end {
                Ok(format!("{}/128", Ipv6Addr::from(start)))
            } else {
                Ok(format!("{}-{}", Ipv6Addr::from(start), Ipv6Addr::from(end)))
            }
        }
    }
}

fn decompose_v4_range(start: u32, end: u32) -> Vec<(u8, u32)> {
    let mut out = Vec::new();
    let mut cur = start;
    loop {
        if cur == 0 && end == u32::MAX {
            out.push((0, 0));
            break;
        }
        let align_bits = if cur == 0 { 32 } else { cur.trailing_zeros() };
        let remaining = u64::from(end) - u64::from(cur) + 1;
        let max_bits = (63 - remaining.leading_zeros()).min(align_bits);
        let prefix = (32 - max_bits) as u8;
        out.push((prefix, cur));
        let step = 1u64 << max_bits;
        if u64::from(cur) + step > u64::from(end) {
            break;
        }
        cur = (u64::from(cur) + step) as u32;
    }
    out
}

fn decompose_v6_range(start: u128, end: u128) -> Vec<(u8, u128)> {
    let mut out = Vec::new();
    let mut cur = start;
    loop {
        if cur == 0 && end == u128::MAX {
            out.push((0, 0));
            break;
        }
        let align_bits = if cur == 0 { 128 } else { cur.trailing_zeros() };
        let diff = end - cur;
        let rem_bits = if diff == u128::MAX {
            128
        } else {
            127 - (diff + 1).leading_zeros()
        };
        let max_bits = rem_bits.min(align_bits);
        let prefix = (128 - max_bits) as u8;
        out.push((prefix, cur));
        if max_bits == 128 {
            break;
        }
        let step = 1u128 << max_bits;
        match cur.checked_add(step) {
            Some(next) if next <= end => cur = next,
            _ => break,
        }
    }
    out
}

fn parse_asn_range(raw: &str) -> Result<(u32, u32), String> {
    let s = raw.trim();
    if let Some((left, right)) = s.split_once('-') {
        let a = parse_asn_str(left).ok_or_else(|| format!("无效的起始 ASN：{s}"))?;
        let b = parse_asn_str(right).ok_or_else(|| format!("无效的结束 ASN：{s}"))?;
        if a > b {
            return Err(format!("起始 ASN 不能大于结束 ASN：{s}"));
        }
        Ok((a, b))
    } else {
        let a = parse_asn_str(s).ok_or_else(|| format!("无效的 ASN：{s}"))?;
        Ok((a, a))
    }
}

fn normalize_asn_range(raw: &str) -> Result<String, String> {
    let (a, b) = parse_asn_range(raw)?;
    if a == b {
        Ok(format!("AS{a}"))
    } else {
        Ok(format!("AS{a}-AS{b}"))
    }
}

pub(crate) fn normalize_domain_suffix(raw: &str) -> Result<String, String> {
    let mut cleaned = raw.trim().to_ascii_lowercase();
    while let Some(rest) = cleaned.strip_prefix("*.") {
        cleaned = rest.to_owned();
    }
    let cleaned = cleaned.trim_start_matches('.').trim_end_matches('.');
    if cleaned.is_empty() || cleaned.len() > 253 {
        return Err(format!("无效的域名后缀：{raw}"));
    }
    if cleaned.contains("://") || cleaned.contains('/') || cleaned.contains(' ') {
        return Err(format!("域名后缀不能包含协议、路径或空格：{raw}"));
    }
    let mut concrete_labels = 0usize;
    let mut wildcard_labels = 0usize;
    for label in cleaned.split('.') {
        if label == "*" || label == "??" {
            wildcard_labels += 1;
            if wildcard_labels > 2 {
                return Err(format!("单条域名后缀最多包含 2 个通配符标签：{raw}"));
            }
            continue;
        }
        if label.contains('*') || label.contains('?') {
            return Err(format!(
                "通配符仅支持整段标签 *（任意单标签）或 ??（两位国家/地区顶级域）：{raw}"
            ));
        }
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!("无效的域名后缀标签：{raw}"));
        }
        concrete_labels += 1;
    }
    if concrete_labels == 0 {
        return Err(format!("域名后缀至少需要包含一个具体标签：{raw}"));
    }
    Ok(cleaned.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(
        id: i64,
        priority: i32,
        match_kind: MatchKind,
        values: &[&str],
        tag_id: i64,
        tag_kind: &str,
        skip_cdn: bool,
    ) -> RuleSpec {
        RuleSpec {
            id,
            name: format!("rule-{id}"),
            enabled: true,
            priority,
            match_kind,
            match_values: values.iter().map(|s| (*s).to_owned()).collect(),
            options: RuleOptions { skip_cdn },
            tag_id,
            tag_name: format!("tag-{tag_id}"),
            tag_kind: tag_kind.to_owned(),
            ttl_months: 6,
        }
    }

    #[test]
    fn matches_ip_cidr_and_ranges_for_v4_and_v6() {
        let policy = CompiledPolicy::compile(&[
            rule(
                1,
                10,
                MatchKind::IpCidr,
                &[
                    "10.20.0.0/16",
                    "198.51.100.10-198.51.100.20",
                    "2001:db8::/32",
                ],
                100,
                "info",
                false,
            ),
            rule(
                2,
                20,
                MatchKind::IpCidr,
                &["10.20.30.40/32"],
                101,
                "malicious",
                false,
            ),
        ]);

        let hit1 = policy.evaluate(&AutoTagTarget {
            ip: "10.20.30.40".parse().unwrap(),
            asn: None,
            domains: vec![],
            is_cdn: false,
        });
        assert_eq!(hit1.len(), 2);
        assert_eq!(hit1[0].tag_id, 100);
        assert_eq!(hit1[1].tag_id, 101);

        let hit_range = policy.evaluate(&AutoTagTarget {
            ip: "198.51.100.15".parse().unwrap(),
            asn: None,
            domains: vec![],
            is_cdn: false,
        });
        assert_eq!(hit_range.len(), 1);
        assert_eq!(hit_range[0].tag_id, 100);

        let miss_range = policy.evaluate(&AutoTagTarget {
            ip: "198.51.100.21".parse().unwrap(),
            asn: None,
            domains: vec![],
            is_cdn: false,
        });
        assert!(miss_range.is_empty());

        let hit_v6 = policy.evaluate(&AutoTagTarget {
            ip: "2001:db8:abcd::1".parse().unwrap(),
            asn: None,
            domains: vec![],
            is_cdn: false,
        });
        assert_eq!(hit_v6.len(), 1);
        assert_eq!(hit_v6[0].tag_id, 100);
    }

    #[test]
    fn matches_asn_exact_and_ranges() {
        let policy = CompiledPolicy::compile(&[rule(
            1,
            10,
            MatchKind::AsnRange,
            &["AS4134", "400000-400100"],
            200,
            "info",
            false,
        )]);

        assert_eq!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: Some(4134),
                    domains: vec![],
                    is_cdn: false,
                })
                .len(),
            1
        );
        assert_eq!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: Some(400050),
                    domains: vec![],
                    is_cdn: false,
                })
                .len(),
            1
        );
        assert!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: Some(400101),
                    domains: vec![],
                    is_cdn: false,
                })
                .is_empty()
        );
    }

    #[test]
    fn matches_domain_suffix_on_label_boundary_and_respects_skip_cdn() {
        let policy = CompiledPolicy::compile(&[rule(
            1,
            10,
            MatchKind::DomainSuffix,
            &[".gov.cn", "example.com"],
            300,
            "info",
            true,
        )]);

        assert_eq!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: None,
                    domains: vec!["www.beijing.gov.cn.".to_owned()],
                    is_cdn: false,
                })
                .len(),
            1
        );
        // Must not match partial label suffix
        assert!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: None,
                    domains: vec!["mygov.cn".to_owned(), "badexample.com".to_owned()],
                    is_cdn: false,
                })
                .is_empty()
        );
        // Must skip when target is CDN and skip_cdn=true
        assert!(
            policy
                .evaluate(&AutoTagTarget {
                    ip: "192.0.2.1".parse().unwrap(),
                    asn: None,
                    domains: vec!["portal.gov.cn".to_owned()],
                    is_cdn: true,
                })
                .is_empty()
        );
    }

    #[test]
    fn matches_single_label_domain_wildcards_without_matching_multi_label_suffixes() {
        let policy = CompiledPolicy::compile(&[
            rule(
                1,
                10,
                MatchKind::DomainSuffix,
                &[".gov.*"],
                301,
                "info",
                false,
            ),
            rule(
                2,
                20,
                MatchKind::DomainSuffix,
                &[".edu.??"],
                302,
                "info",
                false,
            ),
        ]);

        // `.gov.*` matches single-label TLDs and their subdomains
        for domain in [
            "gov.cn",
            "www.gov.cn",
            "a.b.gov.uk",
            "state.gov.au",
            "gov.com",
        ] {
            let hits = policy.evaluate(&AutoTagTarget {
                ip: "192.0.2.1".parse().unwrap(),
                asn: None,
                domains: vec![domain.to_owned()],
                is_cdn: false,
            });
            assert_eq!(hits.len(), 1, "expected match for {domain}");
            assert_eq!(hits[0].tag_id, 301);
        }

        // `.gov.*` MUST NOT match `.gov.example.cn` or partial labels or bare `gov`
        for domain in [
            "gov.example.cn",
            "www.gov.example.cn",
            "a.gov.foo.bar.cn",
            "mygov.cn",
            "gov",
        ] {
            let hits = policy.evaluate(&AutoTagTarget {
                ip: "192.0.2.1".parse().unwrap(),
                asn: None,
                domains: vec![domain.to_owned()],
                is_cdn: false,
            });
            assert!(hits.is_empty(), "must not match {domain}");
        }

        // `.edu.??` matches 2-letter ccTLDs only, not `.edu.com` or `.edu.example.cn`
        for domain in ["tsinghua.edu.cn", "edu.au", "a.b.edu.jp"] {
            let hits = policy.evaluate(&AutoTagTarget {
                ip: "192.0.2.1".parse().unwrap(),
                asn: None,
                domains: vec![domain.to_owned()],
                is_cdn: false,
            });
            assert_eq!(hits.len(), 1, "expected ccTLD match for {domain}");
            assert_eq!(hits[0].tag_id, 302);
        }
        for domain in ["school.edu.com", "edu.example.cn", "edu.12"] {
            let hits = policy.evaluate(&AutoTagTarget {
                ip: "192.0.2.1".parse().unwrap(),
                asn: None,
                domains: vec![domain.to_owned()],
                is_cdn: false,
            });
            assert!(hits.is_empty(), "must not match ccTLD rule for {domain}");
        }

        // Normalization & rejection guardrails
        assert_eq!(normalize_domain_suffix("*.gov.*").unwrap(), "gov.*");
        assert_eq!(normalize_domain_suffix(".GOV.??.").unwrap(), "gov.??");
        assert!(normalize_domain_suffix("*").is_err());
        assert!(normalize_domain_suffix("*.*").is_err());
        assert!(normalize_domain_suffix(".??").is_err());
        assert!(normalize_domain_suffix("go*.cn").is_err());
        assert!(normalize_domain_suffix("a.*.*.*.b").is_err());
    }

    #[test]
    fn resolves_malicious_vs_benign_conflict_by_priority() {
        let policy = CompiledPolicy::compile(&[
            rule(
                1,
                10,
                MatchKind::IpCidr,
                &["192.0.2.0/24"],
                1,
                "benign",
                false,
            ),
            rule(
                2,
                20,
                MatchKind::IpCidr,
                &["192.0.2.1/32"],
                2,
                "malicious",
                false,
            ),
            rule(
                3,
                30,
                MatchKind::IpCidr,
                &["192.0.2.1/32"],
                3,
                "info",
                false,
            ),
        ]);

        let hits = policy.evaluate(&AutoTagTarget {
            ip: "192.0.2.1".parse().unwrap(),
            asn: None,
            domains: vec![],
            is_cdn: false,
        });
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].tag_id, 1);
        assert_eq!(hits[1].tag_id, 3);
    }

    #[test]
    fn high_volume_matching_stays_fast() {
        let mut specs = Vec::new();
        for i in 0..250u32 {
            specs.push(rule(
                i as i64 + 1,
                100,
                MatchKind::IpCidr,
                &[&format!("10.{}.{}.0/24", i / 256, i % 256)],
                10,
                "info",
                false,
            ));
        }
        for i in 0..250u32 {
            specs.push(rule(
                (i + 300) as i64,
                100,
                MatchKind::AsnRange,
                &[&format!("AS{}-AS{}", 10000 + i * 10, 10005 + i * 10)],
                11,
                "info",
                false,
            ));
        }
        for i in 0..250u32 {
            specs.push(rule(
                (i + 600) as i64,
                100,
                MatchKind::DomainSuffix,
                &[&format!("dept{i}.example.org")],
                12,
                "info",
                false,
            ));
        }
        let policy = CompiledPolicy::compile(&specs);
        let started = Instant::now();
        let mut matched = 0usize;
        for i in 0..10_000u32 {
            let target = AutoTagTarget {
                ip: IpAddr::V4(Ipv4Addr::new(10, 0, (i % 250) as u8, (i % 254 + 1) as u8)),
                asn: Some(10000 + (i % 250) * 10 + 2),
                domains: vec![format!("host{i}.dept{}.example.org", i % 250)],
                is_cdn: false,
            };
            matched += policy.evaluate(&target).len();
        }
        assert_eq!(matched, 30_000);
        // 10,000 multi-dimensional evaluations against 750 rules should complete well under 1s even in debug mode
        assert!(started.elapsed() < Duration::from_secs(2));
    }
}
