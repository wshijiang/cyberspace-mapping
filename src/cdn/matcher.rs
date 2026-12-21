//! Immutable, lock-free CDN rule matcher built from builtin + dataset + custom rules.
use super::model::{BUILTIN_REVISION, CdnKind, CdnSignal, EvidenceStrength, ProviderDef, RuleDef};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompiledRuleMeta {
    pub id: String,
    pub provider: String,
    pub kind: CdnKind,
    pub strength: EvidenceStrength,
    pub dedicated: bool,
    pub self_operated: bool,
}

#[derive(Clone, Debug)]
struct RangeSeg<T> {
    start: T,
    end: T,
    rule_idx: usize,
}

#[derive(Clone, Debug)]
struct WildcardPattern {
    pattern: Box<str>,
    anchored_start: bool,
    rule_idx: usize,
}

#[derive(Clone, Debug)]
struct HeaderRulePattern {
    name_pattern: Box<str>,
    value_pattern: Option<Box<str>>,
    rule_idx: usize,
}

#[derive(
    Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RebuildSelector {
    Ip(String),
    Cname(String),
    Asn(u32),
    Header(String),
    TlsName,
    TlsIssuer,
    Web,
    All,
}

#[derive(Clone, Debug)]
pub(crate) struct CdnMatcher {
    pub(crate) range_revision: i64,
    pub(crate) rule_revision: i64,
    providers: HashMap<String, ProviderDef>,
    rules: Vec<CompiledRuleMeta>,
    ranges_v4: Vec<RangeSeg<u32>>,
    ranges_v6: Vec<RangeSeg<u128>>,
    asn_map: HashMap<u32, Vec<usize>>,
    suffix_map: HashMap<Box<str>, Vec<usize>>,
    wildcard_suffixes: Vec<WildcardPattern>,
    tls_name_map: HashMap<Box<str>, Vec<usize>>,
    tls_name_wildcards: Vec<WildcardPattern>,
    tls_issuer_patterns: Vec<(Box<str>, usize)>,
    header_rules: Vec<HeaderRulePattern>,
    exact_headers: HashMap<Box<str>, Vec<usize>>,
    wildcard_headers: Vec<usize>,
    dedicated_cidrs_v4: Vec<Ipv4Net>,
    dedicated_cidrs_v6: Vec<Ipv6Net>,
    active_cidrs: Vec<String>,
    rebuild_rules: HashMap<(CdnSignal, String), Vec<usize>>,
    shared_roots: BTreeSet<String>,
}

#[derive(Clone, Debug)]
struct RawRange<T> {
    start: T,
    end: T,
    prefix_len: u8,
    dedicated: bool,
    rule_idx: usize,
}

/// Split possibly-overlapping intervals into sorted, disjoint segments.
/// Priority order: dedicated first, then narrower prefix (longer prefix_len), then later rule index.
fn build_disjoint_ranges<T>(raw: &mut [RawRange<T>]) -> Vec<RangeSeg<T>>
where
    T: Copy
        + Ord
        + std::ops::Add<Output = T>
        + std::ops::Sub<Output = T>
        + From<u8>
        + CheckedAddOne,
{
    if raw.is_empty() {
        return Vec::new();
    }
    let one = T::from(1u8);
    raw.sort_unstable_by_key(|r| (r.start, r.end));

    if !raw.windows(2).any(|pair| pair[0].end >= pair[1].start) {
        return raw
            .iter()
            .map(|r| RangeSeg {
                start: r.start,
                end: r.end,
                rule_idx: r.rule_idx,
            })
            .collect();
    }

    let mut points = Vec::with_capacity(raw.len() * 2);
    let mut max_end = raw[0].end;
    for range in raw.iter() {
        points.push(range.start);
        if let Some(next) = range.end.checked_add_one_fallback(one) {
            points.push(next);
        }
        max_end = max_end.max(range.end);
    }
    points.sort_unstable();
    points.dedup();

    // An expired interval only needs to be removed when it reaches the top.
    let mut segs: Vec<RangeSeg<T>> = Vec::new();
    let mut active = BinaryHeap::new();
    let mut idx = 0usize;
    for (pi, &pt) in points.iter().enumerate() {
        let seg_end = if pi + 1 < points.len() {
            points[pi + 1] - one
        } else {
            max_end
        };
        if seg_end < pt {
            continue;
        }
        while idx < raw.len() && raw[idx].start <= pt {
            let range = &raw[idx];
            active.push((range.dedicated, range.prefix_len, range.rule_idx, idx));
            idx += 1;
        }
        while active.peek().is_some_and(|&(_, _, _, i)| raw[i].end < pt) {
            active.pop();
        }
        if let Some(&(_, _, rule_idx, _)) = active.peek() {
            if let Some(last) = segs.last_mut()
                && last.rule_idx == rule_idx
                && last.end.checked_add_one_fallback(one) == Some(pt)
            {
                last.end = seg_end;
            } else {
                segs.push(RangeSeg {
                    start: pt,
                    end: seg_end,
                    rule_idx,
                });
            }
        }
    }
    segs
}

trait CheckedAddOne: Sized {
    fn checked_add_one_fallback(self, one: Self) -> Option<Self>;
}

impl CheckedAddOne for u32 {
    fn checked_add_one_fallback(self, one: Self) -> Option<Self> {
        self.checked_add(one)
    }
}

impl CheckedAddOne for u128 {
    fn checked_add_one_fallback(self, one: Self) -> Option<Self> {
        self.checked_add(one)
    }
}

pub(crate) fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase()
}

pub(crate) fn reversed_cdn_name(raw: &str) -> String {
    let normalized = normalize_domain(raw);
    let mut reversed = String::with_capacity(normalized.len() + 1);
    for label in normalized.rsplit('.') {
        reversed.push_str(label);
        reversed.push('.');
    }
    reversed
}

/// Case-sensitive glob matching (`*` matches 0+ chars, `?` matches 1 char).
/// Callers normalize both pattern and text to lowercase for case-insensitive matching.
pub(crate) fn glob_matches(pattern: &str, text: &str) -> bool {
    let mut remaining_pattern = pattern;
    let mut remaining_text = text;
    let mut last_star = None;
    while let Some(character) = remaining_text.chars().next() {
        match remaining_pattern.chars().next() {
            Some('?') => {
                remaining_pattern = &remaining_pattern[1..];
                remaining_text = &remaining_text[character.len_utf8()..];
            }
            Some(expected) if expected == character => {
                remaining_pattern = &remaining_pattern[expected.len_utf8()..];
                remaining_text = &remaining_text[character.len_utf8()..];
            }
            Some('*') => {
                remaining_pattern = &remaining_pattern[1..];
                last_star = Some((remaining_pattern, remaining_text));
            }
            _ => {
                let Some((after_star, consumed)) = last_star.as_mut() else {
                    return false;
                };
                let Some(next) = consumed.chars().next() else {
                    return false;
                };
                *consumed = &consumed[next.len_utf8()..];
                remaining_pattern = after_star;
                remaining_text = consumed;
            }
        }
    }
    remaining_pattern.bytes().all(|byte| byte == b'*')
}

pub(crate) fn parse_header_rule(raw: &str) -> Option<(Box<str>, Option<Box<str>>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (name_raw, value_opt) = match trimmed.split_once(':') {
        Some((n, v)) => {
            let v_trimmed = v.trim().to_ascii_lowercase();
            (
                n.trim(),
                if v_trimmed.is_empty() {
                    None
                } else {
                    Some(v_trimmed.into_boxed_str())
                },
            )
        }
        None => (trimmed, None),
    };
    if name_raw.is_empty() {
        return None;
    }
    let valid_name = name_raw.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b'?'
            )
    });
    if !valid_name {
        return None;
    }
    Some((name_raw.to_ascii_lowercase().into_boxed_str(), value_opt))
}

fn parse_domain_wildcard(raw: &str) -> Option<(Box<str>, bool)> {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let stripped = lower.strip_prefix("*.").unwrap_or(&lower);
    if !stripped.contains('*') && !stripped.contains('?') {
        return None;
    }
    let anchored_start = stripped.starts_with('*');
    Some((stripped.to_owned().into_boxed_str(), anchored_start))
}

fn wildcard_matches(name: &str, pat: &WildcardPattern) -> bool {
    if glob_matches(pat.pattern.as_ref(), name) {
        return true;
    }
    if !pat.anchored_start {
        let mut cursor = name;
        while let Some(dot) = cursor.find('.') {
            cursor = &cursor[dot + 1..];
            if glob_matches(pat.pattern.as_ref(), cursor) {
                return true;
            }
        }
    }
    false
}

fn registrable_root_if_static(raw: &str) -> Option<String> {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let lower = lower.strip_prefix("*.").unwrap_or(&lower);
    if lower.is_empty() || lower.contains('*') || !lower.contains('.') {
        return None;
    }
    psl::domain_str(lower)
        .filter(|d| !d.is_empty() && d.contains('.'))
        .map(str::to_owned)
        .or_else(|| {
            let parts: Vec<&str> = lower.split('.').collect();
            if parts.len() >= 2 {
                Some(format!(
                    "{}.{}",
                    parts[parts.len() - 2],
                    parts[parts.len() - 1]
                ))
            } else {
                None
            }
        })
}

pub(crate) fn builtin_providers() -> Vec<ProviderDef> {
    serde_json::from_str(include_str!("data/builtin_providers.json"))
        .expect("builtin_providers.json must be valid JSON")
}

pub(crate) fn builtin_rules() -> Vec<RuleDef> {
    serde_json::from_str(include_str!("data/builtin_rules.json"))
        .expect("builtin_rules.json must be valid JSON")
}

impl CdnMatcher {
    pub(crate) fn builtin() -> Self {
        Self::compile(
            &builtin_providers(),
            &builtin_rules(),
            BUILTIN_REVISION,
            BUILTIN_REVISION,
        )
    }

    pub(crate) fn compile(
        providers_list: &[ProviderDef],
        rules_list: &[RuleDef],
        range_revision: i64,
        rule_revision: i64,
    ) -> Self {
        let mut providers: HashMap<String, ProviderDef> = HashMap::new();
        for p in providers_list {
            providers.insert(p.id.clone(), p.clone());
        }

        // Collect disabled builtin rule IDs from override rules.
        let mut disabled_ids: HashSet<String> = HashSet::new();
        for r in rules_list {
            if let Some(target) = &r.override_rule_id
                && !target.trim().is_empty()
                && r.enabled
            {
                disabled_ids.insert(target.trim().to_owned());
            }
        }

        let mut rules: Vec<CompiledRuleMeta> = Vec::new();
        let mut raw_v4: Vec<RawRange<u32>> = Vec::new();
        let mut raw_v6: Vec<RawRange<u128>> = Vec::new();
        let mut asn_map: HashMap<u32, Vec<usize>> = HashMap::new();
        let mut suffix_map: HashMap<Box<str>, Vec<usize>> = HashMap::new();
        let mut wildcard_suffixes: Vec<WildcardPattern> = Vec::new();
        let mut tls_name_map: HashMap<Box<str>, Vec<usize>> = HashMap::new();
        let mut tls_name_wildcards: Vec<WildcardPattern> = Vec::new();
        let mut tls_issuer_patterns: Vec<(Box<str>, usize)> = Vec::new();
        let mut header_rules: Vec<HeaderRulePattern> = Vec::new();
        let mut exact_headers: HashMap<Box<str>, Vec<usize>> = HashMap::new();
        let mut wildcard_headers = Vec::new();
        let mut dedicated_cidrs_v4: Vec<Ipv4Net> = Vec::new();
        let mut dedicated_cidrs_v6: Vec<Ipv6Net> = Vec::new();
        let mut all_cidrs: Vec<IpNet> = Vec::new();
        let mut rebuild_rules: HashMap<(CdnSignal, String), Vec<usize>> = HashMap::new();
        let mut shared_roots: BTreeSet<String> = BTreeSet::new();

        for rule in rules_list {
            if !rule.enabled || disabled_ids.contains(&rule.id) {
                continue;
            }
            // Skip pure disable-override markers that carry no matching values.
            if rule.override_rule_id.is_some() && rule.values.is_empty() {
                continue;
            }
            let provider = providers.get(&rule.provider);
            if provider.is_some_and(|p| !p.enabled) {
                continue;
            }
            let self_operated = provider.is_some_and(|p| p.self_operated);
            let kind = provider.map_or(rule.kind, |p| p.kind);
            let rule_idx = rules.len();
            rules.push(CompiledRuleMeta {
                id: rule.id.clone(),
                provider: rule.provider.clone(),
                kind,
                strength: rule.strength,
                dedicated: rule.dedicated,
                self_operated,
            });
            let mut register = |value| {
                rebuild_rules
                    .entry((rule.signal, value))
                    .or_default()
                    .push(rule_idx);
            };

            match rule.signal {
                CdnSignal::IpRange => {
                    for val in &rule.values {
                        let Ok(net) = IpNet::from_str(val.trim()) else {
                            continue;
                        };
                        let trunc = net.trunc();
                        all_cidrs.push(trunc);
                        register(trunc.to_string());
                        match trunc {
                            IpNet::V4(v4) => {
                                raw_v4.push(RawRange {
                                    start: u32::from(v4.network()),
                                    end: u32::from(v4.broadcast()),
                                    prefix_len: v4.prefix_len(),
                                    dedicated: rule.dedicated,
                                    rule_idx,
                                });
                                if rule.dedicated && !self_operated && kind.is_edge() {
                                    dedicated_cidrs_v4.push(v4);
                                }
                            }
                            IpNet::V6(v6) => {
                                raw_v6.push(RawRange {
                                    start: u128::from(v6.network()),
                                    end: u128::from(v6.broadcast()),
                                    prefix_len: v6.prefix_len(),
                                    dedicated: rule.dedicated,
                                    rule_idx,
                                });
                                if rule.dedicated && !self_operated && kind.is_edge() {
                                    dedicated_cidrs_v6.push(v6);
                                }
                            }
                        }
                    }
                }
                CdnSignal::Asn => {
                    for val in &rule.values {
                        let digits = val
                            .trim()
                            .strip_prefix("AS")
                            .or_else(|| val.trim().strip_prefix("as"))
                            .unwrap_or(val.trim());
                        if let Ok(num) = digits.parse::<u32>() {
                            asn_map.entry(num).or_default().push(rule_idx);
                            register(num.to_string());
                        }
                    }
                }
                CdnSignal::CnameSuffix => {
                    for val in &rule.values {
                        let trimmed = val.trim().trim_end_matches('.').to_ascii_lowercase();
                        if trimmed.is_empty() {
                            continue;
                        }
                        register(trimmed.clone());
                        if kind.is_edge()
                            && !self_operated
                            && let Some(root) = registrable_root_if_static(&trimmed)
                        {
                            shared_roots.insert(root);
                        }
                        if let Some((pattern, anchored_start)) = parse_domain_wildcard(&trimmed) {
                            wildcard_suffixes.push(WildcardPattern {
                                pattern,
                                anchored_start,
                                rule_idx,
                            });
                        } else {
                            let norm = normalize_domain(&trimmed);
                            if !norm.is_empty() {
                                suffix_map
                                    .entry(norm.into_boxed_str())
                                    .or_default()
                                    .push(rule_idx);
                            }
                        }
                    }
                }
                CdnSignal::TlsName => {
                    for val in &rule.values {
                        let trimmed = val.trim().trim_end_matches('.').to_ascii_lowercase();
                        if trimmed.is_empty() {
                            continue;
                        }
                        register(trimmed.clone());
                        if kind.is_edge()
                            && !self_operated
                            && let Some(root) = registrable_root_if_static(&trimmed)
                        {
                            shared_roots.insert(root);
                        }
                        if let Some((pattern, anchored_start)) = parse_domain_wildcard(&trimmed) {
                            tls_name_wildcards.push(WildcardPattern {
                                pattern,
                                anchored_start,
                                rule_idx,
                            });
                        } else {
                            let norm = normalize_domain(&trimmed);
                            if !norm.is_empty() {
                                tls_name_map
                                    .entry(norm.into_boxed_str())
                                    .or_default()
                                    .push(rule_idx);
                            }
                        }
                    }
                }
                CdnSignal::TlsIssuer => {
                    for val in &rule.values {
                        let lower = val.trim().to_ascii_lowercase();
                        if !lower.is_empty() {
                            register(lower.clone());
                            tls_issuer_patterns.push((lower.into_boxed_str(), rule_idx));
                        }
                    }
                }
                CdnSignal::Header => {
                    for val in &rule.values {
                        if let Some((name_pattern, value_pattern)) = parse_header_rule(val) {
                            register(val.trim().to_ascii_lowercase());
                            if name_pattern.contains(['*', '?']) {
                                wildcard_headers.push(header_rules.len());
                            } else {
                                exact_headers
                                    .entry(name_pattern.clone())
                                    .or_default()
                                    .push(header_rules.len());
                            }
                            header_rules.push(HeaderRulePattern {
                                name_pattern,
                                value_pattern,
                                rule_idx,
                            });
                        }
                    }
                }
                _ => {}
            }
        }

        let ranges_v4 = build_disjoint_ranges(&mut raw_v4);
        let ranges_v6 = build_disjoint_ranges(&mut raw_v6);
        dedicated_cidrs_v4 = Ipv4Net::aggregate(&dedicated_cidrs_v4);
        dedicated_cidrs_v6 = Ipv6Net::aggregate(&dedicated_cidrs_v6);
        let active_cidrs = IpNet::aggregate(&all_cidrs)
            .into_iter()
            .map(|net| net.to_string())
            .collect();

        Self {
            range_revision,
            rule_revision,
            providers,
            rules,
            ranges_v4,
            ranges_v6,
            asn_map,
            suffix_map,
            wildcard_suffixes,
            tls_name_map,
            tls_name_wildcards,
            tls_issuer_patterns,
            header_rules,
            exact_headers,
            wildcard_headers,
            dedicated_cidrs_v4,
            dedicated_cidrs_v6,
            active_cidrs,
            rebuild_rules,
            shared_roots,
        }
    }

    pub(crate) fn provider(&self, id: &str) -> Option<&ProviderDef> {
        self.providers.get(id)
    }

    pub(crate) fn providers(&self) -> Vec<ProviderDef> {
        let mut list: Vec<ProviderDef> = self.providers.values().cloned().collect();
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }

    pub(crate) fn match_ip(&self, ip: IpAddr) -> Option<&CompiledRuleMeta> {
        match ip {
            IpAddr::V4(v4) => self.match_v4(v4),
            IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.match_v4(mapped);
                }
                self.match_v6(v6)
            }
        }
    }

    fn match_v4(&self, ip: Ipv4Addr) -> Option<&CompiledRuleMeta> {
        let needle = u32::from(ip);
        let idx = self.ranges_v4.partition_point(|seg| seg.start <= needle);
        let seg = self.ranges_v4.get(idx.checked_sub(1)?)?;
        (needle <= seg.end).then(|| &self.rules[seg.rule_idx])
    }

    fn match_v6(&self, ip: Ipv6Addr) -> Option<&CompiledRuleMeta> {
        let needle = u128::from(ip);
        let idx = self.ranges_v6.partition_point(|seg| seg.start <= needle);
        let seg = self.ranges_v6.get(idx.checked_sub(1)?)?;
        (needle <= seg.end).then(|| &self.rules[seg.rule_idx])
    }

    pub(crate) fn match_asn(&self, asn: u32) -> Vec<&CompiledRuleMeta> {
        self.asn_map
            .get(&asn)
            .into_iter()
            .flatten()
            .map(|&idx| &self.rules[idx])
            .collect()
    }

    pub(crate) fn match_cname_suffix(&self, name: &str) -> Vec<&CompiledRuleMeta> {
        match_domain_tables(name, &self.suffix_map, &self.wildcard_suffixes, &self.rules)
    }

    pub(crate) fn match_tls_name(&self, name: &str) -> Vec<&CompiledRuleMeta> {
        match_domain_tables(
            name,
            &self.tls_name_map,
            &self.tls_name_wildcards,
            &self.rules,
        )
    }

    pub(crate) fn match_tls_issuer(&self, issuer: &str) -> Vec<&CompiledRuleMeta> {
        let lower = issuer.to_ascii_lowercase();
        self.tls_issuer_patterns
            .iter()
            .filter(|(pat, _)| {
                let p = pat.as_ref();
                if p.contains('*') || p.contains('?') {
                    glob_matches(p, &lower)
                } else {
                    lower.contains(p)
                }
            })
            .map(|(_, idx)| &self.rules[*idx])
            .collect()
    }

    pub(crate) fn match_header(&self, name: &str, value: &str) -> Vec<&CompiledRuleMeta> {
        if self.header_rules.is_empty() {
            return Vec::new();
        }
        let name_lower = name.trim().to_ascii_lowercase();
        if name_lower.is_empty() {
            return Vec::new();
        }
        let mut value_lower = None;
        let mut matching_rules = Vec::new();
        let exact = self
            .exact_headers
            .get(name_lower.as_str())
            .into_iter()
            .flatten()
            .copied();
        let wildcards = self
            .wildcard_headers
            .iter()
            .copied()
            .filter(|&idx| glob_matches(&self.header_rules[idx].name_pattern, &name_lower));
        for idx in exact.chain(wildcards) {
            let pat = &self.header_rules[idx];
            if pat.value_pattern.as_ref().is_none_or(|pattern| {
                glob_matches(
                    pattern,
                    value_lower.get_or_insert_with(|| value.trim().to_ascii_lowercase()),
                )
            }) {
                matching_rules.push(pat.rule_idx);
            }
        }
        // Rule order is part of evidence precedence, including between exact and wildcard hits.
        matching_rules.sort_unstable();
        matching_rules.dedup();
        matching_rules
            .into_iter()
            .map(|idx| &self.rules[idx])
            .collect()
    }

    pub(crate) fn is_dedicated_non_self_operated_cdn_ip(&self, ip: IpAddr) -> bool {
        self.match_ip(ip)
            .is_some_and(|rule| rule.dedicated && !rule.self_operated && rule.kind.is_edge())
    }

    pub(crate) fn dedicated_cidrs_v4(&self) -> &[Ipv4Net] {
        &self.dedicated_cidrs_v4
    }

    pub(crate) fn dedicated_cidrs_v6(&self) -> &[Ipv6Net] {
        &self.dedicated_cidrs_v6
    }

    pub(crate) fn shared_infrastructure_roots(&self) -> &BTreeSet<String> {
        &self.shared_roots
    }

    pub(crate) fn active_cidrs(&self) -> &[String] {
        &self.active_cidrs
    }

    pub(crate) fn active_asns(&self) -> Vec<u32> {
        let mut asns: Vec<u32> = self.asn_map.keys().copied().collect();
        asns.sort_unstable();
        asns
    }

    pub(crate) fn active_cname_patterns(&self) -> Vec<String> {
        let mut patterns = BTreeSet::new();
        for key in self.suffix_map.keys() {
            patterns.insert(key.to_string());
        }
        for pat in &self.wildcard_suffixes {
            patterns.insert(pat.pattern.to_string());
        }
        patterns.into_iter().collect()
    }

    pub(crate) fn active_tls_name_patterns(&self) -> Vec<String> {
        let mut patterns = BTreeSet::new();
        for key in self.tls_name_map.keys() {
            patterns.insert(key.to_string());
        }
        for pat in &self.tls_name_wildcards {
            patterns.insert(pat.pattern.to_string());
        }
        patterns.into_iter().collect()
    }

    pub(crate) fn active_tls_issuer_patterns(&self) -> Vec<&str> {
        let mut patterns: Vec<&str> = self
            .tls_issuer_patterns
            .iter()
            .map(|(pat, _)| pat.as_ref())
            .collect();
        patterns.sort_unstable();
        patterns.dedup();
        patterns
    }

    pub(crate) fn active_header_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self
            .exact_headers
            .keys()
            .map(Box::as_ref)
            .chain(
                self.wildcard_headers
                    .iter()
                    .map(|&idx| self.header_rules[idx].name_pattern.as_ref()),
            )
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    }

    pub(crate) fn has_input_key_rules(&self) -> bool {
        !self.header_rules.is_empty()
            || !self.tls_name_map.is_empty()
            || !self.tls_name_wildcards.is_empty()
            || !self.tls_issuer_patterns.is_empty()
    }

    pub(crate) fn changed_selectors(&self, other: &Self) -> BTreeSet<RebuildSelector> {
        let mut changed = BTreeSet::new();
        for (key, left) in &self.rebuild_rules {
            let right = other.rebuild_rules.get(key).into_iter().flatten();
            if !left
                .iter()
                .map(|&i| &self.rules[i])
                .eq(right.map(|&i| &other.rules[i]))
            {
                changed.extend(rebuild_selector(key));
            }
        }
        for key in other.rebuild_rules.keys() {
            if !self.rebuild_rules.contains_key(key) {
                changed.extend(rebuild_selector(key));
            }
        }
        let disabled = |matcher: &Self| -> BTreeSet<String> {
            matcher
                .providers
                .values()
                .filter(|p| !p.enabled)
                .map(|p| p.id.clone())
                .collect()
        };
        if disabled(self) != disabled(other) {
            changed.insert(RebuildSelector::Web);
        }
        changed
    }
}

fn rebuild_selector((signal, value): &(CdnSignal, String)) -> Option<RebuildSelector> {
    Some(match signal {
        CdnSignal::IpRange => RebuildSelector::Ip(value.clone()),
        CdnSignal::Asn => RebuildSelector::Asn(value.parse().ok()?),
        CdnSignal::CnameSuffix => RebuildSelector::Cname(value.clone()),
        CdnSignal::Header => RebuildSelector::Header(parse_header_rule(value)?.0.into()),
        CdnSignal::TlsName => RebuildSelector::TlsName,
        CdnSignal::TlsIssuer => RebuildSelector::TlsIssuer,
        _ => return None,
    })
}

fn match_domain_tables<'a>(
    raw: &str,
    exact_map: &HashMap<Box<str>, Vec<usize>>,
    wildcards: &[WildcardPattern],
    rules: &'a [CompiledRuleMeta],
) -> Vec<&'a CompiledRuleMeta> {
    let norm = normalize_domain(raw);
    if norm.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<&'a CompiledRuleMeta> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    // Longest-suffix walk across labels.
    let mut cursor = norm.as_str();
    loop {
        if let Some(idxs) = exact_map.get(cursor) {
            for &idx in idxs {
                if seen.insert(idx) {
                    hits.push(&rules[idx]);
                }
            }
            break;
        }
        match cursor.find('.') {
            Some(dot) => cursor = &cursor[dot + 1..],
            None => break,
        }
    }
    for pat in wildcards {
        if wildcard_matches(&norm, pat) && seen.insert(pat.rule_idx) {
            hits.push(&rules[pat.rule_idx]);
        }
    }
    hits
}

pub(crate) fn parse_asn_number(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn rule_diff_tracks_strength_and_only_the_affected_signal() {
        let make = |signal, value: &str, strength| RuleDef {
            id: "custom-test".into(),
            provider: "cloudflare".into(),
            kind: CdnKind::Cdn,
            signal,
            strength,
            dedicated: false,
            values: vec![value.into()],
            source: "custom".into(),
            note: String::new(),
            override_rule_id: None,
            enabled: true,
        };
        let providers = builtin_providers();
        for (signal, value, selector) in [
            (
                CdnSignal::IpRange,
                "192.0.2.4/24",
                RebuildSelector::Ip("192.0.2.0/24".into()),
            ),
            (CdnSignal::Asn, "AS01234", RebuildSelector::Asn(1234)),
            (
                CdnSignal::CnameSuffix,
                "*.edge.example",
                RebuildSelector::Cname("*.edge.example".into()),
            ),
            (
                CdnSignal::Header,
                "X-CDN-*: abc*",
                RebuildSelector::Header("x-cdn-*".into()),
            ),
            (CdnSignal::TlsName, "edge.example", RebuildSelector::TlsName),
            (CdnSignal::TlsIssuer, "Edge CA", RebuildSelector::TlsIssuer),
        ] {
            let old = CdnMatcher::compile(
                &providers,
                &[make(signal, value, EvidenceStrength::Weak)],
                1,
                1,
            );
            let mut new_rule = make(signal, value, EvidenceStrength::Strong);
            let changed = CdnMatcher::compile(&providers, &[new_rule.clone()], 2, 2);
            assert_eq!(old.changed_selectors(&changed), BTreeSet::from([selector]));
            new_rule.note = "Updated description".into();
            let note_only = CdnMatcher::compile(&providers, &[new_rule], 3, 3);
            assert!(changed.changed_selectors(&note_only).is_empty());
        }
    }

    #[test]
    fn header_index_preserves_rule_order_and_unicode_glob_semantics() {
        let mut rules = builtin_rules();
        let make = |id: &str, value: &str| RuleDef {
            id: id.into(),
            provider: "cloudflare".into(),
            kind: CdnKind::Cdn,
            signal: CdnSignal::Header,
            strength: EvidenceStrength::Strong,
            dedicated: false,
            values: vec![value.into()],
            source: "custom".into(),
            note: String::new(),
            override_rule_id: None,
            enabled: true,
        };
        rules.push(make("first", "x-cdn-*: 节?*"));
        rules.push(make("second", "x-cdn-node"));
        let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 1, 1);
        let hits = matcher.match_header("X-CDN-Node", "节点1");
        assert_eq!(
            hits.iter().map(|rule| rule.id.as_str()).collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert!(glob_matches("*中?尾", "始中间尾"));
        assert!(!glob_matches("中?尾", "中间间尾"));
        assert!(glob_matches("*", ""));
        assert!(!glob_matches("*", "*a"));
    }

    #[test]
    fn ipv4_and_ipv6_boundary_and_mapped_lookup() {
        let rules = vec![
            RuleDef {
                id: "edge-v4".into(),
                provider: "cloudflare".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::IpRange,
                strength: EvidenceStrength::Strong,
                dedicated: true,
                values: vec![
                    "10.0.0.0/32".into(),
                    "10.0.0.10/31".into(),
                    "255.255.255.255/32".into(),
                ],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
            RuleDef {
                id: "edge-v6".into(),
                provider: "fastly".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::IpRange,
                strength: EvidenceStrength::Strong,
                dedicated: true,
                values: vec![
                    "2001:db8::/128".into(),
                    "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128".into(),
                ],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
        ];
        let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 1, 1);
        assert_eq!(
            matcher
                .match_ip("10.0.0.0".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
        assert!(matcher.match_ip("10.0.0.1".parse().unwrap()).is_none());
        assert_eq!(
            matcher
                .match_ip("10.0.0.10".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
        assert_eq!(
            matcher
                .match_ip("10.0.0.11".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
        assert_eq!(
            matcher
                .match_ip("255.255.255.255".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
        // IPv4-mapped IPv6 maps to IPv4 ranges
        assert_eq!(
            matcher
                .match_ip("::ffff:10.0.0.10".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
        assert_eq!(
            matcher
                .match_ip("2001:db8::".parse().unwrap())
                .unwrap()
                .provider,
            "fastly"
        );
        assert!(matcher.match_ip("2001:db8::1".parse().unwrap()).is_none());
        assert_eq!(
            matcher
                .match_ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap())
                .unwrap()
                .provider,
            "fastly"
        );
    }

    #[test]
    fn overlapping_ranges_prefer_narrower_and_dedicated() {
        let rules = vec![
            RuleDef {
                id: "broad".into(),
                provider: "aws_cloud".into(),
                kind: CdnKind::CloudHosting,
                signal: CdnSignal::IpRange,
                strength: EvidenceStrength::Weak,
                dedicated: false,
                values: vec!["0.0.0.0/0".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
            RuleDef {
                id: "narrow-dedicated".into(),
                provider: "cloudfront".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::IpRange,
                strength: EvidenceStrength::Strong,
                dedicated: true,
                values: vec!["13.32.0.0/16".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
        ];
        let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 1, 1);
        assert_eq!(
            matcher
                .match_ip("13.32.5.5".parse().unwrap())
                .unwrap()
                .provider,
            "cloudfront"
        );
        assert_eq!(
            matcher
                .match_ip("8.8.8.8".parse().unwrap())
                .unwrap()
                .provider,
            "aws_cloud"
        );
    }

    #[test]
    fn custom_override_disables_builtin_rule() {
        let mut rules = builtin_rules();
        rules.push(RuleDef {
            id: "disable-cf-v4".into(),
            provider: "cloudflare".into(),
            kind: CdnKind::Cdn,
            signal: CdnSignal::IpRange,
            strength: EvidenceStrength::Strong,
            dedicated: false,
            values: vec![],
            source: "custom".into(),
            note: "disable".into(),
            override_rule_id: Some("cloudflare-ipv4-official".into()),
            enabled: true,
        });
        let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 2, 2);
        assert!(
            matcher
                .match_ip("104.16.132.229".parse().unwrap())
                .is_none()
        );
        assert_eq!(
            matcher
                .match_ip("2606:4700::1111".parse().unwrap())
                .unwrap()
                .provider,
            "cloudflare"
        );
    }

    #[test]
    fn suffix_and_wildcard_matching() {
        let matcher = CdnMatcher::builtin();
        assert_eq!(
            matcher.match_cname_suffix("a.b.cloudfront.net.")[0].provider,
            "cloudfront"
        );
        assert_eq!(
            matcher.match_cname_suffix("img.example.cn.w.kunlunpi.com")[0].provider,
            "aliyun_cdn"
        );
        assert_eq!(
            matcher.match_cname_suffix("site.eo.dnse0.com")[0].provider,
            "tencent_cdn"
        );
        assert!(matcher.match_cname_suffix("example.com").is_empty());
        assert!(
            matcher
                .shared_infrastructure_roots()
                .contains("cloudfront.net")
        );
        assert!(!matcher.shared_infrastructure_roots().contains("com"));
    }

    #[test]
    fn benchmark_20k_cidrs_lookup() {
        let mut values = Vec::with_capacity(20_000);
        for i in 0..20_000u32 {
            let b = (i / 256) & 0xff;
            let c = i & 0xff;
            values.push(format!("10.{b}.{c}.0/24"));
        }
        let rules = vec![RuleDef {
            id: "bench-v4".into(),
            provider: "cloudflare".into(),
            kind: CdnKind::Cdn,
            signal: CdnSignal::IpRange,
            strength: EvidenceStrength::Strong,
            dedicated: true,
            values,
            source: "custom".into(),
            note: String::new(),
            override_rule_id: None,
            enabled: true,
        }];
        let matcher = CdnMatcher::compile(&builtin_providers(), &rules, 1, 1);
        let iterations: usize = if cfg!(debug_assertions) {
            1_000
        } else {
            100_000
        };
        let start = Instant::now();
        let mut hits = 0usize;
        for i in 0..iterations {
            let b = ((i / 256) % 78) as u8;
            let c = (i % 256) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(10, b, c, (i % 254 + 1) as u8));
            if matcher.match_ip(ip).is_some() {
                hits += 1;
            }
        }
        let elapsed = start.elapsed();
        assert!(hits > 0);
        eprintln!(
            "CDN bench: {} lookups over 20k CIDRs took {:?} ({:.3} us/op)",
            iterations,
            elapsed,
            elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64
        );
    }

    #[test]
    fn header_and_general_wildcard_rules_match_star_and_question() {
        assert!(glob_matches("x-cdn-*", "x-cdn-edge"));
        assert!(glob_matches("*cloudflare*", "my-cloudflare-proxy"));
        assert!(glob_matches("node-?.cdn.net", "node-a.cdn.net"));
        assert!(!glob_matches("node-?.cdn.net", "node-ab.cdn.net"));

        let providers = vec![ProviderDef {
            id: "my_cdn".into(),
            name: "My CDN".into(),
            kind: CdnKind::Cdn,
            builtin: false,
            self_operated: true,
            enabled: true,
        }];
        let rules = vec![
            RuleDef {
                id: "hdr-name-wild".into(),
                provider: "my_cdn".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::Header,
                strength: EvidenceStrength::Strong,
                dedicated: false,
                values: vec!["x-mycdn-*".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
            RuleDef {
                id: "hdr-val-wild".into(),
                provider: "my_cdn".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::Header,
                strength: EvidenceStrength::Medium,
                dedicated: false,
                values: vec!["server: *myedge-?*".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
            RuleDef {
                id: "cname-multi-wild".into(),
                provider: "my_cdn".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::CnameSuffix,
                strength: EvidenceStrength::Strong,
                dedicated: false,
                values: vec!["*edge-*.mycdn.net".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
            RuleDef {
                id: "issuer-wild".into(),
                provider: "my_cdn".into(),
                kind: CdnKind::Cdn,
                signal: CdnSignal::TlsIssuer,
                strength: EvidenceStrength::Medium,
                dedicated: false,
                values: vec!["*MyCDN*CA*".into()],
                source: "custom".into(),
                note: String::new(),
                override_rule_id: None,
                enabled: true,
            },
        ];
        let matcher = CdnMatcher::compile(&providers, &rules, 1, 1);

        assert_eq!(matcher.match_header("X-MyCDN-Ray", "12345").len(), 1);
        assert!(matcher.match_header("X-Other", "12345").is_empty());
        assert_eq!(
            matcher.match_header("Server", "nginx/myedge-3/prod").len(),
            1
        );
        assert!(matcher.match_header("Server", "nginx/origin").is_empty());
        assert_eq!(
            matcher.match_cname_suffix("a.hk-edge-01.mycdn.net").len(),
            1
        );
        assert!(matcher.match_cname_suffix("a.origin.mycdn.net").is_empty());
        assert_eq!(matcher.match_tls_issuer("CN=MyCDN Edge CA G1").len(), 1);
    }
}
