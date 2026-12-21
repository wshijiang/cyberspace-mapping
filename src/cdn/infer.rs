//! Pure inference functions for endpoint-level and domain-level CDN classification.
use super::matcher::{CdnMatcher, parse_asn_number};
use super::model::{
    CdnEvidence, CdnFronting, CdnInference, CdnKind, CdnSignal, CdnStatus, EvidenceStrength,
    MAX_EVIDENCE, MAX_EXCERPT_BYTES, truncate_utf8,
};
use crate::web_detection::WebInference;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub(crate) struct EndpointInput<'a> {
    pub ip: Option<IpAddr>,
    pub asn: Option<&'a str>,
    pub tls_names: &'a [String],
    pub tls_issuer: Option<&'a str>,
    pub tls_default_cert: Option<&'a Value>,
    pub http_headers: &'a [(String, String)],
    pub web: Option<&'a WebInference>,
    pub ip_reverse_hint: Option<(&'a str, CdnKind)>,
    pub evaluated_at: i64,
}

#[derive(Default)]
struct ProviderBucket {
    kind: Option<CdnKind>,
    signals: BTreeMap<CdnSignal, EvidenceStrength>,
    dedicated_ip: bool,
    best_rank: u8,
}

fn push_evidence(list: &mut Vec<CdnEvidence>, item: CdnEvidence) {
    if list.len() >= MAX_EVIDENCE {
        return;
    }
    list.push(CdnEvidence {
        excerpt: truncate_utf8(&item.excerpt, MAX_EXCERPT_BYTES),
        ..item
    });
}

fn score_inference(
    mut evidence: Vec<CdnEvidence>,
    dedicated_providers: &BTreeSet<String>,
    header_only_check: bool,
    matcher: &CdnMatcher,
    evaluated_at: i64,
) -> CdnInference {
    let web_rev = crate::web_detection::RULESET_REVISION;
    if evidence.is_empty() {
        return CdnInference {
            status: CdnStatus::None,
            is_cdn: false,
            provider: None,
            providers: Vec::new(),
            kind: None,
            score: 0,
            signals: Vec::new(),
            layered: false,
            conflict: false,
            ip_provider: None,
            evidence: Vec::new(),
            range_revision: matcher.range_revision,
            rule_revision: matcher.rule_revision,
            web_ruleset_revision: web_rev,
            evaluated_at,
        };
    }

    // Detect layered CDN: dedicated IP hits provider A, header/body hits provider B != A.
    let mut layered = false;
    let dedicated_ip_provider = evidence
        .iter()
        .find(|e| e.signal == CdnSignal::IpRange && dedicated_providers.contains(&e.provider))
        .map(|e| e.provider.clone());
    if let Some(ip_prov) = &dedicated_ip_provider {
        for item in &mut evidence {
            if matches!(item.signal, CdnSignal::Header | CdnSignal::Body)
                && item.provider != *ip_prov
            {
                layered = true;
                if item.strength == EvidenceStrength::Strong {
                    item.strength = EvidenceStrength::Medium;
                }
            }
        }
    }

    // Group and deduplicate signals per provider (take highest strength per signal).
    let mut buckets: BTreeMap<String, ProviderBucket> = BTreeMap::new();
    let mut all_signals: BTreeSet<String> = BTreeSet::new();
    let mut ip_provider: Option<String> = None;
    for e in &evidence {
        all_signals.insert(e.signal.as_str().to_owned());
        let bucket = buckets
            .entry(e.provider.clone())
            .or_insert_with(|| ProviderBucket {
                best_rank: e.signal.tie_break_rank(),
                ..ProviderBucket::default()
            });
        bucket.kind = Some(e.kind);
        let entry = bucket.signals.entry(e.signal).or_insert(e.strength);
        if e.strength > *entry {
            *entry = e.strength;
        }
        if e.signal == CdnSignal::IpRange && dedicated_providers.contains(&e.provider) {
            bucket.dedicated_ip = true;
        }
        bucket.best_rank = bucket.best_rank.min(e.signal.tie_break_rank());

        if ip_provider.is_none()
            && e.kind.is_edge()
            && e.strength == EvidenceStrength::Strong
            && matches!(
                e.signal,
                CdnSignal::IpRange | CdnSignal::Header | CdnSignal::TlsName
            )
        {
            ip_provider = Some(e.provider.clone());
        }
    }

    // Compute scores; prefer edge providers over cloud_hosting when selecting primary.
    let mut scored: Vec<(String, CdnKind, i16, u8, bool)> = buckets
        .into_iter()
        .map(|(provider, bucket)| {
            let kind = bucket.kind.unwrap_or(CdnKind::CloudHosting);
            let mut sum: i16 = bucket.signals.values().map(|s| s.score()).sum();
            if bucket.dedicated_ip && sum < 80 {
                sum = 80;
            }
            let score = sum.clamp(0, 100);
            (provider, kind, score, bucket.best_rank, bucket.dedicated_ip)
        })
        .collect();

    // Sort: edge kinds first, then higher score, then lower tie-break rank, then provider name.
    scored.sort_by(|a, b| {
        b.1.is_edge()
            .cmp(&a.1.is_edge())
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| a.3.cmp(&b.3))
            .then_with(|| a.0.cmp(&b.0))
    });

    let (primary_provider, primary_kind, mut primary_score, _, _) = scored[0].clone();
    let providers: Vec<String> = scored
        .iter()
        .filter(|(_, k, _, _, _)| k.is_edge())
        .map(|(p, _, _, _, _)| p.clone())
        .collect();

    let mut conflict = false;
    let has_only_header_for_primary = evidence
        .iter()
        .filter(|e| e.provider == primary_provider)
        .all(|e| matches!(e.signal, CdnSignal::Header | CdnSignal::Body));
    let has_any_ip_or_asn = evidence.iter().any(|e| {
        matches!(
            e.signal,
            CdnSignal::IpRange | CdnSignal::Asn | CdnSignal::CnameSuffix
        )
    });
    if header_only_check
        && primary_kind.is_edge()
        && has_only_header_for_primary
        && !has_any_ip_or_asn
    {
        conflict = true;
        if primary_score >= 80 {
            primary_score = 79;
        }
    }

    let status = if !primary_kind.is_edge() {
        // General cloud hosting ASN is reference-only and never classified as CDN.
        CdnStatus::None
    } else if primary_score >= 80 {
        CdnStatus::Confirmed
    } else if primary_score >= 50 {
        CdnStatus::Likely
    } else if primary_score >= 20 {
        CdnStatus::Suspected
    } else {
        CdnStatus::None
    };

    let is_cdn = status.is_positive() && primary_kind.is_edge();

    evidence.truncate(MAX_EVIDENCE);

    CdnInference {
        status,
        is_cdn,
        provider: Some(primary_provider),
        providers: if providers.is_empty() {
            Vec::new()
        } else {
            providers
        },
        kind: Some(primary_kind),
        score: primary_score,
        signals: all_signals.into_iter().collect(),
        layered,
        conflict,
        ip_provider,
        evidence,
        range_revision: matcher.range_revision,
        rule_revision: matcher.rule_revision,
        web_ruleset_revision: web_rev,
        evaluated_at,
    }
}

/// Evaluate CDN classification for a single endpoint observation.
pub(crate) fn infer_endpoint(input: &EndpointInput<'_>, matcher: &CdnMatcher) -> CdnInference {
    let mut evidence: Vec<CdnEvidence> = Vec::new();
    let mut dedicated_providers: BTreeSet<String> = BTreeSet::new();

    if let Some(ip) = input.ip
        && let Some(rule) = matcher.match_ip(ip)
    {
        if rule.dedicated && rule.kind.is_edge() {
            dedicated_providers.insert(rule.provider.clone());
        }
        push_evidence(
            &mut evidence,
            CdnEvidence {
                provider: rule.provider.clone(),
                kind: rule.kind,
                signal: CdnSignal::IpRange,
                strength: rule.strength,
                rule_id: rule.id.clone(),
                field_path: "ip".to_owned(),
                excerpt: ip.to_string(),
            },
        );
    }

    if let Some(asn_raw) = input.asn
        && let Some(asn_num) = parse_asn_number(asn_raw)
    {
        for rule in matcher.match_asn(asn_num) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::Asn,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "asn".to_owned(),
                    excerpt: format!("AS{asn_num}"),
                },
            );
        }
    }

    // Standard TLS names and issuer.
    for name in input.tls_names.iter().take(64) {
        for rule in matcher.match_tls_name(name) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::TlsName,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "tls_names".to_owned(),
                    excerpt: name.clone(),
                },
            );
        }
    }
    if let Some(issuer) = input.tls_issuer {
        for rule in matcher.match_tls_issuer(issuer) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::TlsIssuer,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "tls_issuer".to_owned(),
                    excerpt: issuer.to_owned(),
                },
            );
        }
    }

    // Optional no-SNI default TLS certificate collected by scanner web_content engine.
    if let Some(cert) = input.tls_default_cert {
        if let Some(sans) = cert.get("san").and_then(Value::as_array) {
            for name in sans.iter().filter_map(Value::as_str).take(64) {
                for rule in matcher.match_tls_name(name) {
                    push_evidence(
                        &mut evidence,
                        CdnEvidence {
                            provider: rule.provider.clone(),
                            kind: rule.kind,
                            signal: CdnSignal::TlsName,
                            strength: rule.strength,
                            rule_id: rule.id.clone(),
                            field_path: "data.tls_default_cert.san".to_owned(),
                            excerpt: name.to_owned(),
                        },
                    );
                }
            }
        }
        if let Some(issuer) = cert.get("issuer").and_then(Value::as_str) {
            for rule in matcher.match_tls_issuer(issuer) {
                push_evidence(
                    &mut evidence,
                    CdnEvidence {
                        provider: rule.provider.clone(),
                        kind: rule.kind,
                        signal: CdnSignal::TlsIssuer,
                        strength: rule.strength,
                        rule_id: rule.id.clone(),
                        field_path: "data.tls_default_cert.issuer".to_owned(),
                        excerpt: issuer.to_owned(),
                    },
                );
            }
        }
    }

    // Match custom HTTP header rules (with wildcard support).
    for (name, value) in input.http_headers.iter().take(64) {
        for rule in matcher.match_header(name, value) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::Header,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: format!("http.headers.{}", name.to_ascii_lowercase()),
                    excerpt: if value.is_empty() {
                        name.clone()
                    } else {
                        format!("{name}: {value}")
                    },
                },
            );
        }
    }

    // Reuse HTTP header/body detections from web_detection.
    if let Some(web) = input.web {
        for tech in &web.technologies {
            if !matches!(tech.category.as_str(), "cdn" | "waf") {
                continue;
            }
            for ev in &tech.evidence {
                let Some((provider, category, strength_str)) =
                    crate::web_detection::cdn_rule_metadata(&ev.rule_id)
                else {
                    continue;
                };
                if matcher.provider(provider).is_some_and(|p| !p.enabled) {
                    continue;
                }
                let kind = matcher.provider(provider).map_or_else(
                    || {
                        if category == "waf" {
                            CdnKind::Waf
                        } else {
                            CdnKind::Cdn
                        }
                    },
                    |p| p.kind,
                );
                let strength = web_marker_strength(ev, tech, input.http_headers)
                    .or_else(|| EvidenceStrength::parse(strength_str))
                    .unwrap_or(EvidenceStrength::Medium);
                let signal = if ev.field_path.contains("body") {
                    CdnSignal::Body
                } else {
                    CdnSignal::Header
                };
                push_evidence(
                    &mut evidence,
                    CdnEvidence {
                        provider: provider.to_owned(),
                        kind,
                        signal,
                        strength,
                        rule_id: ev.rule_id.clone(),
                        field_path: ev.field_path.clone(),
                        excerpt: ev.excerpt.clone(),
                    },
                );
            }
        }
    }

    // Optional IP-level reverse hint (medium only, never feeds back into ip_provider).
    if let Some((provider, kind)) = input.ip_reverse_hint
        && kind.is_edge()
    {
        push_evidence(
            &mut evidence,
            CdnEvidence {
                provider: provider.to_owned(),
                kind,
                signal: CdnSignal::IpReverseHint,
                strength: EvidenceStrength::Medium,
                rule_id: "ip-reverse-hint".to_owned(),
                field_path: "ip".to_owned(),
                excerpt: format!("endpoint on IP matched {provider}"),
            },
        );
    }

    let mut inference = score_inference(
        evidence,
        &dedicated_providers,
        true,
        matcher,
        input.evaluated_at,
    );
    // Prevent reverse-hint feedback loops: ip_provider is derived solely from primary signals.
    if input.ip_reverse_hint.is_some()
        && !inference.evidence.iter().any(|e| {
            e.strength == EvidenceStrength::Strong
                && matches!(
                    e.signal,
                    CdnSignal::IpRange | CdnSignal::Header | CdnSignal::TlsName
                )
        })
    {
        inference.ip_provider = None;
    }
    inference
}

fn web_marker_strength(
    evidence: &crate::web_detection::WebEvidence,
    technology: &crate::web_detection::Technology,
    headers: &[(String, String)],
) -> Option<EvidenceStrength> {
    let has_header = |name: &str, valid: fn(&str) -> bool| {
        headers
            .iter()
            .take(64)
            .any(|(key, value)| key.eq_ignore_ascii_case(name) && valid(value.trim()))
    };
    let strong = match evidence.rule_id.as_str() {
        "cloudflare-markers" => has_header("cf-ray", valid_cloudflare_ray),
        "cloudfront-markers" => {
            has_header("via", valid_cloudfront_via)
                || valid_cloudfront_via(&evidence.excerpt)
                || (has_header("x-amz-cf-id", |value| !value.is_empty())
                    && has_header("x-amz-cf-pop", valid_cloudfront_pop)
                    && has_cloudfront_header_pair(technology))
        }
        _ => return None,
    };
    Some(if strong {
        EvidenceStrength::Strong
    } else {
        EvidenceStrength::Medium
    })
}

fn has_cloudfront_header_pair(technology: &crate::web_detection::Technology) -> bool {
    let cloudfront_paths = || {
        technology
            .evidence
            .iter()
            .filter(|item| item.rule_id == "cloudfront-markers")
            .filter_map(|item| item.field_path.rsplit_once('/'))
    };
    cloudfront_paths().any(|(parent, key)| {
        key.eq_ignore_ascii_case("x-amz-cf-id")
            && cloudfront_paths()
                .any(|(path, name)| path == parent && name.eq_ignore_ascii_case("x-amz-cf-pop"))
    })
}

fn valid_cloudfront_pop(value: &str) -> bool {
    value.split_once('-').is_some_and(|(site, node)| {
        !site.is_empty()
            && !node.is_empty()
            && site
                .bytes()
                .chain(node.bytes())
                .all(|byte| byte.is_ascii_alphanumeric())
    })
}

fn valid_cloudflare_ray(value: &str) -> bool {
    value.split_once('-').is_some_and(|(id, location)| {
        (16..=32).contains(&id.len())
            && id.bytes().all(|byte| byte.is_ascii_hexdigit())
            && location.len() == 3
            && location.bytes().all(|byte| byte.is_ascii_alphabetic())
    })
}

fn valid_cloudfront_via(value: &str) -> bool {
    value.split(',').any(|entry| {
        let mut parts = entry.split_ascii_whitespace();
        let (Some(version), Some(host), Some(comment), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let host = host.to_ascii_lowercase();
        let digits = |value: &str| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
        let valid_version = version.split_once('.').map_or_else(
            || digits(version),
            |(major, minor)| digits(major) && digits(minor),
        );
        valid_version
            && host.strip_suffix(".cloudfront.net").is_some_and(|label| {
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
            && comment.eq_ignore_ascii_case("(cloudfront)")
    })
}

/// Multi-view DNS dispersion summary derived from querying A/AAAA across resolvers x ECS subnets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GeoDispersionSummary {
    pub unique_prefixes: usize,
    pub unique_asns: usize,
    pub unique_countries: usize,
    pub matched_cdn_asn: bool,
    pub sample_subnets: usize,
}

/// Compute prefix/ASN/country dispersion from multi-view DNS resolved addresses.
pub(crate) fn compute_geo_dispersion(
    addresses: &[IpAddr],
    matcher: &CdnMatcher,
    maxmind: Option<&crate::maxmind::MaxMindState>,
    sample_subnets: usize,
) -> GeoDispersionSummary {
    let mut prefixes_v4: BTreeSet<u32> = BTreeSet::new();
    let mut prefixes_v6: BTreeSet<u64> = BTreeSet::new();
    let mut asns: BTreeSet<u32> = BTreeSet::new();
    let mut countries: BTreeSet<String> = BTreeSet::new();
    let mut matched_cdn_asn = false;

    for &ip in addresses {
        match ip {
            IpAddr::V4(v4) => {
                prefixes_v4.insert(u32::from(v4) & 0xFFFF_FF00);
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                let key = ((u64::from(segs[0])) << 32)
                    | ((u64::from(segs[1])) << 16)
                    | u64::from(segs[2]);
                prefixes_v6.insert(key);
            }
        }
        if let Some(mm) = maxmind {
            let intel = mm.lookup(ip);
            if let Some(asn_str) = intel.asn.as_deref()
                && let Some(asn_num) = parse_asn_number(asn_str)
            {
                asns.insert(asn_num);
                if matcher
                    .match_asn(asn_num)
                    .iter()
                    .any(|rule| rule.kind.is_edge())
                {
                    matched_cdn_asn = true;
                }
            }
            if let Some(country) = intel.country_code.as_deref()
                && !country.trim().is_empty()
            {
                countries.insert(country.trim().to_ascii_uppercase());
            }
        }
    }

    GeoDispersionSummary {
        unique_prefixes: prefixes_v4.len() + prefixes_v6.len(),
        unique_asns: asns.len(),
        unique_countries: countries.len(),
        matched_cdn_asn,
        sample_subnets,
    }
}

/// Evaluate CDN classification for a domain using its CNAME chain and resolved addresses.
pub(crate) fn infer_domain(
    domain: &str,
    cname_chain: &[String],
    addresses: &[IpAddr],
    ip_hints: &BTreeMap<IpAddr, (String, CdnKind)>,
    matcher: &CdnMatcher,
    evaluated_at: i64,
) -> (CdnInference, CdnFronting) {
    infer_domain_with_dispersion(
        domain,
        cname_chain,
        addresses,
        ip_hints,
        None,
        matcher,
        evaluated_at,
    )
}

/// Evaluate CDN classification for a domain, optionally incorporating multi-view DNS dispersion.
pub(crate) fn infer_domain_with_dispersion(
    domain: &str,
    cname_chain: &[String],
    addresses: &[IpAddr],
    ip_hints: &BTreeMap<IpAddr, (String, CdnKind)>,
    dispersion: Option<&GeoDispersionSummary>,
    matcher: &CdnMatcher,
    evaluated_at: i64,
) -> (CdnInference, CdnFronting) {
    if cname_chain.is_empty() && addresses.is_empty() {
        return (
            CdnInference::unknown(
                matcher.range_revision,
                matcher.rule_revision,
                crate::web_detection::RULESET_REVISION,
                evaluated_at,
            ),
            CdnFronting::None,
        );
    }

    let mut evidence: Vec<CdnEvidence> = Vec::new();
    let mut dedicated_providers: BTreeSet<String> = BTreeSet::new();

    for target in cname_chain.iter().take(8) {
        for rule in matcher.match_cname_suffix(target) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::CnameSuffix,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "cname".to_owned(),
                    excerpt: target.clone(),
                },
            );
        }
    }
    // Also check if the domain itself is a CDN suffix.
    if evidence.is_empty() {
        for rule in matcher.match_cname_suffix(domain) {
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::CnameSuffix,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "domain".to_owned(),
                    excerpt: domain.to_owned(),
                },
            );
        }
    }

    let mut cdn_addr_count = 0usize;
    for &addr in addresses {
        let mut addr_is_cdn = false;
        if let Some(rule) = matcher.match_ip(addr) {
            if rule.dedicated && rule.kind.is_edge() {
                dedicated_providers.insert(rule.provider.clone());
                addr_is_cdn = true;
            } else if rule.kind.is_edge() && rule.strength >= EvidenceStrength::Medium {
                addr_is_cdn = true;
            }
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: rule.provider.clone(),
                    kind: rule.kind,
                    signal: CdnSignal::IpRange,
                    strength: rule.strength,
                    rule_id: rule.id.clone(),
                    field_path: "addresses".to_owned(),
                    excerpt: addr.to_string(),
                },
            );
        } else if let Some((provider, kind)) = ip_hints.get(&addr)
            && kind.is_edge()
        {
            addr_is_cdn = true;
            push_evidence(
                &mut evidence,
                CdnEvidence {
                    provider: provider.clone(),
                    kind: *kind,
                    signal: CdnSignal::IpReverseHint,
                    strength: EvidenceStrength::Medium,
                    rule_id: "ip-reverse-hint".to_owned(),
                    field_path: "addresses".to_owned(),
                    excerpt: format!("{addr} ({provider})"),
                },
            );
        }
        if addr_is_cdn {
            cdn_addr_count += 1;
        }
    }

    if let Some(disp) = dispersion
        && disp.unique_prefixes >= 3
    {
        let strength = if disp.unique_countries >= 2 || disp.matched_cdn_asn {
            EvidenceStrength::Medium
        } else {
            EvidenceStrength::Weak
        };
        let target_provider = evidence
            .iter()
            .find(|e| e.kind.is_edge())
            .map(|e| (e.provider.clone(), e.kind))
            .unwrap_or_else(|| ("multi_view_cdn".to_owned(), CdnKind::Cdn));
        push_evidence(
            &mut evidence,
            CdnEvidence {
                provider: target_provider.0,
                kind: target_provider.1,
                signal: CdnSignal::GeoDispersion,
                strength,
                rule_id: "multi-view-dns-dispersion".to_owned(),
                field_path: "dns.client_subnet".to_owned(),
                excerpt: format!(
                    "prefixes={}, countries={}, asns={}, subnets={}",
                    disp.unique_prefixes,
                    disp.unique_countries,
                    disp.unique_asns,
                    disp.sample_subnets
                ),
            },
        );
    }

    let fronting = if addresses.is_empty() || cdn_addr_count == 0 {
        CdnFronting::None
    } else if cdn_addr_count == addresses.len() {
        CdnFronting::Full
    } else {
        CdnFronting::Partial
    };

    let inference = score_inference(evidence, &dedicated_providers, false, matcher, evaluated_at);
    (inference, fronting)
}

/// Extract optional `tls_default_cert` emitted by scanner `web_content` engine.
pub(crate) fn extract_tls_default_cert(data: Option<&Value>) -> Option<&Value> {
    let items = data?.get("evidence")?.as_array()?;
    items.iter().find_map(|item| {
        (item.get("module").and_then(Value::as_str) == Some("web_assets"))
            .then(|| item.pointer("/result/tls_default_cert"))
            .flatten()
    })
}

/// Extract HTTP response headers from observation `data` for custom header rule matching.
pub(crate) fn extract_http_headers(data: Option<&Value>) -> Vec<(String, String)> {
    const MAX_HEADERS: usize = 64;
    fn collect_from(
        response: &serde_json::Map<String, Value>,
        out: &mut Vec<(String, String)>,
        max_headers: usize,
    ) {
        let Some(fields) = response.get("headers").and_then(Value::as_object) else {
            return;
        };
        for (name, value) in fields {
            if out.len() >= max_headers {
                break;
            }
            if let Some(text) = value.as_str() {
                out.push((name.clone(), text.to_owned()));
            } else if let Some(arr) = value.as_array() {
                for item in arr.iter().filter_map(Value::as_str) {
                    if out.len() >= max_headers {
                        break;
                    }
                    out.push((name.clone(), item.to_owned()));
                }
            }
        }
    }

    let Some(data) = data else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some(items) = data.get("evidence").and_then(Value::as_array) {
        for item in items.iter().take(32) {
            let module = item.get("module").and_then(Value::as_str).unwrap_or("");
            if !matches!(module, "http" | "https" | "doh") {
                continue;
            }
            if let Some(response) = item.pointer("/result/response").and_then(Value::as_object) {
                collect_from(response, &mut out, MAX_HEADERS);
            }
            if out.len() >= MAX_HEADERS {
                break;
            }
        }
    }
    if out.is_empty()
        && data.get("schema_version").is_none()
        && let Some(response) = data.pointer("/result/response").and_then(Value::as_object)
    {
        collect_from(response, &mut out, MAX_HEADERS);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web_detection::{Technology, WebEvidence};
    use serde::Deserialize;

    #[test]
    fn equal_scores_prefer_asn_over_tls_evidence() {
        let evidence = |provider: &str, signal| CdnEvidence {
            provider: provider.into(),
            kind: CdnKind::Cdn,
            signal,
            strength: EvidenceStrength::Strong,
            rule_id: String::new(),
            field_path: String::new(),
            excerpt: String::new(),
        };
        let result = score_inference(
            vec![
                evidence("a-tls", CdnSignal::TlsName),
                evidence("z-asn", CdnSignal::Asn),
            ],
            &BTreeSet::new(),
            false,
            &CdnMatcher::builtin(),
            0,
        );
        assert_eq!(result.provider.as_deref(), Some("z-asn"));
        assert_eq!(result.providers, ["z-asn", "a-tls"]);
    }

    #[derive(Deserialize)]
    struct Fixture {
        name: String,
        kind: String,
        #[serde(default)]
        ip: Option<String>,
        #[serde(default)]
        asn: Option<String>,
        #[serde(default)]
        tls_names: Vec<String>,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default)]
        cname_chain: Vec<String>,
        #[serde(default)]
        addresses: Vec<String>,
        expected_is_cdn: bool,
        expected_status: String,
        expected_provider: String,
        expected_kind: String,
    }

    #[test]
    fn fixtures_match_expected_classification() {
        let matcher = CdnMatcher::builtin();
        let fixtures: Vec<Fixture> = serde_json::from_str(include_str!("fixtures.json")).unwrap();
        for f in fixtures {
            let res = if f.kind == "endpoint" {
                let ip = f.ip.as_deref().map(|s| s.parse().unwrap());
                infer_endpoint(
                    &EndpointInput {
                        ip,
                        asn: f.asn.as_deref(),
                        tls_names: &f.tls_names,
                        tls_issuer: None,
                        tls_default_cert: None,
                        http_headers: &[],
                        web: None,
                        ip_reverse_hint: None,
                        evaluated_at: 1_000,
                    },
                    &matcher,
                )
            } else {
                let addrs: Vec<IpAddr> = f.addresses.iter().map(|s| s.parse().unwrap()).collect();
                infer_domain(
                    f.domain.as_deref().unwrap_or_default(),
                    &f.cname_chain,
                    &addrs,
                    &BTreeMap::new(),
                    &matcher,
                    1_000,
                )
                .0
            };
            assert_eq!(res.is_cdn, f.expected_is_cdn, "fixture {}", f.name);
            assert_eq!(res.status.as_str(), f.expected_status, "fixture {}", f.name);
            assert_eq!(
                res.provider.as_deref(),
                Some(f.expected_provider.as_str()),
                "fixture {}",
                f.name
            );
            assert_eq!(
                res.kind.map(|k| k.as_str()),
                Some(f.expected_kind.as_str()),
                "fixture {}",
                f.name
            );
        }
    }

    #[test]
    fn layered_and_conflict_and_reverse_hint_rules() {
        let matcher = CdnMatcher::builtin();
        let cf_web = WebInference {
            status: "identified".into(),
            inference_scope: "ip_endpoint".into(),
            technologies: vec![Technology {
                id: "cloudfront".into(),
                name: "Amazon CloudFront".into(),
                category: "cdn".into(),
                version: None,
                version_conflict: false,
                confidence: "high".into(),
                basis: "response_marker".into(),
                usage: "response_marker".into(),
                evidence: vec![WebEvidence {
                    rule_id: "cloudfront-markers".into(),
                    module: "https".into(),
                    field_path: "/data/evidence/0/result/response/headers/via".into(),
                    excerpt: "1.1 example.cloudfront.net (CloudFront)".into(),
                    observation_ref: None,
                }],
            }],
            truncated: false,
            ruleset_revision: crate::web_detection::RULESET_REVISION,
            ruleset_version: crate::web_detection::RULESET_VERSION.into(),
            observed_at: Some(1_000),
            stale: false,
        };

        // Dedicated Cloudflare IP + CloudFront header => layered, primary = cloudflare.
        let layered = infer_endpoint(
            &EndpointInput {
                ip: Some("104.16.132.229".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &[],
                web: Some(&cf_web),
                ip_reverse_hint: None,
                evaluated_at: 1_000,
            },
            &matcher,
        );
        assert!(layered.layered);
        assert_eq!(layered.provider.as_deref(), Some("cloudflare"));
        assert_eq!(layered.status, CdnStatus::Confirmed);

        // Only header hit on unknown IP => conflict, capped at likely.
        let conflict = infer_endpoint(
            &EndpointInput {
                ip: Some("203.0.113.5".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &[],
                web: Some(&cf_web),
                ip_reverse_hint: None,
                evaluated_at: 1_000,
            },
            &matcher,
        );
        assert!(conflict.conflict);
        assert_eq!(conflict.status, CdnStatus::Likely);
        assert!(conflict.score < 80);

        // Reverse hint alone never feeds back into ip_provider.
        let hinted = infer_endpoint(
            &EndpointInput {
                ip: Some("203.0.113.9".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &[],
                web: None,
                ip_reverse_hint: Some(("aliyun_cdn", CdnKind::Cdn)),
                evaluated_at: 1_000,
            },
            &matcher,
        );
        assert_eq!(hinted.status, CdnStatus::Suspected);
        assert!(hinted.ip_provider.is_none());

        // Custom HTTP header wildcard rule hits via EndpointInput::http_headers and extract_http_headers.
        let custom_providers = vec![super::super::model::ProviderDef {
            id: "corp_cdn".into(),
            name: "Corp CDN".into(),
            kind: CdnKind::Cdn,
            builtin: false,
            self_operated: true,
            enabled: true,
        }];
        let custom_rules = vec![super::super::model::RuleDef {
            id: "custom-hdr".into(),
            provider: "corp_cdn".into(),
            kind: CdnKind::Cdn,
            signal: CdnSignal::Header,
            strength: EvidenceStrength::Strong,
            dedicated: false,
            values: vec!["x-corp-*: *edge*".into()],
            source: "custom".into(),
            note: String::new(),
            override_rule_id: None,
            enabled: true,
        }];
        let custom_matcher = CdnMatcher::compile(&custom_providers, &custom_rules, 1, 1);
        let obs_data = serde_json::json!({
            "schema_version": 2,
            "evidence": [{
                "module": "https",
                "result": {
                    "response": {
                        "headers": {
                            "X-Corp-Node": "bj-edge-01"
                        }
                    }
                }
            }]
        });
        let headers = extract_http_headers(Some(&obs_data));
        let hdr_hit = infer_endpoint(
            &EndpointInput {
                ip: Some("203.0.113.55".parse().unwrap()),
                asn: None,
                tls_names: &[],
                tls_issuer: None,
                tls_default_cert: None,
                http_headers: &headers,
                web: None,
                ip_reverse_hint: None,
                evaluated_at: 1_000,
            },
            &custom_matcher,
        );
        assert_eq!(hdr_hit.provider.as_deref(), Some("corp_cdn"));
        assert!(hdr_hit.is_cdn);
        assert!(hdr_hit.signals.contains(&"header".to_owned()));
    }

    #[test]
    fn domain_fronting_partial_full_and_unknown() {
        let matcher = CdnMatcher::builtin();
        let (unknown, fronting) =
            infer_domain("a.example", &[], &[], &BTreeMap::new(), &matcher, 1);
        assert_eq!(unknown.status, CdnStatus::Unknown);
        assert_eq!(fronting, CdnFronting::None);

        let (partial_inf, partial_front) = infer_domain(
            "a.example",
            &[],
            &[
                "104.16.132.229".parse().unwrap(),
                "203.0.113.10".parse().unwrap(),
            ],
            &BTreeMap::new(),
            &matcher,
            1,
        );
        assert!(partial_inf.is_cdn);
        assert_eq!(partial_front, CdnFronting::Partial);

        let (full_inf, full_front) = infer_domain(
            "a.example",
            &[],
            &["104.16.132.229".parse().unwrap()],
            &BTreeMap::new(),
            &matcher,
            1,
        );
        assert_eq!(full_inf.status, CdnStatus::Confirmed);
        assert_eq!(full_front, CdnFronting::Full);
    }

    #[test]
    fn multi_view_dns_dispersion_scores_medium_and_weak() {
        let matcher = CdnMatcher::builtin();
        let addrs: Vec<IpAddr> = vec![
            "198.51.100.1".parse().unwrap(),
            "203.0.113.2".parse().unwrap(),
            "192.0.2.3".parse().unwrap(),
        ];
        let base_disp = compute_geo_dispersion(&addrs, &matcher, None, 4);
        assert_eq!(base_disp.unique_prefixes, 3);

        let (weak_inf, _) = infer_domain_with_dispersion(
            "gslb.example.com",
            &[],
            &addrs,
            &BTreeMap::new(),
            Some(&base_disp),
            &matcher,
            1,
        );
        assert!(!weak_inf.is_cdn);
        assert!(weak_inf.signals.contains(&"geo_dispersion".to_owned()));
        assert_eq!(weak_inf.score, 10);

        let geo_disp = GeoDispersionSummary {
            unique_prefixes: 4,
            unique_asns: 2,
            unique_countries: 3,
            matched_cdn_asn: false,
            sample_subnets: 4,
        };
        let (med_inf, _) = infer_domain_with_dispersion(
            "edge.example.com",
            &[],
            &addrs,
            &BTreeMap::new(),
            Some(&geo_disp),
            &matcher,
            1,
        );
        assert_eq!(med_inf.status, CdnStatus::Suspected);
        assert_eq!(med_inf.score, 35);
    }
}
