use std::net::IpAddr;

use serde::{Deserialize, Serialize};

pub const DNS_RECORD_TYPES: [&str; 12] = [
    "A", "AAAA", "CNAME", "NS", "MX", "PTR", "SRV", "TXT", "CAA", "SOA", "SVCB", "HTTPS",
];

/// A DNS response as reported by a scanner.  This is deliberately separate
/// from endpoint observations: DNS has no mandatory IP or port and a single
/// response can contain several resource records.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DnsObservation {
    pub observed_at: i64,
    pub question: DnsQuestion,
    pub response_code: String,
    #[serde(default)]
    pub authoritative: bool,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub dnssec_authenticated: bool,
    #[serde(default)]
    pub answers: Vec<DnsAnswer>,
    #[serde(default)]
    pub authority: Vec<DnsAnswer>,
    #[serde(default)]
    pub additional: Vec<DnsAnswer>,
    pub resolver_ip: Option<String>,
    #[serde(default)]
    pub resolver_id: Option<String>,
    #[serde(default)]
    pub resolver_label: Option<String>,
    #[serde(default)]
    pub resolver_port: Option<u16>,
    pub resolver_transport: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_subnet: Option<String>,
    pub latency_ms: Option<u32>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DnsQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    #[serde(default = "default_dns_class")]
    pub class: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DnsAnswer {
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
    pub ttl: u32,
    pub priority: Option<u16>,
    pub weight: Option<u16>,
    pub port: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SvcbHint {
    pub record_type: String,
    pub priority: u16,
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6hints: Vec<String>,
}

/// Parse RFC 9460 `HTTPS` / `SVCB` presentation RDATA (`priority target [params...]`)
/// into structured target, ALPN, port, and IP hints.
pub fn parse_svcb_rdata(record_type: &str, value: &str) -> Option<SvcbHint> {
    let record_type = record_type.trim().to_ascii_uppercase();
    if !matches!(record_type.as_str(), "HTTPS" | "SVCB") {
        return None;
    }
    let mut parts = value.split_whitespace();
    let priority: u16 = parts.next()?.parse().ok()?;
    let raw_target = parts.next()?;
    let target = if raw_target == "." {
        ".".to_owned()
    } else {
        canonical_domain(raw_target).unwrap_or_else(|_| raw_target.trim_end_matches('.').to_owned())
    };
    let mut alpn = Vec::new();
    let mut port = None;
    let mut ipv4hints = Vec::new();
    let mut ipv6hints = Vec::new();
    for token in parts {
        let Some((key, raw_val)) = token.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = raw_val.trim().trim_matches('"');
        match key.as_str() {
            "alpn" => {
                for item in val.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if !alpn.iter().any(|existing| existing == item) {
                        alpn.push(item.to_owned());
                    }
                }
            }
            "port" => {
                if let Ok(parsed) = val.parse::<u16>()
                    && parsed > 0
                {
                    port = Some(parsed);
                }
            }
            "ipv4hint" => {
                for raw_ip in val.split(',').map(str::trim) {
                    if let Ok(IpAddr::V4(ip)) = raw_ip.parse::<IpAddr>() {
                        let s = ip.to_string();
                        if !ipv4hints.contains(&s) {
                            ipv4hints.push(s);
                        }
                    }
                }
            }
            "ipv6hint" => {
                for raw_ip in val.split(',').map(str::trim) {
                    if let Ok(IpAddr::V6(ip)) = raw_ip.parse::<IpAddr>() {
                        let s = ip.to_string();
                        if !ipv6hints.contains(&s) {
                            ipv6hints.push(s);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(SvcbHint {
        record_type,
        priority,
        target,
        alpn,
        port,
        ipv4hints,
        ipv6hints,
    })
}

/// Extract ordered, cycle-safe CNAME chain for `domain` from a batch of DNS observations.
pub fn extract_cname_chain(domain: &str, observations: &[DnsObservation]) -> Vec<String> {
    let mut direct: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for obs in observations
        .iter()
        .filter(|obs| obs.response_code.eq_ignore_ascii_case("NOERROR"))
    {
        let mut current_owner = canonical_domain(&obs.question.name).unwrap_or_else(|_| {
            obs.question
                .name
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        });
        for ans in obs
            .answers
            .iter()
            .filter(|ans| ans.record_type.eq_ignore_ascii_case("CNAME"))
        {
            if let Ok(target) = canonical_domain(&ans.value)
                && target != current_owner
            {
                direct
                    .entry(current_owner.clone())
                    .or_insert_with(|| target.clone());
                current_owner = target;
            }
        }
    }
    let mut chain = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = canonical_domain(domain)
        .unwrap_or_else(|_| domain.trim().trim_end_matches('.').to_ascii_lowercase());
    seen.insert(current.clone());
    while let Some(next) = direct.get(&current) {
        if !seen.insert(next.clone()) || chain.len() >= 16 {
            break;
        }
        chain.push(next.clone());
        current = next.clone();
    }
    chain
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CanonicalDnsRecord {
    pub id: String,
    pub domain: String,
    pub record_type: String,
    pub value: String,
    pub canonical_rdata: String,
    pub ip: Option<String>,
    pub target_domain: Option<String>,
    pub ttl: u32,
    pub priority: Option<u16>,
    pub weight: Option<u16>,
    pub port: Option<u16>,
}

fn default_dns_class() -> String {
    "IN".to_owned()
}

pub fn canonical_domain(value: &str) -> Result<String, String> {
    canonical_name(value, false)
}

// DNS presentation names may contain escaped octets that are not hostname
// characters. Decode before applying wire limits, and emit one stable, escaped
// representation. Such evidence must not widen the scan-target grammar.
fn canonical_record_domain(value: &str) -> Result<String, String> {
    let value = value.trim_start();
    let trimmed = value.trim_end();
    // A final escaped space is part of the last DNS label, rather than outer
    // formatting whitespace. Canonical output uses its decimal octet escape.
    let escaped_tail = trimmed
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'\\')
        .count()
        % 2
        == 1;
    let value = if escaped_tail && trimmed.len() < value.len() {
        &value[..trimmed.len()
            + value[trimmed.len()..]
                .chars()
                .next()
                .map_or(0, char::len_utf8)]
    } else {
        trimmed
    };
    if value == "." {
        return Ok(".".into());
    }
    if value.is_empty() || value.len() > 1020 {
        return Err("DNS record name exceeds presentation bounds".into());
    }
    let bytes = value.as_bytes();
    let mut labels = Vec::new();
    let mut label = Vec::new();
    let mut position = 0;
    let mut wire_length = 1;
    while position < bytes.len() {
        let mut byte = bytes[position];
        position += 1;
        if byte == b'.' {
            if label.is_empty() {
                return Err("DNS record name contains an empty label".into());
            }
            wire_length += label.len() + 1;
            labels.push(std::mem::take(&mut label));
            continue;
        }
        if byte == b'\\' {
            byte = *bytes
                .get(position)
                .ok_or("DNS record name ends with an escape")?;
            position += 1;
            if byte.is_ascii_digit() {
                let digits = bytes
                    .get(position - 1..position + 2)
                    .filter(|digits| digits.iter().all(u8::is_ascii_digit))
                    .ok_or("DNS record name requires a three-digit octet escape")?;
                let octet = u16::from(digits[0] - b'0') * 100
                    + u16::from(digits[1] - b'0') * 10
                    + u16::from(digits[2] - b'0');
                byte = u8::try_from(octet).map_err(|_| "DNS record octet escape exceeds 255")?;
                position += 2;
            } else if !byte.is_ascii_graphic() && byte != b' ' {
                return Err("DNS record name contains an invalid escape".into());
            }
        } else if byte == b'*' && label.is_empty() {
            // Hickory's ASCII name formatter leaves a leading wildcard '*' unescaped.
            // Accept it as record evidence and emit its canonical decimal escape.
        } else if !byte.is_ascii_alphanumeric() && !matches!(byte, b'-' | b'_') {
            return Err("DNS record name contains an unescaped octet".into());
        }
        label.push(byte.to_ascii_lowercase());
        if label.len() > 63 {
            return Err("DNS record label exceeds 63 octets".into());
        }
    }
    if !label.is_empty() {
        wire_length += label.len() + 1;
        labels.push(label);
    }
    if wire_length > 255 {
        return Err("DNS record name exceeds 255 wire octets".into());
    }
    let mut canonical = String::new();
    for label in labels {
        if !canonical.is_empty() {
            canonical.push('.');
        }
        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                canonical.push(char::from(byte));
            } else {
                canonical.push_str(&format!("\\{byte:03}"));
            }
        }
    }
    Ok(canonical)
}

fn canonical_name(value: &str, allow_underscore: bool) -> Result<String, String> {
    let value = value.trim();
    let value = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 {
        return Err("DNS domain must contain 1 to 253 octets without the root dot".to_owned());
    }
    let labels = value.split('.').collect::<Vec<_>>();
    let wire_length = 1 + labels.iter().map(|label| 1 + label.len()).sum::<usize>();
    if wire_length > 255
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || byte == b'-'
                        || (allow_underscore && byte == b'_')
                })
                || label.starts_with('-')
                || label.ends_with('-')
        })
    {
        return Err(format!("invalid DNS domain '{value}'"));
    }
    Ok(value)
}

pub fn canonical_scan_domain(value: &str) -> Result<String, String> {
    let value = canonical_domain(value)?;
    if !value.contains('.') {
        return Err("DNS scan domain must contain at least two labels separated by '.'".to_owned());
    }
    Ok(value)
}

pub fn canonical_record_type(value: &str) -> Result<String, String> {
    let value = value.trim().to_ascii_uppercase();
    if !DNS_RECORD_TYPES.contains(&value.as_str()) {
        return Err(format!("unsupported DNS record type '{value}'"));
    }
    Ok(value)
}

impl DnsObservation {
    pub fn normalize(mut self) -> Result<Self, String> {
        if self.observed_at <= 0 {
            return Err("DNS observation observed_at must be a Unix epoch millisecond".to_owned());
        }
        self.question.name = canonical_domain(&self.question.name)?;
        self.question.record_type = canonical_record_type(&self.question.record_type)?;
        self.question.class = self.question.class.trim().to_ascii_uppercase();
        if self.question.class != "IN" {
            return Err("only IN DNS class is supported".to_owned());
        }
        self.response_code = self.response_code.trim().to_ascii_uppercase();
        if !matches!(
            self.response_code.as_str(),
            "NOERROR" | "NXDOMAIN" | "SERVFAIL" | "REFUSED" | "FORMERR" | "NOTIMP" | "TIMEOUT"
        ) {
            return Err(format!(
                "unsupported DNS response code '{}'",
                self.response_code
            ));
        }
        if let Some(resolver_ip) = self.resolver_ip.as_deref() {
            self.resolver_ip = Some(
                resolver_ip
                    .parse::<IpAddr>()
                    .map_err(|_| "resolver_ip must be an IP address".to_owned())?
                    .to_string(),
            );
        }
        self.resolver_id = self
            .resolver_id
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        if self.resolver_id.as_deref().is_some_and(|value| {
            value.len() > 64
                || !value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        }) {
            return Err(
                "DNS resolver_id must contain up to 64 letters, numbers, - or _".to_owned(),
            );
        }
        self.resolver_label = self
            .resolver_label
            .as_deref()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        if self
            .resolver_label
            .as_deref()
            .is_some_and(|value| value.len() > 128)
        {
            return Err("DNS resolver_label must contain up to 128 characters".to_owned());
        }
        if self.resolver_port == Some(0) {
            return Err("DNS resolver_port must be between 1 and 65535".to_owned());
        }
        self.resolver_transport = self
            .resolver_transport
            .as_deref()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty());
        if self
            .resolver_transport
            .as_deref()
            .is_some_and(|value| !matches!(value, "udp" | "tcp" | "dot" | "doh" | "doq" | "system"))
        {
            return Err("unsupported DNS resolver transport".to_owned());
        }
        self.client_subnet = match self
            .client_subnet
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            Some(raw) => {
                let net: ipnet::IpNet = raw
                    .parse()
                    .map_err(|_| format!("invalid DNS client_subnet CIDR: {raw}"))?;
                Some(net.trunc().to_string())
            }
            None => None,
        };
        for answer in self
            .answers
            .iter_mut()
            .chain(self.authority.iter_mut())
            .chain(self.additional.iter_mut())
        {
            normalize_answer(answer)?;
        }
        Ok(self)
    }

    pub fn answer_records(
        &self,
        tenant_id: &str,
        dns_view_id: &str,
    ) -> Result<Vec<CanonicalDnsRecord>, String> {
        self.answers
            .iter()
            .map(|answer| {
                CanonicalDnsRecord::from_answer(
                    tenant_id,
                    dns_view_id,
                    &self.question.name,
                    &self.question.class,
                    answer,
                )
            })
            .collect()
    }
}

impl CanonicalDnsRecord {
    fn from_answer(
        tenant_id: &str,
        dns_view_id: &str,
        domain: &str,
        class: &str,
        answer: &DnsAnswer,
    ) -> Result<Self, String> {
        let record_type = canonical_record_type(&answer.record_type)?;
        let (value, canonical_rdata, ip, target_domain) = canonical_rdata(&record_type, answer)?;
        let identity = format!(
            "dns-record-v1\0{}\0{}\0{}\0{}\0{}\0{}",
            tenant_id, dns_view_id, domain, class, record_type, canonical_rdata
        );
        let id = openssl::sha::sha256(identity.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            id,
            domain: domain.to_owned(),
            record_type,
            value,
            canonical_rdata,
            ip,
            target_domain,
            ttl: answer.ttl,
            priority: answer.priority,
            weight: answer.weight,
            port: answer.port,
        })
    }
}

fn normalize_answer(answer: &mut DnsAnswer) -> Result<(), String> {
    let record_type = canonical_record_type(&answer.record_type)?;
    answer.record_type = record_type.clone();
    let (value, _, _, _) = canonical_rdata(&record_type, answer)?;
    answer.value = value;
    Ok(())
}

fn canonical_rdata(
    record_type: &str,
    answer: &DnsAnswer,
) -> Result<(String, String, Option<String>, Option<String>), String> {
    match record_type {
        "A" | "AAAA" => {
            let ip = answer
                .value
                .trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("{record_type} value must be an IP address"))?;
            if (record_type == "A" && !ip.is_ipv4()) || (record_type == "AAAA" && !ip.is_ipv6()) {
                return Err(format!("{record_type} value has the wrong address family"));
            }
            let value = ip.to_string();
            Ok((value.clone(), value.clone(), Some(value), None))
        }
        "CNAME" | "NS" | "PTR" => {
            let target = canonical_record_domain(&answer.value)?;
            let target_domain = canonical_name(&target, true).ok();
            Ok((target.clone(), target, None, target_domain))
        }
        "MX" => {
            let priority = answer
                .priority
                .ok_or_else(|| "MX record requires priority".to_owned())?;
            let target = canonical_record_domain(&answer.value)?;
            let target_domain = canonical_name(&target, true).ok();
            Ok((
                target.clone(),
                format!("priority={priority};target={target}"),
                None,
                target_domain,
            ))
        }
        "SRV" => {
            let priority = answer
                .priority
                .ok_or_else(|| "SRV record requires priority".to_owned())?;
            let weight = answer
                .weight
                .ok_or_else(|| "SRV record requires weight".to_owned())?;
            let port = answer
                .port
                .ok_or_else(|| "SRV record requires port".to_owned())?;
            let target = canonical_record_domain(&answer.value)?;
            let target_domain = canonical_name(&target, true).ok();
            Ok((
                target.clone(),
                format!("priority={priority};weight={weight};port={port};target={target}"),
                None,
                target_domain,
            ))
        }
        "TXT" => {
            // RFC 1035 permits empty or whitespace-only TXT character-strings
            // (e.g. single-octet wire RDATA 0x00), which occur in real zones.
            let value = answer.value.trim().to_owned();
            Ok((value.clone(), value, None, None))
        }
        // For RDATA that is not modelled into typed fields, preserve the scanner's
        // canonical wire/text representation unchanged except surrounding space.
        _ => {
            let value = answer.value.trim().to_owned();
            if value.is_empty() {
                return Err(format!("{record_type} value must not be empty"));
            }
            Ok((value.clone(), value, None, None))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_names_accept_underscores_and_service_unavailability_without_expanding_scan_targets() {
        for (kind, value, expected_target) in [
            ("MX", "_dc-mx.Example.COM.", Some("_dc-mx.example.com")),
            ("MX", ".", None),
            ("SRV", ".", None),
            (
                "CNAME",
                "_service.example.com",
                Some("_service.example.com"),
            ),
        ] {
            let mut answer = DnsAnswer {
                record_type: kind.into(),
                value: value.into(),
                ttl: 60,
                priority: Some(0),
                weight: Some(0),
                port: Some(0),
            };
            normalize_answer(&mut answer).unwrap();
            // Normalization must remain idempotent before ES record creation.
            normalize_answer(&mut answer).unwrap();
            let record = CanonicalDnsRecord::from_answer(
                "default",
                "resolver",
                "example.com",
                "IN",
                &answer,
            )
            .unwrap();
            assert_eq!(record.target_domain.as_deref(), expected_target);
            assert!(canonical_scan_domain(&answer.value).is_err());
        }
        for invalid in [
            "",
            "bad..example",
            "bad name.example",
            "a.example..",
            "bad/label.example",
        ] {
            assert!(canonical_record_domain(invalid).is_err(), "{invalid}");
        }
        assert!(canonical_record_domain(&format!("{}.example", "a".repeat(64))).is_err());
        assert!(canonical_record_domain(&format!("{}.example", "a".repeat(254))).is_err());
    }

    #[test]
    fn escaped_record_names_are_evidence_and_do_not_expand_hostname_targets() {
        for (value, expected, target) in [
            (r"\~", r"\126", None),
            (r"\126.", r"\126", None),
            (r"a\.b.Example.", r"a\046b.example", None),
            (r"\000.Example", r"\000.example", None),
            (r"\255.Example", r"\255.example", None),
            (r"a\ b.Example", r"a\032b.example", None),
            (r"a\ ", r"a\032", None),
            ("*.Example.COM.", r"\042.example.com", None),
            (
                r"\065PI.Example.COM.",
                "api.example.com",
                Some("api.example.com"),
            ),
        ] {
            for kind in ["CNAME", "NS", "PTR", "MX", "SRV"] {
                let mut answer = DnsAnswer {
                    record_type: kind.into(),
                    value: value.into(),
                    ttl: 60,
                    priority: Some(0),
                    weight: Some(0),
                    port: Some(0),
                };
                normalize_answer(&mut answer).unwrap();
                assert_eq!(answer.value, expected);
                normalize_answer(&mut answer).unwrap();
                let record = CanonicalDnsRecord::from_answer(
                    "default",
                    "resolver",
                    "example.com",
                    "IN",
                    &answer,
                )
                .unwrap();
                assert_eq!(record.value, expected);
                assert_eq!(record.target_domain.as_deref(), target);
                if target.is_none() {
                    assert!(canonical_scan_domain(&record.value).is_err());
                }
            }
        }
        for invalid in [r"bad\", r"bad\12", r"bad\256", r"bad\1xx", "bad..name"] {
            assert!(canonical_record_domain(invalid).is_err(), "{invalid}");
        }
        assert!(canonical_record_domain(&r"\126".repeat(63)).is_ok());
        assert!(canonical_record_domain(&r"\126".repeat(64)).is_err());
    }

    #[test]
    fn canonicalizes_domains_and_target_records() {
        assert_eq!(
            canonical_domain(" API.Example.COM. ").unwrap(),
            "api.example.com"
        );
        let observation = DnsObservation {
            observed_at: 1,
            question: DnsQuestion {
                name: "api.example.com.".into(),
                record_type: "mx".into(),
                class: "in".into(),
            },
            response_code: "noerror".into(),
            authoritative: false,
            truncated: false,
            dnssec_authenticated: false,
            answers: vec![DnsAnswer {
                record_type: "mx".into(),
                value: "MAIL.example.com.".into(),
                ttl: 300,
                priority: Some(10),
                weight: None,
                port: None,
            }],
            authority: vec![],
            additional: vec![],
            resolver_ip: Some("192.0.2.53".into()),
            resolver_id: Some("resolver-a".into()),
            resolver_label: Some("Resolver A".into()),
            resolver_port: Some(53),
            resolver_transport: Some("UDP".into()),
            client_subnet: None,
            latency_ms: Some(23),
        }
        .normalize()
        .unwrap();
        assert_eq!(observation.answers[0].value, "mail.example.com");
        let record = observation
            .answer_records("default", "resolver-a")
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            record.canonical_rdata,
            "priority=10;target=mail.example.com"
        );
        assert_eq!(record.target_domain.as_deref(), Some("mail.example.com"));
    }

    #[test]
    fn scan_domains_require_dot_separation_and_obey_wire_limits() {
        let label_63 = "a".repeat(63);
        let maximum = format!(
            "{label_63}.{}.{}.{}",
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        let oversized_name = format!(
            "{label_63}.{}.{}.{}",
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );

        assert!(canonical_scan_domain("a").is_err());
        assert_eq!(canonical_scan_domain("A.Example.").unwrap(), "a.example");
        assert_eq!(maximum.len(), 253);
        assert!(canonical_scan_domain(&maximum).is_ok());
        assert!(canonical_scan_domain(&oversized_name).is_err());
        assert!(canonical_scan_domain(&format!("{}.example", "a".repeat(64))).is_err());
        assert!(canonical_scan_domain("a.example..").is_err());
        for bad in [
            "",
            "   ",
            "\0.example",
            "a b.example",
            "中文.example",
            "*.example.com",
        ] {
            assert!(
                canonical_scan_domain(bad).is_err(),
                "expected {bad:?} to fail"
            );
        }
    }

    #[test]
    fn client_subnet_normalizes_empty_and_rejects_invalid_values() {
        let base = DnsObservation {
            observed_at: 1_700_000_000_000,
            question: DnsQuestion {
                name: "cdn.example.com".into(),
                record_type: "A".into(),
                class: "IN".into(),
            },
            response_code: "NOERROR".into(),
            authoritative: false,
            truncated: false,
            dnssec_authenticated: false,
            answers: vec![],
            authority: vec![],
            additional: vec![],
            resolver_ip: Some("8.8.8.8".into()),
            resolver_id: Some("google".into()),
            resolver_label: Some("Google".into()),
            resolver_port: Some(53),
            resolver_transport: Some("udp".into()),
            client_subnet: Some("   ".into()),
            latency_ms: Some(10),
        };
        assert_eq!(base.clone().normalize().unwrap().client_subnet, None);

        let mut valid = base.clone();
        valid.client_subnet = Some("114.114.114.55/24".into());
        assert_eq!(
            valid.normalize().unwrap().client_subnet.as_deref(),
            Some("114.114.114.0/24")
        );

        for invalid in [
            "not-a-cidr",
            "999.1.1.1/24",
            "1.1.1.1/99",
            "1.1.1.0/24;drop",
            "中文/24",
        ] {
            let mut bad = base.clone();
            bad.client_subnet = Some(invalid.into());
            assert!(bad.normalize().is_err(), "expected {invalid:?} to fail");
        }
    }

    #[test]
    fn mx_identity_includes_priority() {
        let question = "mail.example.com";
        let low = DnsAnswer {
            record_type: "MX".into(),
            value: "mx.example.com".into(),
            ttl: 60,
            priority: Some(10),
            weight: None,
            port: None,
        };
        let high = DnsAnswer {
            priority: Some(20),
            ..low.clone()
        };
        assert_ne!(
            CanonicalDnsRecord::from_answer("default", "resolver-a", question, "IN", &low)
                .unwrap()
                .id,
            CanonicalDnsRecord::from_answer("default", "resolver-a", question, "IN", &high)
                .unwrap()
                .id
        );
    }

    #[test]
    fn empty_and_whitespace_txt_answers_normalize_without_relaxing_other_records() {
        let observation = DnsObservation {
            observed_at: 1_700_000_000_000,
            question: DnsQuestion {
                name: "musicarts.com".into(),
                record_type: "TXT".into(),
                class: "IN".into(),
            },
            response_code: "NOERROR".into(),
            authoritative: false,
            truncated: false,
            dnssec_authenticated: false,
            answers: vec![
                DnsAnswer {
                    record_type: "TXT".into(),
                    value: "".into(),
                    ttl: 3600,
                    priority: None,
                    weight: None,
                    port: None,
                },
                DnsAnswer {
                    record_type: "TXT".into(),
                    value: "   ".into(),
                    ttl: 3600,
                    priority: None,
                    weight: None,
                    port: None,
                },
                DnsAnswer {
                    record_type: "TXT".into(),
                    value: "v=spf1 -all".into(),
                    ttl: 3600,
                    priority: None,
                    weight: None,
                    port: None,
                },
            ],
            authority: vec![],
            additional: vec![],
            resolver_ip: None,
            resolver_id: Some("system".into()),
            resolver_label: Some("系统 DNS".into()),
            resolver_port: None,
            resolver_transport: Some("system".into()),
            client_subnet: None,
            latency_ms: Some(42),
        }
        .normalize()
        .unwrap();

        assert_eq!(observation.answers[0].value, "");
        assert_eq!(observation.answers[1].value, "");
        assert_eq!(observation.answers[2].value, "v=spf1 -all");

        // Normalization must remain idempotent and produce valid record identities.
        let second_pass = observation.clone().normalize().unwrap();
        let records = second_pass.answer_records("default", "system").unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].value, "");
        assert_eq!(records[0].canonical_rdata, "");
        assert_eq!(records[0].id, records[1].id);
        assert_ne!(records[0].id, records[2].id);

        for record_type in ["CAA", "SOA", "SVCB", "HTTPS"] {
            let mut empty = DnsAnswer {
                record_type: record_type.into(),
                value: "   ".into(),
                ttl: 60,
                priority: None,
                weight: None,
                port: None,
            };
            assert!(
                normalize_answer(&mut empty).is_err(),
                "expected empty {record_type} value to be rejected"
            );
        }
    }

    #[test]
    fn parses_https_and_svcb_hints_structured() {
        let hint = parse_svcb_rdata(
            "HTTPS",
            r#"1 edge.example.net. alpn="h3,h2" port=8443 ipv4hint=104.18.1.1,104.18.1.2 ipv6hint=2606:4700::1"#,
        )
        .expect("valid HTTPS rdata");
        assert_eq!(hint.record_type, "HTTPS");
        assert_eq!(hint.priority, 1);
        assert_eq!(hint.target, "edge.example.net");
        assert_eq!(hint.alpn, vec!["h3", "h2"]);
        assert_eq!(hint.port, Some(8443));
        assert_eq!(hint.ipv4hints, vec!["104.18.1.1", "104.18.1.2"]);
        assert_eq!(hint.ipv6hints, vec!["2606:4700::1"]);

        let alias = parse_svcb_rdata("SVCB", "0 cdn.example.net.").expect("alias mode");
        assert_eq!(alias.priority, 0);
        assert_eq!(alias.target, "cdn.example.net");
        assert!(alias.port.is_none());
    }

    #[test]
    fn extract_cname_chain_follows_single_response_multi_hop_and_stops_cycles() {
        let obs = DnsObservation {
            observed_at: 1_700_000_000_000,
            question: DnsQuestion {
                name: "App.Example.COM.".into(),
                record_type: "A".into(),
                class: "IN".into(),
            },
            response_code: "NOERROR".into(),
            authoritative: false,
            truncated: false,
            dnssec_authenticated: false,
            answers: vec![
                DnsAnswer {
                    record_type: "CNAME".into(),
                    value: "lb.cdn.example.net.".into(),
                    ttl: 60,
                    priority: None,
                    weight: None,
                    port: None,
                },
                DnsAnswer {
                    record_type: "CNAME".into(),
                    value: "edge.cdn.example.net.".into(),
                    ttl: 60,
                    priority: None,
                    weight: None,
                    port: None,
                },
                DnsAnswer {
                    record_type: "CNAME".into(),
                    value: "app.example.com.".into(),
                    ttl: 60,
                    priority: None,
                    weight: None,
                    port: None,
                },
            ],
            authority: vec![],
            additional: vec![],
            resolver_ip: None,
            resolver_id: None,
            resolver_label: None,
            resolver_port: None,
            resolver_transport: None,
            client_subnet: None,
            latency_ms: None,
        };
        assert_eq!(
            extract_cname_chain("app.example.com.", &[obs]),
            vec![
                "lb.cdn.example.net".to_owned(),
                "edge.cdn.example.net".to_owned(),
            ]
        );
    }
}
