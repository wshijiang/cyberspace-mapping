//! Typed predicates over a single verified evidence scope.
use std::sync::LazyLock;

use chrono::DateTime;
use regex::{Regex, RegexBuilder};
use scraper::{Html, Selector};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::super::detection_methods;
use super::{Source, bounded, identifier, short_text};

const MAX_DEPTH: usize = 8;
const MAX_NODES: usize = 2048;
const MAX_DETAILS: usize = 16;
const MAX_HASHED_BODY_BYTES: usize = 64 * 1024;
static TITLE: LazyLock<Selector> =
    LazyLock::new(|| Selector::parse("head > title").expect("valid title selector"));

pub(super) enum Expression {
    All(Vec<Self>),
    Any(Vec<Self>),
    None(Vec<Self>),
    Test(Box<Test>),
}

pub(super) struct Test {
    field: Field,
    selector: Option<Selector>,
    attribute: Option<String>,
    header: Option<String>,
    comparison: Comparison,
    evidence_key: String,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Field {
    // TLS leaf + handshake
    SubjectDn,
    IssuerDn,
    SelfSigned,
    SignatureAlgorithm,
    FingerprintSha1,
    FingerprintSha256,
    ValidityEnd,
    CertificateRequest,
    ValidityDays,
    PublicKeyAlgorithm,
    PublicKeyBits,
    SerialNumber,
    SanCount,
    SanEntry,
    Ja3s,
    // HTTP management page (DOM)
    Title,
    LandingPath,
    DirectResponse,
    FaviconMd5,
    Element,
    ElementText,
    ElementAttribute,
    // HTTP response (and shared with C2 probe)
    Header,
    HeaderExists,
    HeaderOrder,
    CookieName,
    StatusCode,
    StatusLine,
    ContentLength,
    BodySha256,
    // TCP banner
    Banner,
    BannerHex,
    BannerLen,
    // C2 active probe
    ProbeId,
    Confirmation,
    Detail,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTest {
    field: Field,
    selector: Option<String>,
    attribute: Option<String>,
    header: Option<String>,
    op: Op,
    value: Option<Scalar>,
    values: Option<Vec<Scalar>>,
    evidence_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Op {
    Eq,
    EqIgnoreAsciiCase,
    In,
    Contains,
    Regex,
    Exists,
}

#[derive(Deserialize, PartialEq)]
#[serde(untagged)]
enum Scalar {
    Bool(bool),
    Int(i64),
    Text(String),
}

enum Comparison {
    Eq(Scalar),
    EqIgnoreAsciiCase(String),
    In(Vec<Scalar>),
    Contains(String),
    Regex(Regex),
    Exists,
}

#[derive(PartialEq, Eq)]
pub(super) enum Truth {
    True,
    False,
    Unknown,
}

impl Truth {
    fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }
}

pub(super) enum Input<'a> {
    Tls {
        tls: &'a Value,
        leaf: &'a Value,
    },
    Http {
        page: &'a Html,
        landing_path: Option<&'a str>,
        favicon_md5: Option<&'a str>,
    },
    HttpResponse(&'a Value),
    TcpBanner(&'a Value),
    C2Probe {
        probe_id: &'a str,
        result: &'a Value,
    },
}

struct Fact {
    value: Scalar,
    excerpt: String,
}

impl Fact {
    fn text(value: &str) -> Self {
        Self {
            value: Scalar::Text(value.into()),
            excerpt: bounded(value),
        }
    }

    fn int(value: i64) -> Self {
        Self {
            value: Scalar::Int(value),
            excerpt: value.to_string(),
        }
    }

    fn boolean(value: bool) -> Self {
        Self {
            value: Scalar::Bool(value),
            excerpt: value.to_string(),
        }
    }
}

impl Expression {
    pub(super) fn compile(
        raw: Value,
        source: Source,
        path: &str,
        depth: usize,
        nodes: &mut usize,
    ) -> Result<Self, String> {
        *nodes += 1;
        if *nodes > MAX_NODES || depth > MAX_DEPTH {
            return Err(format!("{path}: 超过规则包条件数量或嵌套层数限制"));
        }
        let object = raw
            .as_object()
            .ok_or_else(|| format!("{path}: 条件必须为对象"))?;
        for (group, build) in [
            ("all", Self::All as fn(Vec<Self>) -> Self),
            ("any", Self::Any),
            ("none", Self::None),
        ] {
            if let Some(entries) = object.get(group) {
                if object.len() != 1 {
                    return Err(format!("{path}: 分组节点只允许一个 all、any 或 none 键"));
                }
                let entries = entries
                    .as_array()
                    .filter(|entries| !entries.is_empty())
                    .ok_or_else(|| format!("{path}.{group}: 必须是非空数组"))?;
                let children = entries
                    .iter()
                    .cloned()
                    .enumerate()
                    .map(|(i, child)| {
                        Self::compile(
                            child,
                            source,
                            &format!("{path}.{group}[{i}]"),
                            depth + 1,
                            nodes,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                return Ok(build(children));
            }
        }
        let test: RawTest = serde_json::from_value(raw).map_err(|e| format!("{path}: {e}"))?;
        test.compile(source, path)
            .map(|test| Self::Test(Box::new(test)))
    }

    pub(super) fn evaluate(&self, input: &Input<'_>, details: &mut Vec<(String, String)>) -> Truth {
        let before = details.len();
        let truth = match self {
            Self::All(children) => {
                let mut result = Truth::True;
                for child in children {
                    match child.evaluate(input, details) {
                        Truth::False => {
                            result = Truth::False;
                            break;
                        }
                        Truth::Unknown => result = Truth::Unknown,
                        Truth::True => {}
                    }
                }
                result
            }
            Self::Any(children) => evaluate_any(children, input, details),
            Self::None(children) => {
                let truth = evaluate_any(children, input, details);
                details.truncate(before);
                truth.not()
            }
            Self::Test(test) => test.evaluate(input, details),
        };
        if truth != Truth::True {
            details.truncate(before);
        }
        truth
    }
}

fn evaluate_any(
    children: &[Expression],
    input: &Input<'_>,
    details: &mut Vec<(String, String)>,
) -> Truth {
    let mut result = Truth::False;
    for child in children {
        match child.evaluate(input, details) {
            Truth::True => return Truth::True,
            Truth::Unknown => result = Truth::Unknown,
            Truth::False => {}
        }
    }
    result
}

impl Field {
    fn supports_source(self, source: Source) -> bool {
        match self {
            Self::SubjectDn
            | Self::IssuerDn
            | Self::SelfSigned
            | Self::SignatureAlgorithm
            | Self::FingerprintSha1
            | Self::FingerprintSha256
            | Self::ValidityEnd
            | Self::CertificateRequest
            | Self::ValidityDays
            | Self::PublicKeyAlgorithm
            | Self::PublicKeyBits
            | Self::SerialNumber
            | Self::SanCount
            | Self::SanEntry => source == Source::TlsLeaf,
            Self::Ja3s => matches!(source, Source::TlsLeaf | Source::C2Probe),
            Self::Title
            | Self::LandingPath
            | Self::DirectResponse
            | Self::FaviconMd5
            | Self::Element
            | Self::ElementText
            | Self::ElementAttribute => source == Source::HttpManagementPage,
            Self::CookieName | Self::StatusLine | Self::ContentLength | Self::BodySha256 => {
                source == Source::HttpResponse
            }
            Self::Header | Self::HeaderExists | Self::HeaderOrder | Self::StatusCode => {
                matches!(source, Source::HttpResponse | Source::C2Probe)
            }
            Self::Banner | Self::BannerHex | Self::BannerLen => source == Source::TcpBanner,
            Self::ProbeId | Self::Confirmation | Self::Detail => source == Source::C2Probe,
        }
    }

    fn accepts(self, scalar: &Scalar) -> bool {
        match self {
            Self::SelfSigned | Self::DirectResponse | Self::CertificateRequest => {
                matches!(scalar, Scalar::Bool(_))
            }
            Self::ValidityDays
            | Self::PublicKeyBits
            | Self::SanCount
            | Self::StatusCode
            | Self::ContentLength
            | Self::BannerLen => matches!(scalar, Scalar::Int(_)),
            Self::Element | Self::HeaderExists => false,
            _ => matches!(scalar, Scalar::Text(text) if short_text(text, 1024)),
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::SubjectDn => "subject_dn",
            Self::IssuerDn => "issuer_dn",
            Self::SelfSigned => "self_signed",
            Self::SignatureAlgorithm => "signature_algorithm",
            Self::FingerprintSha1 => "fingerprint_sha1",
            Self::FingerprintSha256 => "fingerprint_sha256",
            Self::ValidityEnd => "validity_end",
            Self::CertificateRequest => "certificate_request",
            Self::ValidityDays => "validity_days",
            Self::PublicKeyAlgorithm => "public_key_algorithm",
            Self::PublicKeyBits => "public_key_bits",
            Self::SerialNumber => "serial_number",
            Self::SanCount => "san_count",
            Self::SanEntry => "san_entry",
            Self::Ja3s => "ja3s",
            Self::Title => "title",
            Self::LandingPath => "landing_path",
            Self::DirectResponse => "direct_response",
            Self::FaviconMd5 => "favicon_md5",
            Self::Element => "element",
            Self::ElementText => "element_text",
            Self::ElementAttribute => "element_attribute",
            Self::Header => "header",
            Self::HeaderExists => "header_exists",
            Self::HeaderOrder => "header_order",
            Self::CookieName => "cookie_name",
            Self::StatusCode => "status_code",
            Self::StatusLine => "status_line",
            Self::ContentLength => "content_length",
            Self::BodySha256 => "body_sha256",
            Self::Banner => "banner",
            Self::BannerHex => "banner_hex",
            Self::BannerLen => "banner_len",
            Self::ProbeId => "probe_id",
            Self::Confirmation => "confirmation",
            Self::Detail => "detail",
        }
    }
}

impl RawTest {
    fn compile(self, source: Source, path: &str) -> Result<Test, String> {
        let field = self.field;
        if !field.supports_source(source) {
            return Err(format!("{path}.field: 与 source 不兼容"));
        }
        let needs_selector = matches!(
            field,
            Field::Element | Field::ElementText | Field::ElementAttribute
        );
        if needs_selector != self.selector.is_some() {
            return Err(format!("{path}.selector: 仅 DOM 元素条件须提供选择器"));
        }
        let selector = self
            .selector
            .as_ref()
            .map(|selector| {
                if !short_text(selector, 512) {
                    return Err(format!("{path}.selector: 选择器为空或超长"));
                }
                Selector::parse(selector).map_err(|_| format!("{path}.selector: 无效选择器"))
            })
            .transpose()?;
        let needs_attribute = matches!(field, Field::ElementAttribute | Field::Detail);
        if needs_attribute != self.attribute.is_some()
            || self
                .attribute
                .as_ref()
                .is_some_and(|value| !identifier(value))
        {
            return Err(format!("{path}.attribute: 必须是有效的属性或字段名"));
        }
        let needs_header = matches!(field, Field::Header | Field::HeaderExists);
        if needs_header != self.header.is_some() {
            return Err(format!("{path}.header: 仅 HTTP 响应头条件须提供 header 名"));
        }
        let header = self
            .header
            .map(|value| {
                let normalized = value.trim().to_ascii_lowercase().replace('_', "-");
                if normalized.is_empty()
                    || normalized.len() > 128
                    || !normalized
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                {
                    return Err(format!("{path}.header: 无效的 HTTP 响应头名称"));
                }
                if field == Field::Header && normalized == "set-cookie" {
                    return Err(format!(
                        "{path}.header: 不允许直接匹配 set-cookie 值，请使用 cookie_name"
                    ));
                }
                Ok(normalized)
            })
            .transpose()?;
        let normalize_hex = matches!(
            field,
            Field::Ja3s
                | Field::BannerHex
                | Field::BodySha256
                | Field::FingerprintSha1
                | Field::FingerprintSha256
        );
        let normalize_scalar = |scalar: Scalar| match scalar {
            Scalar::Text(text) if normalize_hex => Scalar::Text(text.to_ascii_lowercase()),
            other => other,
        };
        let comparison = match (self.op, self.value, self.values) {
            (Op::Eq, Some(value), None) if field.accepts(&value) => {
                Comparison::Eq(normalize_scalar(value))
            }
            (Op::In, None, Some(values))
                if (1..=64).contains(&values.len())
                    && values.iter().all(|value| field.accepts(value)) =>
            {
                Comparison::In(values.into_iter().map(normalize_scalar).collect())
            }
            (Op::EqIgnoreAsciiCase, Some(Scalar::Text(value)), None)
                if field.accepts(&Scalar::Text(value.clone())) =>
            {
                Comparison::EqIgnoreAsciiCase(value)
            }
            (Op::Contains, Some(Scalar::Text(value)), None)
                if field.accepts(&Scalar::Text(value.clone())) =>
            {
                let value = if normalize_hex {
                    value.to_ascii_lowercase()
                } else {
                    value
                };
                Comparison::Contains(value)
            }
            (Op::Regex, Some(Scalar::Text(pattern)), None)
                if field.accepts(&Scalar::Text(pattern.clone())) && pattern.len() <= 256 =>
            {
                Comparison::Regex(
                    RegexBuilder::new(&pattern)
                        .size_limit(64 * 1024)
                        .dfa_size_limit(64 * 1024)
                        .build()
                        .map_err(|error| format!("{path}.value: 正则无效或超限：{error}"))?,
                )
            }
            (Op::Exists, None, None) if matches!(field, Field::Element | Field::HeaderExists) => {
                Comparison::Exists
            }
            _ => return Err(format!("{path}: 操作符、value 或 values 与字段类型不兼容")),
        };
        if self
            .evidence_key
            .as_ref()
            .is_some_and(|key| !identifier(key))
        {
            return Err(format!("{path}.evidence_key: 无效证据名称"));
        }
        Ok(Test {
            field,
            selector,
            attribute: self.attribute,
            header,
            comparison,
            evidence_key: self.evidence_key.unwrap_or_else(|| field.key().into()),
        })
    }
}

impl Comparison {
    fn matches(&self, value: &Scalar) -> bool {
        match self {
            Self::Eq(expected) => value == expected,
            Self::In(expected) => expected.contains(value),
            Self::EqIgnoreAsciiCase(expected) => {
                matches!(value, Scalar::Text(text) if text.eq_ignore_ascii_case(expected))
            }
            Self::Contains(expected) => {
                matches!(value, Scalar::Text(text) if text.contains(expected))
            }
            Self::Regex(pattern) => matches!(value, Scalar::Text(text) if pattern.is_match(text)),
            Self::Exists => matches!(value, Scalar::Bool(true)),
        }
    }
}

impl Test {
    fn record(&self, fact: Fact, details: &mut Vec<(String, String)>) {
        if details.len() < MAX_DETAILS {
            let excerpt = match &self.comparison {
                Comparison::Contains(part) => bounded(part),
                _ => fact.excerpt,
            };
            details.push((self.evidence_key.clone(), excerpt));
        }
    }

    fn evaluate_fact(&self, fact: Option<Fact>, details: &mut Vec<(String, String)>) -> Truth {
        let Some(fact) = fact else {
            return Truth::Unknown;
        };
        if self.comparison.matches(&fact.value) {
            self.record(fact, details);
            Truth::True
        } else {
            Truth::False
        }
    }

    fn evaluate(&self, input: &Input<'_>, details: &mut Vec<(String, String)>) -> Truth {
        if let Input::Http { page, .. } = input
            && let Some(selector) = &self.selector
        {
            if self.field == Field::Element {
                if page.select(selector).next().is_none() {
                    return Truth::False;
                }
                self.record(
                    Fact {
                        value: Scalar::Bool(true),
                        excerpt: "present".into(),
                    },
                    details,
                );
                return Truth::True;
            }
            let mut evaluated = false;
            let mut missing = false;
            for element in page.select(selector) {
                let fact = if self.field == Field::ElementText {
                    Some(Fact::text(
                        &element
                            .text()
                            .flat_map(str::split_whitespace)
                            .collect::<Vec<_>>()
                            .join(" "),
                    ))
                } else {
                    self.attribute
                        .as_ref()
                        .and_then(|name| element.value().attr(name))
                        .map(Fact::text)
                };
                if let Some(fact) = fact {
                    evaluated = true;
                    if self.comparison.matches(&fact.value) {
                        self.record(fact, details);
                        return Truth::True;
                    }
                } else {
                    missing = true;
                }
            }
            return if evaluated && !missing {
                Truth::False
            } else {
                Truth::Unknown
            };
        }
        match input {
            Input::Tls { tls, leaf } => self.evaluate_tls(tls, leaf, details),
            Input::HttpResponse(response) => self.evaluate_http_response(response, details),
            Input::TcpBanner(result) => {
                self.evaluate_fact(tcp_banner_fact(self.field, result), details)
            }
            Input::C2Probe { probe_id, result } => {
                self.evaluate_c2_probe(probe_id, result, details)
            }
            Input::Http {
                landing_path,
                favicon_md5,
                page,
            } => {
                let fact = match self.field {
                    Field::LandingPath => landing_path.map(Fact::text),
                    Field::DirectResponse => Some(Fact::boolean(landing_path.is_none())),
                    Field::FaviconMd5 => favicon_md5.map(Fact::text),
                    _ => {
                        let mut titles = page.select(&TITLE);
                        titles
                            .next()
                            .filter(|_| titles.next().is_none())
                            .map(|title| Fact::text(title.text().collect::<String>().trim()))
                    }
                };
                self.evaluate_fact(fact, details)
            }
        }
    }

    fn evaluate_tls(
        &self,
        tls: &Value,
        leaf: &Value,
        details: &mut Vec<(String, String)>,
    ) -> Truth {
        if self.field == Field::SanEntry {
            let Some(extensions) = leaf.get("extensions").and_then(Value::as_object) else {
                return Truth::Unknown;
            };
            let Some(san) = extensions
                .get("subject_alt_name")
                .and_then(Value::as_object)
            else {
                return Truth::False;
            };
            for key in ["dns_names", "ip_addresses"] {
                if let Some(entries) = san.get(key).and_then(Value::as_array) {
                    for entry in entries.iter().take(128).filter_map(Value::as_str) {
                        if entry.is_empty() || entry.len() > 1024 {
                            continue;
                        }
                        let fact = Fact::text(entry);
                        if self.comparison.matches(&fact.value) {
                            self.record(fact, details);
                            return Truth::True;
                        }
                    }
                }
            }
            return Truth::False;
        }
        self.evaluate_fact(tls_fact(self.field, tls, leaf), details)
    }

    fn evaluate_headers_field(
        &self,
        container: &Value,
        details: &mut Vec<(String, String)>,
    ) -> Truth {
        let Some(headers) = container.get("headers").and_then(Value::as_object) else {
            return Truth::Unknown;
        };
        let target_header = match self.field {
            Field::Header | Field::HeaderExists => match self.header.as_deref() {
                Some(name) => name,
                None => return Truth::Unknown,
            },
            Field::CookieName => "set-cookie",
            _ => return Truth::Unknown,
        };
        for (raw_name, raw_value) in headers.iter().take(256) {
            if raw_name.to_ascii_lowercase().replace('_', "-") != target_header {
                continue;
            }
            if self.field == Field::HeaderExists {
                let present = raw_value.is_string()
                    || raw_value
                        .as_array()
                        .is_some_and(|items| items.iter().any(Value::is_string));
                if !present {
                    continue;
                }
                self.record(
                    Fact {
                        value: Scalar::Bool(true),
                        excerpt: "present".into(),
                    },
                    details,
                );
                return Truth::True;
            }
            let values: Vec<&str> = if let Some(s) = raw_value.as_str() {
                vec![s]
            } else {
                raw_value
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(16)
                    .filter_map(Value::as_str)
                    .collect()
            };
            for value in values {
                if value.len() > 4096 {
                    continue;
                }
                let candidate = match self.field {
                    Field::Header => value.trim(),
                    Field::CookieName => {
                        let Some((name, _)) = value.split(';').next().unwrap_or("").split_once('=')
                        else {
                            continue;
                        };
                        name.trim()
                    }
                    _ => continue,
                };
                if candidate.is_empty() || candidate.len() > 1024 {
                    continue;
                }
                let fact = Fact::text(candidate);
                if self.comparison.matches(&fact.value) {
                    self.record(fact, details);
                    return Truth::True;
                }
            }
        }
        Truth::False
    }

    fn evaluate_http_response(
        &self,
        response: &Value,
        details: &mut Vec<(String, String)>,
    ) -> Truth {
        match self.field {
            Field::Header | Field::HeaderExists | Field::CookieName => {
                self.evaluate_headers_field(response, details)
            }
            Field::StatusCode => {
                self.evaluate_fact(response["status_code"].as_i64().map(Fact::int), details)
            }
            Field::StatusLine => self.evaluate_fact(
                response["status_line"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 256)
                    .map(Fact::text),
                details,
            ),
            Field::ContentLength => {
                self.evaluate_fact(http_content_length(response).map(Fact::int), details)
            }
            Field::HeaderOrder => self.evaluate_fact(header_order_fact(response), details),
            Field::BodySha256 => self.evaluate_fact(http_body_sha256(response), details),
            _ => Truth::Unknown,
        }
    }

    fn evaluate_c2_probe(
        &self,
        probe_id: &str,
        result: &Value,
        details: &mut Vec<(String, String)>,
    ) -> Truth {
        match self.field {
            Field::ProbeId => self.evaluate_fact(Some(Fact::text(probe_id)), details),
            Field::Confirmation => self.evaluate_fact(
                result["confirmation"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 256)
                    .map(Fact::text),
                details,
            ),
            Field::StatusCode => {
                self.evaluate_fact(result["status_code"].as_i64().map(Fact::int), details)
            }
            Field::Header | Field::HeaderExists => self.evaluate_headers_field(result, details),
            Field::HeaderOrder => self.evaluate_fact(header_order_fact(result), details),
            Field::Ja3s => self.evaluate_fact(
                result["ja3s"]
                    .as_str()
                    .and_then(detection_methods::valid_ja3s_hash)
                    .map(|hash| Fact::text(&hash)),
                details,
            ),
            Field::Detail => {
                let fact = self.attribute.as_deref().and_then(|key| {
                    let value = result.get(key)?;
                    if let Some(s) = value.as_str() {
                        (!s.is_empty() && s.len() <= 1024).then(|| Fact::text(s))
                    } else if let Some(b) = value.as_bool() {
                        Some(Fact::text(if b { "true" } else { "false" }))
                    } else {
                        value.as_i64().map(|n| Fact::text(&n.to_string()))
                    }
                });
                self.evaluate_fact(fact, details)
            }
            _ => Truth::Unknown,
        }
    }
}

fn header_order_fact(container: &Value) -> Option<Fact> {
    let entries = container.get("header_order")?.as_array()?;
    if entries.is_empty() || entries.len() > 64 {
        return None;
    }
    let mut names = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.as_str()?.trim();
        if name.is_empty() || name.len() > 128 {
            return None;
        }
        names.push(name.to_ascii_lowercase().replace('_', "-"));
    }
    Some(Fact::text(&names.join(",")))
}

fn http_content_length(response: &Value) -> Option<i64> {
    if let Some(len) = response["content_length"].as_i64().filter(|&n| n >= 0) {
        return Some(len);
    }
    let headers = response.get("headers")?.as_object()?;
    for (raw_name, raw_value) in headers.iter().take(256) {
        if raw_name.to_ascii_lowercase().replace('_', "-") != "content-length" {
            continue;
        }
        let text = raw_value
            .as_str()
            .or_else(|| raw_value.as_array().filter(|a| a.len() == 1)?[0].as_str())?;
        if let Ok(len) = text.trim().parse::<i64>()
            && len >= 0
        {
            return Some(len);
        }
    }
    None
}

fn http_body_sha256(response: &Value) -> Option<Fact> {
    if let Some(hash) = response["body_sha256"]
        .as_str()
        .filter(|text| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Some(Fact::text(&hash.to_ascii_lowercase()));
    }
    if response["body_truncated"] == true {
        return None;
    }
    let body = response["body"]
        .as_str()
        .filter(|body| body.len() <= MAX_HASHED_BODY_BYTES)?;
    Some(Fact::text(&hex::encode(Sha256::digest(body.as_bytes()))))
}

fn tcp_banner_fact(field: Field, result: &Value) -> Option<Fact> {
    match field {
        Field::Banner => result["banner"]
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= 4096)
            .map(Fact::text),
        Field::BannerHex => {
            // Only read explicit pre-NUL-strip hex captured by the scanner.
            let raw = result["banner_hex"].as_str().filter(|text| {
                !text.is_empty()
                    && text.len() <= 256
                    && text.len().is_multiple_of(2)
                    && text.bytes().all(|byte| byte.is_ascii_hexdigit())
            })?;
            Some(Fact::text(&raw.to_ascii_lowercase()))
        }
        Field::BannerLen => {
            if let Some(len) = result["banner_len"].as_i64().filter(|&n| n >= 0) {
                return Some(Fact::int(len));
            }
            if result.get("banner_hex").is_some_and(|v| !v.is_null()) {
                return None;
            }
            result["banner"]
                .as_str()
                .map(|text| Fact::int(text.len() as i64))
        }
        _ => None,
    }
}

fn tls_fact(field: Field, tls: &Value, leaf: &Value) -> Option<Fact> {
    let text = match field {
        Field::SubjectDn | Field::IssuerDn => leaf[field.key()]
            .as_str()
            .filter(|text| !text.is_empty() && text.len() <= 1024)?,
        Field::SelfSigned => {
            let signed = leaf.pointer("/signature/self_signed")?.as_bool()?;
            return Some(Fact::boolean(signed));
        }
        Field::SignatureAlgorithm => {
            let raw = leaf
                .pointer("/signature/signature_algorithm/name")
                .or_else(|| leaf.pointer("/signature_algorithm/name"))?
                .as_str()?;
            let normalized = match raw.to_ascii_lowercase().as_str() {
                "ecdsa-sha256" | "ecdsawithsha256" => "ecdsa_sha256",
                "ecdsa-sha384" | "ecdsawithsha384" => "ecdsa_sha384",
                "ecdsa-sha512" | "ecdsawithsha512" => "ecdsa_sha512",
                _ => raw,
            };
            return Some(Fact {
                value: Scalar::Text(normalized.into()),
                excerpt: bounded(raw),
            });
        }
        Field::FingerprintSha1 | Field::FingerprintSha256 => {
            let length = if field == Field::FingerprintSha1 {
                40
            } else {
                64
            };
            let raw = leaf[field.key()].as_str().filter(|text| {
                text.len() == length && text.bytes().all(|byte| byte.is_ascii_hexdigit())
            })?;
            return Some(Fact::text(&raw.to_ascii_lowercase()));
        }
        Field::ValidityEnd => leaf.pointer("/validity/end")?.as_str()?,
        Field::CertificateRequest => {
            let handshake = tls.get("handshake_log")?.as_object()?;
            let present = handshake
                .get("certificate_request")
                .is_some_and(|value| !value.is_null());
            return Some(Fact::boolean(present));
        }
        Field::ValidityDays => {
            let start =
                DateTime::parse_from_rfc3339(leaf.pointer("/validity/start")?.as_str()?).ok()?;
            let end =
                DateTime::parse_from_rfc3339(leaf.pointer("/validity/end")?.as_str()?).ok()?;
            let seconds = end.signed_duration_since(start).num_seconds();
            if seconds < 0 {
                return None;
            }
            return Some(Fact::int(seconds / 86_400));
        }
        Field::PublicKeyAlgorithm => {
            let raw = leaf
                .pointer("/subject_key_info/key_algorithm/name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 128)?;
            let lower = raw.trim().to_ascii_lowercase();
            let normalized = match lower.as_str() {
                "rsa" | "rsaencryption" | "rsa_encryption" => "rsa",
                "ecdsa" | "id-ecpublickey" | "ec" => "ecdsa",
                "ed25519" => "ed25519",
                other => other,
            };
            return Some(Fact {
                value: Scalar::Text(normalized.into()),
                excerpt: bounded(raw),
            });
        }
        Field::PublicKeyBits => {
            let bits = leaf
                .pointer("/subject_key_info/rsa_public_key/length")
                .or_else(|| leaf.pointer("/subject_key_info/ecdsa_public_key/length"))
                .or_else(|| leaf.pointer("/subject_key_info/key_algorithm/bits"))
                .or_else(|| leaf.pointer("/subject_key_info/key_length"))
                .and_then(Value::as_i64)
                .filter(|&n| n > 0)?;
            return Some(Fact::int(bits));
        }
        Field::SerialNumber => leaf["serial_number"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 128)?,
        Field::SanCount => {
            let extensions = leaf.get("extensions")?.as_object()?;
            let count = extensions
                .get("subject_alt_name")
                .and_then(Value::as_object)
                .map_or(0, |san| {
                    let dns = san
                        .get("dns_names")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    let ips = san
                        .get("ip_addresses")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len);
                    dns + ips
                });
            return Some(Fact::int(count as i64));
        }
        Field::Ja3s => {
            let hash = detection_methods::ja3s_from_tls(tls)?;
            return Some(Fact::text(&hash));
        }
        _ => return None,
    };
    Some(Fact::text(text))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn header_exists_rejects_null_and_empty_array_values() {
        let raw: RawTest = serde_json::from_value(json!({
            "field": "header_exists",
            "header": "X-Havoc",
            "op": "exists"
        }))
        .unwrap();
        let test = raw.compile(Source::HttpResponse, "test").unwrap();

        let null_hdr = json!({"headers": {"x-havoc": null}});
        assert!(matches!(
            test.evaluate(&Input::HttpResponse(&null_hdr), &mut Vec::new()),
            Truth::False
        ));
        let empty_arr = json!({"headers": {"x-havoc": []}});
        assert!(matches!(
            test.evaluate(&Input::HttpResponse(&empty_arr), &mut Vec::new()),
            Truth::False
        ));
        let valid_arr = json!({"headers": {"x-havoc": ["true"]}});
        assert!(matches!(
            test.evaluate(&Input::HttpResponse(&valid_arr), &mut Vec::new()),
            Truth::True
        ));
    }

    #[test]
    fn hex_fields_normalize_uppercase_literals_at_compile_time() {
        let raw: RawTest = serde_json::from_value(json!({
            "field": "banner_hex",
            "op": "eq",
            "value": "BF7CAB464EFB"
        }))
        .unwrap();
        let test = raw.compile(Source::TcpBanner, "test").unwrap();
        let banner = json!({"banner_hex": "bf7cab464efb", "banner_len": 6});
        assert!(matches!(
            test.evaluate(&Input::TcpBanner(&banner), &mut Vec::new()),
            Truth::True
        ));
    }
}
