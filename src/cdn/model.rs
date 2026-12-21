//! Shared CDN identification types, rule definitions, and Elasticsearch mapping.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) const BUILTIN_REVISION: i64 = 1;
pub(crate) const MAX_EVIDENCE: usize = 8;
pub(crate) const MAX_EXCERPT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CdnKind {
    Cdn,
    Waf,
    EdgeProxy,
    CloudHosting,
}

impl CdnKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Cdn => "cdn",
            Self::Waf => "waf",
            Self::EdgeProxy => "edge_proxy",
            Self::CloudHosting => "cloud_hosting",
        }
    }

    pub(crate) fn is_edge(self) -> bool {
        matches!(self, Self::Cdn | Self::Waf | Self::EdgeProxy)
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cdn" => Some(Self::Cdn),
            "waf" => Some(Self::Waf),
            "edge_proxy" => Some(Self::EdgeProxy),
            "cloud_hosting" => Some(Self::CloudHosting),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CdnStatus {
    Confirmed,
    Likely,
    Suspected,
    Expired,
    None,
    Unknown,
}

impl CdnStatus {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Likely => "likely",
            Self::Suspected => "suspected",
            Self::Expired => "expired",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) fn is_positive(self) -> bool {
        matches!(self, Self::Confirmed | Self::Likely)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CdnFronting {
    Full,
    Partial,
    None,
}

impl CdnFronting {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Partial => "partial",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EvidenceStrength {
    Weak,
    Medium,
    Strong,
}

impl EvidenceStrength {
    pub(crate) fn score(self) -> i16 {
        match self {
            Self::Strong => 60,
            Self::Medium => 35,
            Self::Weak => 10,
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Strong => "strong",
            Self::Medium => "medium",
            Self::Weak => "weak",
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strong" => Some(Self::Strong),
            "medium" => Some(Self::Medium),
            "weak" => Some(Self::Weak),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CdnSignal {
    IpRange,
    Asn,
    CnameSuffix,
    Header,
    Body,
    TlsName,
    TlsIssuer,
    PortProfile,
    IpReverseHint,
    GeoDispersion,
}

impl CdnSignal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::IpRange => "ip_range",
            Self::Asn => "asn",
            Self::CnameSuffix => "cname_suffix",
            Self::Header => "header",
            Self::Body => "body",
            Self::TlsName => "tls_name",
            Self::TlsIssuer => "tls_issuer",
            Self::PortProfile => "port_profile",
            Self::IpReverseHint => "ip_reverse_hint",
            Self::GeoDispersion => "geo_dispersion",
        }
    }

    /// Priority used to break provider score ties (lower value wins).
    pub(crate) fn tie_break_rank(self) -> u8 {
        match self {
            Self::IpRange => 0,
            Self::CnameSuffix => 1,
            Self::Header | Self::Body => 2,
            Self::Asn => 3,
            Self::TlsName | Self::TlsIssuer => 4,
            Self::GeoDispersion => 5,
            Self::IpReverseHint => 6,
            Self::PortProfile => 7,
        }
    }

    pub(crate) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ip_range" => Some(Self::IpRange),
            "asn" => Some(Self::Asn),
            "cname_suffix" => Some(Self::CnameSuffix),
            "header" => Some(Self::Header),
            "body" => Some(Self::Body),
            "tls_name" => Some(Self::TlsName),
            "tls_issuer" => Some(Self::TlsIssuer),
            "port_profile" => Some(Self::PortProfile),
            "ip_reverse_hint" => Some(Self::IpReverseHint),
            "geo_dispersion" => Some(Self::GeoDispersion),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CdnEvidence {
    pub provider: String,
    pub kind: CdnKind,
    pub signal: CdnSignal,
    pub strength: EvidenceStrength,
    pub rule_id: String,
    pub field_path: String,
    pub excerpt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CdnInference {
    pub status: CdnStatus,
    pub is_cdn: bool,
    pub provider: Option<String>,
    pub providers: Vec<String>,
    pub kind: Option<CdnKind>,
    pub score: i16,
    pub signals: Vec<String>,
    pub layered: bool,
    pub conflict: bool,
    pub ip_provider: Option<String>,
    pub evidence: Vec<CdnEvidence>,
    pub range_revision: i64,
    pub rule_revision: i64,
    pub web_ruleset_revision: i64,
    pub evaluated_at: i64,
}

impl CdnInference {
    pub(crate) fn unknown(
        range_revision: i64,
        rule_revision: i64,
        web_ruleset_revision: i64,
        evaluated_at: i64,
    ) -> Self {
        Self {
            status: CdnStatus::Unknown,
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
            range_revision,
            rule_revision,
            web_ruleset_revision,
            evaluated_at,
        }
    }

    /// When a fresh evaluation yields no match (`none` / `unknown`), preserve a previously
    /// identified CDN label (or already-expired label) as `expired` with `is_cdn = false`
    /// instead of erasing historical provider and evidence fields.
    pub(crate) fn preserve_expired_from(&self, previous: Option<&Value>) -> Option<Value> {
        if !matches!(self.status, CdnStatus::None | CdnStatus::Unknown)
            || self.is_cdn
            || self.provider.is_some()
        {
            return None;
        }
        let prev = previous?.as_object()?;
        let prev_is_cdn = prev.get("is_cdn").and_then(Value::as_bool).unwrap_or(false);
        let prev_status = prev.get("status").and_then(Value::as_str);
        if !prev_is_cdn
            && !matches!(
                prev_status,
                Some("confirmed" | "likely" | "suspected" | "expired")
            )
        {
            return None;
        }
        let mut expired = prev.clone();
        expired.insert("status".into(), json!(CdnStatus::Expired.as_str()));
        expired.insert("is_cdn".into(), json!(false));
        expired.insert("range_revision".into(), json!(self.range_revision));
        expired.insert("rule_revision".into(), json!(self.rule_revision));
        expired.insert(
            "web_ruleset_revision".into(),
            json!(self.web_ruleset_revision),
        );
        expired.insert("evaluated_at".into(), json!(self.evaluated_at));
        Some(Value::Object(expired))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProviderDef {
    pub id: String,
    pub name: String,
    pub kind: CdnKind,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub self_operated: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RuleDef {
    pub id: String,
    pub provider: String,
    pub kind: CdnKind,
    pub signal: CdnSignal,
    pub strength: EvidenceStrength,
    #[serde(default)]
    pub dedicated: bool,
    #[serde(default)]
    pub values: Vec<String>,
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub override_rule_id: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_source() -> String {
    "builtin".to_owned()
}

/// Truncate `text` to at most `max_bytes` on a UTF-8 character boundary.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Elasticsearch strict mapping for the `cdn` object on observation,
/// endpoint, and domain-asset indices.
pub(crate) fn mapping() -> Value {
    json!({
        "type": "object",
        "dynamic": "strict",
        "properties": {
            "status": {"type": "keyword"},
            "is_cdn": {"type": "boolean"},
            "provider": {"type": "keyword"},
            "providers": {"type": "keyword"},
            "kind": {"type": "keyword"},
            "score": {"type": "short"},
            "signals": {"type": "keyword"},
            "layered": {"type": "boolean"},
            "conflict": {"type": "boolean"},
            "ip_provider": {"type": "keyword"},
            "evidence": {"type": "object", "enabled": false},
            "range_revision": {"type": "long"},
            "rule_revision": {"type": "long"},
            "web_ruleset_revision": {"type": "long"},
            "evaluated_at": {"type": "date"}
        }
    })
}
