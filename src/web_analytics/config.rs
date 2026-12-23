//! Frontend-injected web analytics configuration (Umami, Rybbit, or custom script).
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const PUBLIC_SCHEMA_VERSION: u32 = 1;
const MAX_URL_LEN: usize = 2048;
const MAX_ID_LEN: usize = 128;
const MAX_DOMAINS_LEN: usize = 512;
const MAX_CUSTOM_ATTRIBUTES: usize = 16;
const MAX_ATTR_NAME_LEN: usize = 64;
const MAX_ATTR_VALUE_LEN: usize = 512;
const MAX_CONNECT_ORIGINS: usize = 8;

const SAFE_STATIC_ATTRIBUTES: &[&str] = &["crossorigin", "integrity", "referrerpolicy", "id"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    #[default]
    None,
    Umami,
    Rybbit,
    Custom,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptLoadMode {
    #[default]
    Defer,
    Async,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptAttribute {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UmamiConfig {
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub website_id: String,
    #[serde(default)]
    pub host_url: String,
    #[serde(default)]
    pub domains: String,
    #[serde(default = "default_true")]
    pub auto_track: bool,
    #[serde(default = "default_true")]
    pub exclude_search: bool,
    #[serde(default)]
    pub do_not_track: bool,
}

impl Default for UmamiConfig {
    fn default() -> Self {
        Self {
            script_url: String::new(),
            website_id: String::new(),
            host_url: String::new(),
            domains: String::new(),
            auto_track: true,
            exclude_search: true,
            do_not_track: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RybbitConfig {
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub site_id: String,
    #[serde(default = "default_true")]
    pub track_spa: bool,
    #[serde(default)]
    pub session_replay: bool,
}

impl Default for RybbitConfig {
    fn default() -> Self {
        Self {
            script_url: String::new(),
            site_id: String::new(),
            track_spa: true,
            session_replay: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomAnalyticsConfig {
    #[serde(default)]
    pub script_url: String,
    #[serde(default)]
    pub load_mode: ScriptLoadMode,
    #[serde(default)]
    pub attributes: Vec<ScriptAttribute>,
    #[serde(default)]
    pub connect_origins: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebAnalyticsConfig {
    #[serde(default)]
    pub provider: ProviderKind,
    #[serde(default)]
    pub track_login_page: bool,
    #[serde(default)]
    pub umami: UmamiConfig,
    #[serde(default)]
    pub rybbit: RybbitConfig,
    #[serde(default)]
    pub custom: CustomAnalyticsConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CspOrigins {
    pub script_origins: Vec<String>,
    pub connect_origins: Vec<String>,
}

impl CspOrigins {
    pub fn is_empty(&self) -> bool {
        self.script_origins.is_empty() && self.connect_origins.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublicScript {
    pub src: String,
    pub load_mode: ScriptLoadMode,
    pub attributes: Vec<ScriptAttribute>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PublicConfig {
    pub schema_version: u32,
    pub provider: ProviderKind,
    pub track_login_page: bool,
    pub script: Option<PublicScript>,
}

fn default_true() -> bool {
    true
}

fn has_forbidden_chars(value: &str) -> bool {
    value
        .chars()
        .any(|ch| ch.is_control() || ch.is_whitespace())
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(char::is_control)
}

/// Validates a script or collector URL. Allows either:
/// - a same-origin path starting with `/` (but not `//`)
/// - an absolute `https://` URL without embedded credentials.
pub fn validate_script_or_endpoint_url(
    raw: &str,
    field_label: &str,
) -> Result<Option<String>, String> {
    if raw.is_empty() || raw.len() > MAX_URL_LEN || has_forbidden_chars(raw) {
        return Err(format!(
            "{field_label} 不能为空，不可包含空白或控制字符，且不能超过 {MAX_URL_LEN} 字符"
        ));
    }
    if raw.starts_with('/') {
        if raw.starts_with("//") {
            return Err(format!("{field_label} 不可使用协议相对地址（//）"));
        }
        return Ok(None);
    }
    let parsed = reqwest::Url::parse(raw)
        .map_err(|_| format!("{field_label} 必须为有效的 https:// 地址或以 / 开头的同源路径"))?;
    if parsed.scheme() != "https" {
        return Err(format!("{field_label} 仅支持 https:// 协议或同源相对路径"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{field_label} 不可包含账号或密码凭据"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("{field_label} 缺少有效主机名"))?;
    if host.contains('*') {
        return Err(format!("{field_label} 不可包含通配符"));
    }
    Ok(Some(parsed.origin().ascii_serialization()))
}

/// Validates a strict `https://host[:port]` origin (no path, query, fragment, credentials, or wildcard).
pub fn normalize_https_origin(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_URL_LEN || has_forbidden_chars(trimmed) {
        return Err("额外上报域名（Origin）不能为空且不可包含空白或控制字符".into());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|_| "额外上报域名必须为 https://host[:port] 格式".to_string())?;
    if parsed.scheme() != "https" {
        return Err("额外上报域名仅支持 https:// 协议".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("额外上报域名不可包含账号或密码凭据".into());
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err("额外上报域名不可包含路径、查询参数或片段".into());
    }
    let origin = parsed.origin().ascii_serialization();
    let host = parsed
        .host_str()
        .ok_or_else(|| "额外上报域名缺少有效主机名".to_string())?;
    if host.contains('*') {
        return Err("额外上报域名不可包含通配符".into());
    }
    if trimmed.trim_end_matches('/') != origin {
        return Err("额外上报域名必须为标准 https://host[:port] 格式".into());
    }
    Ok(origin)
}

fn validate_attr_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_ATTR_NAME_LEN {
        return Err(format!(
            "自定义脚本属性名长度需在 1-{MAX_ATTR_NAME_LEN} 字符之间"
        ));
    }
    if SAFE_STATIC_ATTRIBUTES.contains(&name) {
        return Ok(());
    }
    if let Some(rest) = name.strip_prefix("data-")
        && !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Ok(());
    }
    Err(format!(
        "不支持的脚本属性名「{name}」：仅允许小写 data-* 属性以及 crossorigin、integrity、referrerpolicy、id"
    ))
}

impl WebAnalyticsConfig {
    pub fn normalize_and_validate(&mut self) -> Result<(), String> {
        self.umami.script_url = self.umami.script_url.trim().to_owned();
        self.umami.website_id = self.umami.website_id.trim().to_owned();
        self.umami.host_url = self.umami.host_url.trim().to_owned();
        self.umami.domains = self.umami.domains.trim().to_owned();

        self.rybbit.script_url = self.rybbit.script_url.trim().to_owned();
        self.rybbit.site_id = self.rybbit.site_id.trim().to_owned();

        self.custom.script_url = self.custom.script_url.trim().to_owned();
        for attr in &mut self.custom.attributes {
            attr.name = attr.name.trim().to_ascii_lowercase();
            attr.value = attr.value.trim().to_owned();
        }
        let mut normalized_origins = Vec::new();
        for origin in &self.custom.connect_origins {
            let trimmed = origin.trim();
            if trimmed.is_empty() {
                continue;
            }
            if !normalized_origins
                .iter()
                .any(|existing| existing == trimmed)
            {
                normalized_origins.push(trimmed.to_owned());
            }
        }
        self.custom.connect_origins = normalized_origins;

        // Validate structural limits even when inactive to prevent oversized payloads.
        if self.umami.website_id.len() > MAX_ID_LEN || has_forbidden_chars(&self.umami.website_id) {
            return Err(format!(
                "Umami Website ID 不可包含空白或控制字符，且不能超过 {MAX_ID_LEN} 字符"
            ));
        }
        if self.umami.domains.len() > MAX_DOMAINS_LEN || has_control_chars(&self.umami.domains) {
            return Err(format!(
                "Umami 允许域名列表不可包含控制字符，且不能超过 {MAX_DOMAINS_LEN} 字符"
            ));
        }
        if self.rybbit.site_id.len() > MAX_ID_LEN || has_forbidden_chars(&self.rybbit.site_id) {
            return Err(format!(
                "Rybbit Site ID 不可包含空白或控制字符，且不能超过 {MAX_ID_LEN} 字符"
            ));
        }
        if self.custom.attributes.len() > MAX_CUSTOM_ATTRIBUTES {
            return Err(format!("自定义脚本属性最多支持 {MAX_CUSTOM_ATTRIBUTES} 项"));
        }
        if self.custom.connect_origins.len() > MAX_CONNECT_ORIGINS {
            return Err(format!("额外上报域名最多支持 {MAX_CONNECT_ORIGINS} 项"));
        }

        // Validate optional URL fields if filled in.
        if !self.umami.script_url.is_empty() {
            validate_script_or_endpoint_url(&self.umami.script_url, "Umami 脚本地址")?;
        }
        if !self.umami.host_url.is_empty() {
            validate_script_or_endpoint_url(&self.umami.host_url, "Umami 上报地址")?;
        }
        if !self.rybbit.script_url.is_empty() {
            validate_script_or_endpoint_url(&self.rybbit.script_url, "Rybbit 脚本地址")?;
        }
        if !self.custom.script_url.is_empty() {
            validate_script_or_endpoint_url(&self.custom.script_url, "自定义脚本地址")?;
        }

        let mut seen_attrs = BTreeSet::new();
        for attr in &self.custom.attributes {
            validate_attr_name(&attr.name)?;
            if !seen_attrs.insert(attr.name.clone()) {
                return Err(format!("自定义脚本属性「{}」重复", attr.name));
            }
            if attr.value.len() > MAX_ATTR_VALUE_LEN || has_control_chars(&attr.value) {
                return Err(format!(
                    "自定义脚本属性「{}」的值不可包含控制字符，且不能超过 {MAX_ATTR_VALUE_LEN} 字符",
                    attr.name
                ));
            }
        }

        let mut canonical_origins = Vec::with_capacity(self.custom.connect_origins.len());
        for origin in &self.custom.connect_origins {
            let normalized = normalize_https_origin(origin)?;
            if !canonical_origins.contains(&normalized) {
                canonical_origins.push(normalized);
            }
        }
        self.custom.connect_origins = canonical_origins;

        // Provider-specific required fields when active.
        match self.provider {
            ProviderKind::None => Ok(()),
            ProviderKind::Umami => {
                if self.umami.script_url.is_empty() {
                    return Err("启用 Umami 时必须填写脚本地址".into());
                }
                if self.umami.website_id.is_empty() {
                    return Err("启用 Umami 时必须填写 Website ID".into());
                }
                Ok(())
            }
            ProviderKind::Rybbit => {
                if self.rybbit.script_url.is_empty() {
                    return Err("启用 Rybbit 时必须填写脚本地址".into());
                }
                if self.rybbit.site_id.is_empty() {
                    return Err("启用 Rybbit 时必须填写 Site ID".into());
                }
                Ok(())
            }
            ProviderKind::Custom => {
                if self.custom.script_url.is_empty() {
                    return Err("启用自定义分析脚本时必须填写脚本地址".into());
                }
                Ok(())
            }
        }
    }

    pub fn csp_origins(&self) -> CspOrigins {
        let mut script_origins = Vec::new();
        let mut connect_origins = Vec::new();
        let push_unique = |target: &mut Vec<String>, origin: String| {
            if !target.contains(&origin) {
                target.push(origin);
            }
        };

        match self.provider {
            ProviderKind::None => {}
            ProviderKind::Umami => {
                if let Ok(Some(origin)) =
                    validate_script_or_endpoint_url(&self.umami.script_url, "Umami 脚本地址")
                {
                    push_unique(&mut script_origins, origin.clone());
                    push_unique(&mut connect_origins, origin);
                }
                if !self.umami.host_url.is_empty()
                    && let Ok(Some(origin)) =
                        validate_script_or_endpoint_url(&self.umami.host_url, "Umami 上报地址")
                {
                    push_unique(&mut connect_origins, origin);
                }
            }
            ProviderKind::Rybbit => {
                if let Ok(Some(origin)) =
                    validate_script_or_endpoint_url(&self.rybbit.script_url, "Rybbit 脚本地址")
                {
                    push_unique(&mut script_origins, origin.clone());
                    push_unique(&mut connect_origins, origin);
                }
            }
            ProviderKind::Custom => {
                if let Ok(Some(origin)) =
                    validate_script_or_endpoint_url(&self.custom.script_url, "自定义脚本地址")
                {
                    push_unique(&mut script_origins, origin.clone());
                    push_unique(&mut connect_origins, origin);
                }
                for origin in &self.custom.connect_origins {
                    if let Ok(normalized) = normalize_https_origin(origin) {
                        push_unique(&mut connect_origins, normalized);
                    }
                }
            }
        }

        CspOrigins {
            script_origins,
            connect_origins,
        }
    }

    pub fn public_config(&self) -> PublicConfig {
        let script = match self.provider {
            ProviderKind::None => None,
            ProviderKind::Umami => {
                let mut attributes = vec![ScriptAttribute {
                    name: "data-website-id".into(),
                    value: self.umami.website_id.clone(),
                }];
                if !self.umami.host_url.is_empty() {
                    attributes.push(ScriptAttribute {
                        name: "data-host-url".into(),
                        value: self.umami.host_url.clone(),
                    });
                }
                if !self.umami.domains.is_empty() {
                    attributes.push(ScriptAttribute {
                        name: "data-domains".into(),
                        value: self.umami.domains.clone(),
                    });
                }
                if !self.umami.auto_track {
                    attributes.push(ScriptAttribute {
                        name: "data-auto-track".into(),
                        value: "false".into(),
                    });
                }
                if self.umami.exclude_search {
                    attributes.push(ScriptAttribute {
                        name: "data-exclude-search".into(),
                        value: "true".into(),
                    });
                }
                if self.umami.do_not_track {
                    attributes.push(ScriptAttribute {
                        name: "data-do-not-track".into(),
                        value: "true".into(),
                    });
                }
                Some(PublicScript {
                    src: self.umami.script_url.clone(),
                    load_mode: ScriptLoadMode::Defer,
                    attributes,
                })
            }
            ProviderKind::Rybbit => {
                let mut attributes = vec![ScriptAttribute {
                    name: "data-site-id".into(),
                    value: self.rybbit.site_id.clone(),
                }];
                if !self.rybbit.track_spa {
                    attributes.push(ScriptAttribute {
                        name: "data-track-spa".into(),
                        value: "false".into(),
                    });
                }
                if self.rybbit.session_replay {
                    attributes.push(ScriptAttribute {
                        name: "data-session-replay".into(),
                        value: "true".into(),
                    });
                }
                Some(PublicScript {
                    src: self.rybbit.script_url.clone(),
                    load_mode: ScriptLoadMode::Defer,
                    attributes,
                })
            }
            ProviderKind::Custom => Some(PublicScript {
                src: self.custom.script_url.clone(),
                load_mode: self.custom.load_mode,
                attributes: self.custom.attributes.clone(),
            }),
        };

        PublicConfig {
            schema_version: PUBLIC_SCHEMA_VERSION,
            provider: self.provider,
            track_login_page: self.track_login_page,
            script,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_disabled_and_has_empty_csp() {
        let mut cfg = WebAnalyticsConfig::default();
        assert!(cfg.normalize_and_validate().is_ok());
        assert_eq!(cfg.provider, ProviderKind::None);
        assert!(cfg.csp_origins().is_empty());
        assert!(cfg.public_config().script.is_none());
    }

    #[test]
    fn umami_preset_generates_attributes_and_csp_origins() {
        let mut cfg = WebAnalyticsConfig {
            provider: ProviderKind::Umami,
            track_login_page: true,
            umami: UmamiConfig {
                script_url: " https://umami.example.com/script.js ".into(),
                website_id: " 12345678-1234-1234-1234-1234567890ab ".into(),
                host_url: "https://collect.example.com".into(),
                domains: "console.example.com".into(),
                auto_track: true,
                exclude_search: true,
                do_not_track: true,
            },
            ..Default::default()
        };
        assert!(cfg.normalize_and_validate().is_ok());

        let csp = cfg.csp_origins();
        assert_eq!(csp.script_origins, vec!["https://umami.example.com"]);
        assert_eq!(
            csp.connect_origins,
            vec!["https://umami.example.com", "https://collect.example.com"]
        );

        let public = cfg.public_config();
        let script = public.script.unwrap();
        assert_eq!(script.src, "https://umami.example.com/script.js");
        assert_eq!(script.load_mode, ScriptLoadMode::Defer);
        assert!(script.attributes.contains(&ScriptAttribute {
            name: "data-website-id".into(),
            value: "12345678-1234-1234-1234-1234567890ab".into(),
        }));
        assert!(script.attributes.contains(&ScriptAttribute {
            name: "data-exclude-search".into(),
            value: "true".into(),
        }));
        assert!(script.attributes.contains(&ScriptAttribute {
            name: "data-do-not-track".into(),
            value: "true".into(),
        }));
    }

    #[test]
    fn same_origin_proxy_path_requires_no_external_csp_origins() {
        let mut cfg = WebAnalyticsConfig {
            provider: ProviderKind::Rybbit,
            rybbit: RybbitConfig {
                script_url: "/_analytics/rybbit.js".into(),
                site_id: "site-42".into(),
                track_spa: true,
                session_replay: false,
            },
            ..Default::default()
        };
        assert!(cfg.normalize_and_validate().is_ok());
        assert!(cfg.csp_origins().is_empty());
        let script = cfg.public_config().script.unwrap();
        assert_eq!(script.src, "/_analytics/rybbit.js");
        assert_eq!(
            script.attributes,
            vec![ScriptAttribute {
                name: "data-site-id".into(),
                value: "site-42".into(),
            }]
        );
    }

    #[test]
    fn custom_rejects_unsafe_urls_and_event_handler_attributes() {
        let mut http_cfg = WebAnalyticsConfig {
            provider: ProviderKind::Custom,
            custom: CustomAnalyticsConfig {
                script_url: "http://insecure.example.com/a.js".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(http_cfg.normalize_and_validate().is_err());

        let mut proto_rel = WebAnalyticsConfig {
            provider: ProviderKind::Custom,
            custom: CustomAnalyticsConfig {
                script_url: "//evil.example.com/a.js".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(proto_rel.normalize_and_validate().is_err());

        let mut xss_attr = WebAnalyticsConfig {
            provider: ProviderKind::Custom,
            custom: CustomAnalyticsConfig {
                script_url: "https://plausible.io/js/script.js".into(),
                attributes: vec![ScriptAttribute {
                    name: "onload".into(),
                    value: "alert(1)".into(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(xss_attr.normalize_and_validate().is_err());

        let mut valid_custom = WebAnalyticsConfig {
            provider: ProviderKind::Custom,
            custom: CustomAnalyticsConfig {
                script_url: "https://plausible.io/js/script.js".into(),
                load_mode: ScriptLoadMode::Async,
                attributes: vec![
                    ScriptAttribute {
                        name: "DATA-DOMAIN".into(),
                        value: "console.example.com".into(),
                    },
                    ScriptAttribute {
                        name: "crossorigin".into(),
                        value: "anonymous".into(),
                    },
                ],
                connect_origins: vec!["https://ingest.plausible.io/".into()],
            },
            ..Default::default()
        };
        assert!(valid_custom.normalize_and_validate().is_ok());
        assert_eq!(valid_custom.custom.attributes[0].name, "data-domain");
        assert_eq!(
            valid_custom.custom.connect_origins,
            vec!["https://ingest.plausible.io"]
        );
        let csp = valid_custom.csp_origins();
        assert_eq!(csp.script_origins, vec!["https://plausible.io"]);
        assert_eq!(
            csp.connect_origins,
            vec!["https://plausible.io", "https://ingest.plausible.io"]
        );
    }
}
