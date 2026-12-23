//! Lightweight HTTP request header parsing for client OS, browser, and device identification.

use actix_web::{HttpRequest, http::header};
use serde::{Deserialize, Serialize};

const MAX_UA_BYTES: usize = 512;
const MAX_MODEL_CHARS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientDevice {
    pub device_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_model: Option<String>,
    pub os_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version: Option<String>,
    pub os_icon: String,
    pub browser_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_version: Option<String>,
    pub browser_icon: String,
    pub summary: String,
}

#[derive(Default)]
pub struct RequestHeaders<'a> {
    pub user_agent: Option<&'a str>,
    pub sec_ch_ua: Option<&'a str>,
    pub sec_ch_ua_platform: Option<&'a str>,
    pub sec_ch_ua_platform_version: Option<&'a str>,
    pub sec_ch_ua_mobile: Option<&'a str>,
    pub sec_ch_ua_model: Option<&'a str>,
}

fn header_str<'a>(req: &'a HttpRequest, name: &str) -> Option<&'a str> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

pub fn request_user_agent(req: &HttpRequest) -> String {
    req.headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(truncate_utf8)
        .map(|value| {
            value
                .chars()
                .filter(|ch| !ch.is_control())
                .collect::<String>()
        })
        .map(|value| value.trim().to_owned())
        .unwrap_or_default()
}

pub fn parse_from_request(req: &HttpRequest) -> ClientDevice {
    let user_agent = req
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty());
    parse_headers(&RequestHeaders {
        user_agent,
        sec_ch_ua: header_str(req, "Sec-CH-UA"),
        sec_ch_ua_platform: header_str(req, "Sec-CH-UA-Platform"),
        sec_ch_ua_platform_version: header_str(req, "Sec-CH-UA-Platform-Version"),
        sec_ch_ua_mobile: header_str(req, "Sec-CH-UA-Mobile"),
        sec_ch_ua_model: header_str(req, "Sec-CH-UA-Model"),
    })
}

pub fn parse_from_user_agent(user_agent: Option<&str>) -> ClientDevice {
    parse_headers(&RequestHeaders {
        user_agent: user_agent.map(str::trim).filter(|value| !value.is_empty()),
        ..RequestHeaders::default()
    })
}

pub fn parse_headers(headers: &RequestHeaders<'_>) -> ClientDevice {
    let ua = headers.user_agent.map(truncate_utf8).unwrap_or_default();
    let ua_lower = ua.to_ascii_lowercase();

    let (mut browser_name, mut browser_version, mut browser_icon, cli_or_bot) =
        detect_browser(ua, &ua_lower);

    if let Some(ch_ua) = headers.sec_ch_ua
        && let Some((name, version, icon)) = parse_sec_ch_ua(ch_ua)
        && (browser_name == "Unknown" || browser_name == "Chrome" || browser_name == "Chromium")
    {
        browser_name = name;
        browser_version = version;
        browser_icon = icon;
    }

    let (mut os_name, mut os_version, mut os_icon) = detect_os(ua, &ua_lower);

    if let Some(platform) = headers.sec_ch_ua_platform.and_then(unquote_ch) {
        apply_ch_platform(
            platform,
            headers.sec_ch_ua_platform_version.and_then(unquote_ch),
            &mut os_name,
            &mut os_version,
            &mut os_icon,
        );
    }

    let mut device_model = headers
        .sec_ch_ua_model
        .and_then(unquote_ch)
        .and_then(sanitize_model);
    if device_model.is_none() {
        device_model = detect_device_model(ua, &ua_lower);
    }

    let ch_mobile = headers.sec_ch_ua_mobile.map(|v| v.trim() == "?1");
    let device_type = detect_device_type(
        &ua_lower,
        &os_name,
        device_model.as_deref(),
        ch_mobile,
        cli_or_bot,
    );

    let summary = format_summary(
        &browser_name,
        browser_version.as_deref(),
        &os_name,
        os_version.as_deref(),
        device_model.as_deref(),
    );

    ClientDevice {
        device_type: device_type.to_owned(),
        device_model,
        os_name,
        os_version,
        os_icon: os_icon.to_owned(),
        browser_name,
        browser_version,
        browser_icon: browser_icon.to_owned(),
        summary,
    }
}

fn truncate_utf8(value: &str) -> &str {
    if value.len() <= MAX_UA_BYTES {
        return value;
    }
    let mut end = MAX_UA_BYTES;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn unquote_ch(value: &str) -> Option<&str> {
    let trimmed = value.trim();
    let stripped = trimmed
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if stripped.is_empty() || stripped.eq_ignore_ascii_case("unknown") {
        None
    } else {
        Some(stripped)
    }
}

fn sanitize_model(value: &str) -> Option<String> {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_MODEL_CHARS)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty()
        || cleaned.eq_ignore_ascii_case("k")
        || cleaned.eq_ignore_ascii_case("linux")
        || cleaned.eq_ignore_ascii_case("android")
    {
        None
    } else {
        Some(cleaned.to_owned())
    }
}

fn extract_version_after(ua: &str, ua_lower: &str, token_lower: &str) -> Option<String> {
    let idx = ua_lower.find(token_lower)?;
    let rest = &ua[idx + token_lower.len()..];
    extract_version_prefix(rest)
}

fn extract_version_prefix(rest: &str) -> Option<String> {
    let rest = rest.trim_start_matches(['/', ' ', '_']);
    let mut out = String::new();
    let mut parts = 0usize;
    for ch in rest.chars() {
        if ch.is_ascii_digit() {
            out.push(ch);
        } else if (ch == '.' || ch == '_') && !out.is_empty() && !out.ends_with('.') {
            parts += 1;
            if parts >= 2 {
                break;
            }
            out.push('.');
        } else {
            break;
        }
    }
    let trimmed = out.trim_end_matches('.');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn parse_sec_ch_ua(header: &str) -> Option<(String, Option<String>, &'static str)> {
    let mut candidate: Option<(String, Option<String>, &'static str)> = None;
    for item in header.split(',') {
        let mut parts = item.split(';');
        let brand = parts.next().and_then(unquote_ch)?;
        let version = parts.find_map(|p| {
            let p = p.trim();
            let val = p.strip_prefix("v=").or_else(|| p.strip_prefix("V="))?;
            unquote_ch(val).map(str::to_owned)
        });
        let brand_lower = brand.to_ascii_lowercase();
        if brand_lower.contains("not") && brand_lower.contains("brand") {
            continue;
        }
        if brand_lower.contains("microsoft edge") {
            return Some(("Edge".to_owned(), version, "edge"));
        }
        if brand_lower.contains("opera") {
            return Some(("Opera".to_owned(), version, "opera"));
        }
        if brand_lower.contains("brave") {
            return Some(("Brave".to_owned(), version, "brave"));
        }
        if brand_lower.contains("google chrome") {
            candidate = Some(("Chrome".to_owned(), version, "chrome"));
        } else if brand_lower.contains("chromium") && candidate.is_none() {
            candidate = Some(("Chromium".to_owned(), version, "chrome"));
        }
    }
    candidate
}

fn detect_browser(
    ua: &str,
    ua_lower: &str,
) -> (String, Option<String>, &'static str, Option<&'static str>) {
    if ua.is_empty() {
        return ("Unknown".to_owned(), None, "unknown", None);
    }

    // CLI / HTTP tools
    for (needle, name) in [
        ("curl/", "curl"),
        ("wget/", "Wget"),
        ("httpie/", "HTTPie"),
        ("postmanruntime/", "Postman"),
        ("python-requests/", "Python Requests"),
        ("python-httpx/", "Python httpx"),
        ("go-http-client/", "Go HTTP Client"),
        ("okhttp/", "OkHttp"),
        ("axios/", "Axios"),
        ("node-fetch/", "Node Fetch"),
        ("undici", "Node Undici"),
    ] {
        if ua_lower.contains(needle) {
            let ver = extract_version_after(ua, ua_lower, needle);
            return (name.to_owned(), ver, "terminal", Some("cli"));
        }
    }

    // Bots / crawlers
    if ua_lower.contains("bot")
        || ua_lower.contains("crawler")
        || ua_lower.contains("spider")
        || ua_lower.contains("headlesschrome")
    {
        if ua_lower.contains("headlesschrome/") {
            let ver = extract_version_after(ua, ua_lower, "headlesschrome/");
            return ("Headless Chrome".to_owned(), ver, "chrome", Some("bot"));
        }
        return ("Bot".to_owned(), None, "bot", Some("bot"));
    }

    // Specific Chromium/WebKit derivatives before generic Chrome/Safari
    if ua_lower.contains("micromessenger/") {
        return (
            "WeChat".to_owned(),
            extract_version_after(ua, ua_lower, "micromessenger/"),
            "wechat",
            None,
        );
    }
    for token in ["edg/", "edga/", "edgios/", "edge/"] {
        if ua_lower.contains(token) {
            return (
                "Edge".to_owned(),
                extract_version_after(ua, ua_lower, token),
                "edge",
                None,
            );
        }
    }
    for token in ["opr/", "opios/", "opera/"] {
        if ua_lower.contains(token) {
            return (
                "Opera".to_owned(),
                extract_version_after(ua, ua_lower, token),
                "opera",
                None,
            );
        }
    }
    if ua_lower.contains("vivaldi/") {
        return (
            "Vivaldi".to_owned(),
            extract_version_after(ua, ua_lower, "vivaldi/"),
            "vivaldi",
            None,
        );
    }
    if ua_lower.contains("samsungbrowser/") {
        return (
            "Samsung Internet".to_owned(),
            extract_version_after(ua, ua_lower, "samsungbrowser/"),
            "samsung",
            None,
        );
    }
    if ua_lower.contains("brave/") {
        return (
            "Brave".to_owned(),
            extract_version_after(ua, ua_lower, "brave/"),
            "brave",
            None,
        );
    }
    for token in ["firefox/", "fxios/"] {
        if ua_lower.contains(token) {
            return (
                "Firefox".to_owned(),
                extract_version_after(ua, ua_lower, token),
                "firefox",
                None,
            );
        }
    }
    for token in ["chrome/", "crios/"] {
        if ua_lower.contains(token) {
            return (
                "Chrome".to_owned(),
                extract_version_after(ua, ua_lower, token),
                "chrome",
                None,
            );
        }
    }
    if ua_lower.contains("chromium/") {
        return (
            "Chromium".to_owned(),
            extract_version_after(ua, ua_lower, "chromium/"),
            "chrome",
            None,
        );
    }
    if ua_lower.contains("safari/") {
        let ver = extract_version_after(ua, ua_lower, "version/")
            .or_else(|| extract_version_after(ua, ua_lower, "safari/"));
        return ("Safari".to_owned(), ver, "safari", None);
    }

    ("Unknown".to_owned(), None, "unknown", None)
}

fn detect_os(ua: &str, ua_lower: &str) -> (String, Option<String>, &'static str) {
    if ua.is_empty() {
        return ("Unknown".to_owned(), None, "unknown");
    }
    if ua_lower.contains("harmonyos") || ua_lower.contains("openharmony") {
        let ver = extract_version_after(ua, ua_lower, "harmonyos")
            .or_else(|| extract_version_after(ua, ua_lower, "openharmony"));
        return ("HarmonyOS".to_owned(), ver, "harmonyos");
    }
    if ua_lower.contains("windows nt") {
        let ver = match extract_version_after(ua, ua_lower, "windows nt").as_deref() {
            Some("10.0") => Some("10/11".to_owned()),
            Some("6.3") => Some("8.1".to_owned()),
            Some("6.2") => Some("8".to_owned()),
            Some("6.1") => Some("7".to_owned()),
            other => other.map(str::to_owned),
        };
        return ("Windows".to_owned(), ver, "windows");
    }
    if ua_lower.contains("windows") {
        return ("Windows".to_owned(), None, "windows");
    }
    if ua_lower.contains("ipad") {
        let ver = extract_version_after(ua, ua_lower, "cpu os ")
            .or_else(|| extract_version_after(ua, ua_lower, "os "));
        return ("iPadOS".to_owned(), ver, "apple");
    }
    if ua_lower.contains("iphone") || ua_lower.contains("ipod") {
        let ver = extract_version_after(ua, ua_lower, "iphone os ")
            .or_else(|| extract_version_after(ua, ua_lower, "os "));
        return ("iOS".to_owned(), ver, "apple");
    }
    if ua_lower.contains("android") {
        let ver = extract_version_after(ua, ua_lower, "android ");
        return ("Android".to_owned(), ver, "android");
    }
    if ua_lower.contains("cros") {
        return ("ChromeOS".to_owned(), None, "chromeos");
    }
    if ua_lower.contains("mac os x") || ua_lower.contains("macintosh") {
        let ver = extract_version_after(ua, ua_lower, "mac os x ");
        return ("macOS".to_owned(), ver, "apple");
    }
    if ua_lower.contains("ubuntu") {
        return ("Ubuntu".to_owned(), None, "linux");
    }
    if ua_lower.contains("fedora") {
        return ("Fedora".to_owned(), None, "linux");
    }
    if ua_lower.contains("debian") {
        return ("Debian".to_owned(), None, "linux");
    }
    if ua_lower.contains("arch") && ua_lower.contains("linux") {
        return ("Arch Linux".to_owned(), None, "linux");
    }
    if ua_lower.contains("freebsd") {
        return ("FreeBSD".to_owned(), None, "bsd");
    }
    if ua_lower.contains("linux") || ua_lower.contains("x11") {
        return ("Linux".to_owned(), None, "linux");
    }
    ("Unknown".to_owned(), None, "unknown")
}

fn apply_ch_platform(
    platform: &str,
    platform_version: Option<&str>,
    os_name: &mut String,
    os_version: &mut Option<String>,
    os_icon: &mut &'static str,
) {
    let lower = platform.to_ascii_lowercase();
    match lower.as_str() {
        "windows" => {
            *os_name = "Windows".to_owned();
            *os_icon = "windows";
            if let Some(ver) = platform_version
                && let Some(major) = ver.split('.').next().and_then(|v| v.parse::<u32>().ok())
            {
                if major >= 13 {
                    *os_version = Some("11".to_owned());
                } else if major >= 1 {
                    *os_version = Some("10".to_owned());
                }
            }
        }
        "macos" => {
            *os_name = "macOS".to_owned();
            *os_icon = "apple";
            if let Some(ver) = platform_version.and_then(extract_version_prefix) {
                *os_version = Some(ver);
            }
        }
        "android" => {
            *os_name = "Android".to_owned();
            *os_icon = "android";
            if let Some(ver) = platform_version.and_then(extract_version_prefix) {
                *os_version = Some(ver);
            }
        }
        "ios" => {
            if *os_name != "iPadOS" {
                *os_name = "iOS".to_owned();
            }
            *os_icon = "apple";
        }
        "chrome os" | "chromeos" => {
            *os_name = "ChromeOS".to_owned();
            *os_icon = "chromeos";
        }
        "linux" if *os_icon == "unknown" => {
            *os_name = "Linux".to_owned();
            *os_icon = "linux";
        }
        _ => {}
    }
}

fn detect_device_model(ua: &str, ua_lower: &str) -> Option<String> {
    if ua_lower.contains("iphone") {
        return Some("iPhone".to_owned());
    }
    if ua_lower.contains("ipad") {
        return Some("iPad".to_owned());
    }
    if ua_lower.contains("ipod") {
        return Some("iPod".to_owned());
    }
    if ua_lower.contains("android")
        && let Some(start) = ua.find('(')
        && let Some(end_offset) = ua[start + 1..].find(')')
    {
        let inside = &ua[start + 1..start + 1 + end_offset];
        for segment in inside.split(';').map(str::trim).rev() {
            if segment.is_empty() {
                continue;
            }
            let seg_lower = segment.to_ascii_lowercase();
            if seg_lower.starts_with("android")
                || seg_lower == "linux"
                || seg_lower == "u"
                || seg_lower == "k"
                || seg_lower.starts_with("wv")
                || seg_lower.len() <= 5 && seg_lower.contains('-')
            {
                continue;
            }
            let model = segment.split("Build/").next().unwrap_or(segment).trim();
            if let Some(cleaned) = sanitize_model(model) {
                return Some(cleaned);
            }
        }
    }
    None
}

fn detect_device_type(
    ua_lower: &str,
    os_name: &str,
    device_model: Option<&str>,
    ch_mobile: Option<bool>,
    cli_or_bot: Option<&'static str>,
) -> &'static str {
    if let Some(kind) = cli_or_bot {
        return kind;
    }
    if os_name == "iPadOS"
        || ua_lower.contains("ipad")
        || ua_lower.contains("tablet")
        || device_model.is_some_and(|m| m.eq_ignore_ascii_case("ipad"))
    {
        return "tablet";
    }
    if ch_mobile == Some(true)
        || os_name == "iOS"
        || ua_lower.contains("iphone")
        || ua_lower.contains("mobile")
    {
        return "mobile";
    }
    if os_name == "Android" || os_name == "HarmonyOS" {
        return "tablet";
    }
    if matches!(
        os_name,
        "Windows"
            | "macOS"
            | "Linux"
            | "Ubuntu"
            | "Fedora"
            | "Debian"
            | "Arch Linux"
            | "ChromeOS"
            | "FreeBSD"
    ) {
        return "desktop";
    }
    "unknown"
}

fn format_summary(
    browser_name: &str,
    browser_version: Option<&str>,
    os_name: &str,
    os_version: Option<&str>,
    device_model: Option<&str>,
) -> String {
    let browser = if browser_name == "Unknown" {
        String::new()
    } else if let Some(ver) = browser_version {
        format!("{browser_name} {ver}")
    } else {
        browser_name.to_owned()
    };
    let os = if os_name == "Unknown" {
        String::new()
    } else if let Some(ver) = os_version {
        format!("{os_name} {ver}")
    } else {
        os_name.to_owned()
    };
    let mut parts = Vec::new();
    if !browser.is_empty() {
        parts.push(browser);
    }
    if !os.is_empty() {
        parts.push(os);
    }
    let mut summary = if parts.is_empty() {
        "未知设备".to_owned()
    } else {
        parts.join(" · ")
    };
    if let Some(model) = device_model
        && !summary.contains(model)
    {
        summary.push_str(&format!(" ({model})"));
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_desktop_browsers_and_os_from_user_agent() {
        let chrome_win = parse_from_user_agent(Some(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36",
        ));
        assert_eq!(chrome_win.device_type, "desktop");
        assert_eq!(chrome_win.os_name, "Windows");
        assert_eq!(chrome_win.os_version.as_deref(), Some("10/11"));
        assert_eq!(chrome_win.os_icon, "windows");
        assert_eq!(chrome_win.browser_name, "Chrome");
        assert_eq!(chrome_win.browser_version.as_deref(), Some("128.0"));
        assert_eq!(chrome_win.browser_icon, "chrome");
        assert_eq!(chrome_win.summary, "Chrome 128.0 · Windows 10/11");

        let edge_mac = parse_from_user_agent(Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.2903.51",
        ));
        assert_eq!(edge_mac.device_type, "desktop");
        assert_eq!(edge_mac.os_name, "macOS");
        assert_eq!(edge_mac.os_icon, "apple");
        assert_eq!(edge_mac.browser_name, "Edge");
        assert_eq!(edge_mac.browser_icon, "edge");

        let firefox_ubuntu = parse_from_user_agent(Some(
            "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0",
        ));
        assert_eq!(firefox_ubuntu.device_type, "desktop");
        assert_eq!(firefox_ubuntu.os_name, "Ubuntu");
        assert_eq!(firefox_ubuntu.os_icon, "linux");
        assert_eq!(firefox_ubuntu.browser_name, "Firefox");
        assert_eq!(firefox_ubuntu.browser_icon, "firefox");
    }

    #[test]
    fn parses_mobile_tablet_and_cli_clients() {
        let iphone = parse_from_user_agent(Some(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
        ));
        assert_eq!(iphone.device_type, "mobile");
        assert_eq!(iphone.device_model.as_deref(), Some("iPhone"));
        assert_eq!(iphone.os_name, "iOS");
        assert_eq!(iphone.os_version.as_deref(), Some("17.4"));
        assert_eq!(iphone.browser_name, "Safari");
        assert_eq!(iphone.summary, "Safari 17.4 · iOS 17.4 (iPhone)");

        let android = parse_from_user_agent(Some(
            "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP1A.240305.019) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.6478.122 Mobile Safari/537.36",
        ));
        assert_eq!(android.device_type, "mobile");
        assert_eq!(android.device_model.as_deref(), Some("Pixel 8"));
        assert_eq!(android.os_name, "Android");
        assert_eq!(android.os_version.as_deref(), Some("14"));
        assert_eq!(android.os_icon, "android");
        assert_eq!(android.browser_name, "Chrome");

        let curl = parse_from_user_agent(Some("curl/8.7.1"));
        assert_eq!(curl.device_type, "cli");
        assert_eq!(curl.browser_name, "curl");
        assert_eq!(curl.browser_version.as_deref(), Some("8.7"));
        assert_eq!(curl.browser_icon, "terminal");
    }

    #[test]
    fn client_hints_refine_windows_11_and_browser_brand() {
        let device = parse_headers(&RequestHeaders {
            user_agent: Some(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
            ),
            sec_ch_ua: Some(r#""Not/A)Brand";v="8", "Chromium";v="130", "Brave";v="130""#),
            sec_ch_ua_platform: Some(r#""Windows""#),
            sec_ch_ua_platform_version: Some(r#""15.0.0""#),
            sec_ch_ua_mobile: Some("?0"),
            sec_ch_ua_model: None,
        });
        assert_eq!(device.browser_name, "Brave");
        assert_eq!(device.browser_icon, "brave");
        assert_eq!(device.os_name, "Windows");
        assert_eq!(device.os_version.as_deref(), Some("11"));
        assert_eq!(device.device_type, "desktop");
    }

    #[test]
    fn handles_empty_and_unknown_headers_gracefully() {
        let empty = parse_from_user_agent(None);
        assert_eq!(empty.device_type, "unknown");
        assert_eq!(empty.os_name, "Unknown");
        assert_eq!(empty.browser_name, "Unknown");
        assert_eq!(empty.summary, "未知设备");
    }
}
