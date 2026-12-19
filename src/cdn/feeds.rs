//! Official CDN IP range feeds (whitelisted URLs via outbound proxy) and manual upload parsers.
use super::model::{CdnKind, CdnSignal, EvidenceStrength, RuleDef};
use super::{settings, store};
use crate::outbound_proxy;
use deadpool_postgres::Pool;
use ipnet::IpNet;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::str::FromStr;
use std::time::Duration;
use tracing::{info, warn};

pub(crate) const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
const FEED_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Debug)]
pub(crate) struct RefreshReport {
    pub source: String,
    pub entry_count: usize,
    pub activated: bool,
    pub error: Option<String>,
}

/// Normalize plain-text CIDR lines (e.g. Cloudflare `/ips-v4`, `/ips-v6`).
pub(crate) fn parse_plain_cidrs(
    body: &str,
    id: &str,
    provider: &str,
    kind: CdnKind,
) -> Result<Vec<RuleDef>, String> {
    let mut values: BTreeSet<String> = BTreeSet::new();
    for line in body.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let net = IpNet::from_str(trimmed).map_err(|_| format!("无效 CIDR: {trimmed}"))?;
        values.insert(net.trunc().to_string());
    }
    if values.is_empty() {
        return Err("未解析到任何有效 CIDR".into());
    }
    Ok(vec![RuleDef {
        id: id.to_owned(),
        provider: provider.to_owned(),
        kind,
        signal: CdnSignal::IpRange,
        strength: EvidenceStrength::Strong,
        dedicated: true,
        values: values.into_iter().collect(),
        source: "official_feed".to_owned(),
        note: format!("feed:{id}"),
        override_rule_id: None,
        enabled: true,
    }])
}

/// Parse AWS `ip-ranges.json`, keeping `service == "CLOUDFRONT"` and excluding `CLOUDFRONT_ORIGIN_FACING`.
pub(crate) fn parse_aws_cloudfront(body: &[u8]) -> Result<Vec<RuleDef>, String> {
    let val: Value = serde_json::from_slice(body).map_err(|e| format!("AWS JSON 解析失败: {e}"))?;
    let mut values: BTreeSet<String> = BTreeSet::new();
    for key in ["prefixes", "ipv6_prefixes"] {
        let prefix_key = if key == "prefixes" {
            "ip_prefix"
        } else {
            "ipv6_prefix"
        };
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for item in arr {
                let service = item.get("service").and_then(Value::as_str).unwrap_or("");
                if service != "CLOUDFRONT" {
                    continue;
                }
                if let Some(cidr) = item.get(prefix_key).and_then(Value::as_str)
                    && let Ok(net) = IpNet::from_str(cidr)
                {
                    values.insert(net.trunc().to_string());
                }
            }
        }
    }
    if values.is_empty() {
        return Err("AWS ip-ranges 中未找到 CLOUDFRONT 网段".into());
    }
    Ok(vec![RuleDef {
        id: "aws-cloudfront-feed".to_owned(),
        provider: "cloudfront".to_owned(),
        kind: CdnKind::Cdn,
        signal: CdnSignal::IpRange,
        strength: EvidenceStrength::Strong,
        dedicated: true,
        values: values.into_iter().collect(),
        source: "official_feed".to_owned(),
        note: "aws_ip_ranges (CLOUDFRONT, excludes CLOUDFRONT_ORIGIN_FACING)".to_owned(),
        override_rule_id: None,
        enabled: true,
    }])
}

/// Parse Fastly `public-ip-list` JSON (`addresses` and `ipv6_addresses`).
pub(crate) fn parse_fastly_json(body: &[u8]) -> Result<Vec<RuleDef>, String> {
    let val: Value =
        serde_json::from_slice(body).map_err(|e| format!("Fastly JSON 解析失败: {e}"))?;
    let mut values: BTreeSet<String> = BTreeSet::new();
    for key in ["addresses", "ipv6_addresses"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for cidr in arr.iter().filter_map(Value::as_str) {
                if let Ok(net) = IpNet::from_str(cidr) {
                    values.insert(net.trunc().to_string());
                }
            }
        }
    }
    if values.is_empty() {
        return Err("Fastly 列表为空".into());
    }
    Ok(vec![RuleDef {
        id: "fastly-feed".to_owned(),
        provider: "fastly".to_owned(),
        kind: CdnKind::Cdn,
        signal: CdnSignal::IpRange,
        strength: EvidenceStrength::Strong,
        dedicated: true,
        values: values.into_iter().collect(),
        source: "official_feed".to_owned(),
        note: "fastly public-ip-list".to_owned(),
        override_rule_id: None,
        enabled: true,
    }])
}

/// Parse Google `goog.json` minus `cloud.json` (edge proxy ranges).
pub(crate) fn parse_google_edge(
    goog_bytes: &[u8],
    cloud_bytes: &[u8],
) -> Result<Vec<RuleDef>, String> {
    let extract = |bytes: &[u8]| -> Result<BTreeSet<String>, String> {
        let val: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let mut set = BTreeSet::new();
        if let Some(arr) = val.get("prefixes").and_then(Value::as_array) {
            for item in arr {
                if let Some(cidr) = item
                    .get("ipv4Prefix")
                    .or_else(|| item.get("ipv6Prefix"))
                    .and_then(Value::as_str)
                    && let Ok(net) = IpNet::from_str(cidr)
                {
                    set.insert(net.trunc().to_string());
                }
            }
        }
        Ok(set)
    };
    let goog = extract(goog_bytes)?;
    let cloud = extract(cloud_bytes)?;
    let diff: Vec<String> = goog.difference(&cloud).cloned().collect();
    if diff.is_empty() {
        return Err("Google edge 差集为空".into());
    }
    Ok(vec![RuleDef {
        id: "google-edge-feed".to_owned(),
        provider: "google_edge".to_owned(),
        kind: CdnKind::EdgeProxy,
        signal: CdnSignal::IpRange,
        strength: EvidenceStrength::Medium,
        dedicated: false,
        values: diff,
        source: "official_feed".to_owned(),
        note: "goog.json minus cloud.json".to_owned(),
        override_rule_id: None,
        enabled: true,
    }])
}

/// Parse Azure Service Tags JSON (`AzureFrontDoor.Frontend`), plain CIDR list, or normalized RuleDef JSON.
pub(crate) fn parse_uploaded_dataset(source: &str, bytes: &[u8]) -> Result<Vec<RuleDef>, String> {
    if bytes.len() > MAX_FEED_BYTES {
        return Err(format!("上传数据超过上限 {MAX_FEED_BYTES} 字节"));
    }
    if let Ok(val) = serde_json::from_slice::<Value>(bytes) {
        if val.is_array() {
            let rules: Vec<RuleDef> =
                serde_json::from_value(val).map_err(|e| format!("规则数组解析失败: {e}"))?;
            if rules.is_empty() {
                return Err("规则数组为空".into());
            }
            return Ok(rules);
        }
        if let Some(values) = val.get("values").and_then(Value::as_array) {
            let mut cidrs = BTreeSet::new();
            for item in values {
                let name = item.get("name").and_then(Value::as_str).unwrap_or("");
                if !name.eq_ignore_ascii_case("AzureFrontDoor.Frontend") {
                    continue;
                }
                if let Some(prefixes) = item
                    .pointer("/properties/addressPrefixes")
                    .and_then(Value::as_array)
                {
                    for cidr in prefixes.iter().filter_map(Value::as_str) {
                        if let Ok(net) = IpNet::from_str(cidr) {
                            cidrs.insert(net.trunc().to_string());
                        }
                    }
                }
            }
            if !cidrs.is_empty() {
                return Ok(vec![RuleDef {
                    id: format!("upload-{source}"),
                    provider: "azure_frontdoor".to_owned(),
                    kind: CdnKind::EdgeProxy,
                    signal: CdnSignal::IpRange,
                    strength: EvidenceStrength::Strong,
                    dedicated: true,
                    values: cidrs.into_iter().collect(),
                    source: "official_feed".to_owned(),
                    note: "Azure Service Tags AzureFrontDoor.Frontend".to_owned(),
                    override_rule_id: None,
                    enabled: true,
                }]);
            }
            return Err("Azure Service Tags 中未找到 AzureFrontDoor.Frontend".into());
        }
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "上传文件不是有效 UTF-8 文本")?;
    let provider = if source.contains("azure") {
        "azure_frontdoor"
    } else if source.contains("sucuri") {
        "sucuri"
    } else if source.contains("imperva") {
        "imperva"
    } else if source.contains("cloudflare") {
        "cloudflare"
    } else if source.contains("fastly") {
        "fastly"
    } else {
        source.strip_prefix("upload:").unwrap_or(source)
    };
    parse_plain_cidrs(text, &format!("upload-{source}"), provider, CdnKind::Cdn)
}

fn build_http_client(
    proxy: Option<&outbound_proxy::ProxyConfig>,
) -> Result<reqwest::Client, String> {
    let default_proxy = outbound_proxy::ProxyConfig::default();
    let cfg = proxy.unwrap_or(&default_proxy);
    let builder = reqwest::Client::builder()
        .https_only(true)
        .timeout(FEED_TIMEOUT)
        .connect_timeout(Duration::from_secs(5))
        .user_agent("network-mapping-cdn-feed/1.0");
    cfg.apply_to(builder)
        .map_err(|e| e.code.to_owned())?
        .build()
        .map_err(|e| e.to_string())
}

async fn fetch_bounded(client: &reqwest::Client, url: &str) -> Result<Vec<u8>, String> {
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("拉取失败: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > MAX_FEED_BYTES {
        return Err(format!("响应体超过上限 {MAX_FEED_BYTES} 字节"));
    }
    Ok(bytes.to_vec())
}

/// Refresh all whitelisted official feeds.
pub(crate) async fn refresh_all(
    pool: &Pool,
    proxy: Option<&outbound_proxy::ProxyConfig>,
    actor_user_id: Option<i32>,
) -> Vec<RefreshReport> {
    let cfg = settings::read(pool).await;
    let client = match build_http_client(proxy) {
        Ok(c) => c,
        Err(error) => {
            return vec![RefreshReport {
                source: "all".into(),
                entry_count: 0,
                activated: false,
                error: Some(error),
            }];
        }
    };

    let mut reports = Vec::new();
    let specs: &[(&str, &str)] = &[
        ("cloudflare_ipv4", "https://www.cloudflare.com/ips-v4"),
        ("cloudflare_ipv6", "https://www.cloudflare.com/ips-v6"),
        (
            "aws_ip_ranges",
            "https://ip-ranges.amazonaws.com/ip-ranges.json",
        ),
        ("fastly_ips", "https://api.fastly.com/public-ip-list"),
    ];

    for &(source, url) in specs {
        let parsed = match fetch_bounded(&client, url).await {
            Ok(bytes) => match source {
                "cloudflare_ipv4" | "cloudflare_ipv6" => std::str::from_utf8(&bytes)
                    .map_err(|_| "UTF-8 error".to_owned())
                    .and_then(|s| parse_plain_cidrs(s, source, "cloudflare", CdnKind::Cdn)),
                "aws_ip_ranges" => parse_aws_cloudfront(&bytes),
                "fastly_ips" => parse_fastly_json(&bytes),
                _ => Err("unknown feed".into()),
            },
            Err(e) => Err(e),
        };
        match parsed {
            Ok(rules) => {
                match store::stage_dataset(
                    pool,
                    source,
                    &rules,
                    cfg.auto_activate,
                    cfg.max_change_ratio,
                    actor_user_id,
                )
                .await
                {
                    Ok((summary, activated)) => {
                        if activated && actor_user_id.is_none() {
                            record_auto_activate_audit(pool, &summary).await;
                        }
                        reports.push(RefreshReport {
                            source: source.into(),
                            entry_count: summary.entry_count as usize,
                            activated,
                            error: None,
                        });
                    }
                    Err(e) => reports.push(RefreshReport {
                        source: source.into(),
                        entry_count: 0,
                        activated: false,
                        error: Some(e),
                    }),
                }
            }
            Err(e) => reports.push(RefreshReport {
                source: source.into(),
                entry_count: 0,
                activated: false,
                error: Some(e),
            }),
        }
    }

    // Google Edge = goog.json - cloud.json
    let google_res = async {
        let goog = fetch_bounded(&client, "https://www.gstatic.com/ipranges/goog.json").await?;
        let cloud = fetch_bounded(&client, "https://www.gstatic.com/ipranges/cloud.json").await?;
        parse_google_edge(&goog, &cloud)
    }
    .await;
    match google_res {
        Ok(rules) => {
            if let Ok((summary, activated)) = store::stage_dataset(
                pool,
                "google_edge_ips",
                &rules,
                cfg.auto_activate,
                cfg.max_change_ratio,
                actor_user_id,
            )
            .await
            {
                if activated && actor_user_id.is_none() {
                    record_auto_activate_audit(pool, &summary).await;
                }
                reports.push(RefreshReport {
                    source: "google_edge_ips".into(),
                    entry_count: summary.entry_count as usize,
                    activated,
                    error: None,
                });
            }
        }
        Err(e) => reports.push(RefreshReport {
            source: "google_edge_ips".into(),
            entry_count: 0,
            activated: false,
            error: Some(e),
        }),
    }

    reports
}

async fn record_auto_activate_audit(pool: &Pool, summary: &store::DatasetSummary) {
    let mut event =
        crate::audit::AuditEvent::system("configuration", "cdn_dataset.activate", "success")
            .resource("cdn_dataset", summary.id.to_string());
    event.metadata =
        json!({"source": summary.source, "entry_count": summary.entry_count, "auto": true});
    let ctx = crate::audit::AuditContext::cli("cdn_feed_refresh");
    if !crate::audit::write_standalone(pool, &ctx, &event).await {
        warn!(
            event = "CdnAutoActivateAuditFailed",
            dataset_id = summary.id
        );
    }
}

/// Periodic background task for automatic official feed refresh.
pub(crate) async fn run_scheduler(
    pool: Pool,
    global_proxy: crate::network_proxy::GlobalProxyState,
) {
    loop {
        let cfg = settings::read(&pool).await;
        if cfg.feeds_enabled {
            let resolved = global_proxy
                .resolve(&outbound_proxy::ProxyConfig::default())
                .await
                .ok();
            let reports = refresh_all(&pool, resolved.as_ref(), None).await;
            let ok = reports.iter().filter(|r| r.error.is_none()).count();
            let err = reports.len() - ok;
            info!(event = "CdnFeedRefreshTick", ok, err);
            let wait_secs = u64::from(cfg.refresh_interval_hours.max(1)) * 3600;
            tokio::time::sleep(Duration::from_secs(wait_secs)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloudflare_aws_fastly_google_and_azure_feeds() {
        let cf = parse_plain_cidrs(
            "# comment\n173.245.48.0/20\n104.16.0.0/13\n",
            "cf-v4",
            "cloudflare",
            CdnKind::Cdn,
        )
        .unwrap();
        assert_eq!(cf[0].values.len(), 2);

        let aws = br#"{
            "prefixes": [
                {"ip_prefix": "13.32.0.0/15", "service": "CLOUDFRONT"},
                {"ip_prefix": "3.5.0.0/16", "service": "CLOUDFRONT_ORIGIN_FACING"},
                {"ip_prefix": "52.1.0.0/16", "service": "EC2"}
            ],
            "ipv6_prefixes": [
                {"ipv6_prefix": "2600:9000::/28", "service": "CLOUDFRONT"}
            ]
        }"#;
        let cf_rules = parse_aws_cloudfront(aws).unwrap();
        assert_eq!(cf_rules[0].values, vec!["13.32.0.0/15", "2600:9000::/28"]);

        let fastly = br#"{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e40::/32"]}"#;
        assert_eq!(parse_fastly_json(fastly).unwrap()[0].values.len(), 2);

        let goog =
            br#"{"prefixes":[{"ipv4Prefix":"142.250.0.0/15"},{"ipv4Prefix":"34.0.0.0/15"}]}"#;
        let cloud = br#"{"prefixes":[{"ipv4Prefix":"34.0.0.0/15"}]}"#;
        assert_eq!(
            parse_google_edge(goog, cloud).unwrap()[0].values,
            vec!["142.250.0.0/15"]
        );

        let azure = br#"{"values":[
            {"name":"Storage","properties":{"addressPrefixes":["13.64.0.0/16"]}},
            {"name":"AzureFrontDoor.Frontend","properties":{"addressPrefixes":["147.243.0.0/16"]}}
        ]}"#;
        let az = parse_uploaded_dataset("azure_frontdoor", azure).unwrap();
        assert_eq!(az[0].values, vec!["147.243.0.0/16"]);
    }
}
