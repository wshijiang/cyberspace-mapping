//! Public Do Not Scan (opt-out) request submission, status lookup, administrator review workflow,
//! and optional automatic email notifications.
//!
//! Submitted targets stay pending until an administrator explicitly approves the request,
//! at which point IP/CIDR and domain targets are atomically merged into the runtime
//! exclusion policies (`automatic_target` and `dns_follow_up`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use actix_web::{HttpRequest, HttpResponse, http::Method, web};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use ipnet::IpNet;
use lettre::{
    Message,
    message::{Mailbox, MultiPart},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;
use tokio_postgres::Row;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::access::ADMIN;
use crate::admin::{
    MailRetryPolicy, UserBaseI, get_mail_sender_key_from_database, get_mail_settings_from_database,
    try_send_email,
};
use crate::audit::{AuditContext, AuditEvent, write as write_audit, write_standalone};
use crate::client_device::{ClientDevice, parse_from_request, parse_from_user_agent};
use crate::client_ip::request_ip;
use crate::config::{AutomaticTargetConfig, EmailConfig, ServerConfig};
use crate::dns_follow_up::{DnsFollowUpConfig, canonical_exclusion};
use crate::human_verification::{self, Proof};
use crate::logs::write::request_id;
use crate::network_proxy::GlobalProxyState;
use crate::runtime_config::{
    AUTOMATIC_TARGET_NAMESPACE, DNS_FOLLOW_UP_NAMESPACE, PersistError, RuntimeSettings, persist,
    persist_in_transaction,
};

pub const NAMESPACE: &str = "do_not_scan";
pub const PUBLIC_STATUS_PATH: &str = "/api/do-not-scan/status";
pub const PUBLIC_SUBMIT_PATH: &str = "/api/do-not-scan/requests";
pub const PUBLIC_QUERY_PATH: &str = "/api/do-not-scan/requests/query";
pub const PUBLIC_BODY_LIMIT: usize = 32 * 1024;
pub const PUBLIC_QUERY_BODY_LIMIT: usize = 8 * 1024;
pub const HUMAN_VERIFICATION_ACTION: &str = "do_not_scan";

const MAX_TITLE_CHARS: usize = 120;
const MIN_TITLE_CHARS: usize = 2;
const MAX_EMAIL_CHARS: usize = 254;
const MAX_REVIEW_NOTE_CHARS: usize = 500;
const MAX_IP_TARGETS_PER_REQUEST: usize = 100;
const MAX_DOMAIN_TARGETS_PER_REQUEST: usize = 100;
const MAX_EXCLUDED_DOMAINS: usize = 256;
const MAX_CAPTURED_HEADERS: usize = 40;
const MAX_CAPTURED_HEADER_VALUE_CHARS: usize = 512;
const MIN_SUBMISSION_IPV4_PREFIX: u8 = 16;
const MIN_SUBMISSION_IPV6_PREFIX: u8 = 32;
const MAX_CONCURRENT_EMAIL_SENDS: usize = 8;

const VALID_USER_TYPES: &[&str] = &[
    "personal",
    "enterprise",
    "isp",
    "government_education",
    "security_researcher",
    "other",
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct DoNotScanSettings {
    /// Controls whether public Do Not Scan request submission and status queries are enabled.
    pub enabled: bool,
    /// Controls whether status notification emails are automatically sent to the submitter email.
    pub auto_send_email: bool,
}

impl Default for DoNotScanSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_send_email: false,
        }
    }
}

impl DoNotScanSettings {
    pub fn validate(&self) -> Result<(), String> {
        Ok(())
    }
}

pub fn is_public_request(method: &Method, path: &str) -> bool {
    (matches!(*method, Method::GET | Method::HEAD) && path == PUBLIC_STATUS_PATH)
        || (*method == Method::POST && matches!(path, PUBLIC_SUBMIT_PATH | PUBLIC_QUERY_PATH))
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource(PUBLIC_STATUS_PATH)
            .route(web::get().to(public_status))
            .route(web::head().to(public_status)),
    )
    .service(
        web::resource(PUBLIC_SUBMIT_PATH)
            .app_data(web::JsonConfig::default().limit(PUBLIC_BODY_LIMIT))
            .route(web::post().to(submit_request)),
    )
    .service(
        web::resource(PUBLIC_QUERY_PATH)
            .app_data(web::JsonConfig::default().limit(PUBLIC_QUERY_BODY_LIMIT))
            .route(web::post().to(query_request)),
    )
    .service(
        web::resource("/api/admin/do-not-scan/settings")
            .route(web::get().to(get_settings))
            .route(web::put().to(update_settings)),
    )
    .service(web::resource("/api/admin/do-not-scan/requests").route(web::get().to(list_requests)))
    .service(
        web::resource("/api/admin/do-not-scan/requests/{id}/approve")
            .route(web::post().to(approve_request)),
    )
    .service(
        web::resource("/api/admin/do-not-scan/requests/{id}/reject")
            .route(web::post().to(reject_request)),
    );
}

#[derive(Debug, Deserialize)]
pub struct SubmitDoNotScanRequest {
    pub title: String,
    #[serde(default)]
    pub ip_targets: Vec<String>,
    #[serde(default)]
    pub domain_targets: Vec<String>,
    pub contact_email: String,
    pub user_type: String,
    #[serde(default)]
    pub human_verification: Option<Proof>,
}

#[derive(Debug, Deserialize)]
pub struct QueryDoNotScanRequest {
    pub id: String,
    pub contact_email: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateDoNotScanSettingsRequest {
    pub enabled: bool,
    pub auto_send_email: bool,
    pub expected_revision: i64,
}

#[derive(Debug, Deserialize)]
pub struct ListDoNotScanQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub page_size: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ReviewDecisionRequest {
    #[serde(default)]
    pub review_note: String,
}

#[derive(Debug, Serialize)]
pub struct DoNotScanRequestRecord {
    pub id: Uuid,
    pub title: String,
    pub ip_targets: Vec<String>,
    pub domain_targets: Vec<String>,
    pub contact_email: String,
    pub user_type: String,
    pub status: String,
    pub source_ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_device: Option<ClientDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_headers: Option<serde_json::Value>,
    pub request_id: Option<String>,
    pub reviewed_by_user_id: Option<i32>,
    pub reviewed_by_username: Option<String>,
    pub review_note: Option<String>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub applied_cidrs: Vec<String>,
    pub applied_domains: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct PublicDoNotScanRequestRecord {
    pub id: Uuid,
    pub title: String,
    pub ip_targets: Vec<String>,
    pub domain_targets: Vec<String>,
    pub contact_email: String,
    pub user_type: String,
    pub status: String,
    pub review_note: Option<String>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub applied_cidrs: Vec<String>,
    pub applied_domains: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub struct DoNotScanStatusCounts {
    pub pending: i64,
    pub approved: i64,
    pub rejected: i64,
    pub all: i64,
}

#[derive(Debug, PartialEq, Eq)]
struct ValidatedSubmission {
    title: String,
    ip_targets: Vec<String>,
    domain_targets: Vec<String>,
    contact_email: String,
    user_type: String,
}

#[derive(Clone, Copy, Debug)]
enum EmailNotificationKind {
    Approved,
    Rejected,
}

#[derive(Clone, Debug)]
struct EmailNotificationPayload {
    kind: EmailNotificationKind,
    id: Uuid,
    title: String,
    contact_email: String,
    ip_targets: Vec<String>,
    domain_targets: Vec<String>,
    review_note: Option<String>,
}

fn has_disallowed_control_chars(value: &str) -> bool {
    value.chars().any(|ch| ch.is_control())
}

fn escape_ilike_pattern(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' | '%' | '_' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            _ => escaped.push(ch),
        }
    }
    escaped
}

fn normalize_ip_or_cidr(raw: &str) -> Result<IpNet, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("IP 或 CIDR 不能为空".to_owned());
    }
    let net = if trimmed.contains('/') {
        trimmed
            .parse::<IpNet>()
            .map_err(|_| format!("无效的 IP/CIDR：{trimmed}"))?
    } else {
        let addr = trimmed
            .parse::<IpAddr>()
            .map_err(|_| format!("无效的 IP/CIDR：{trimmed}"))?;
        IpNet::from(addr)
    };
    if net.prefix_len() == 0 {
        return Err(format!("不允许排除全网地址段：{trimmed}"));
    }
    Ok(net.trunc())
}

fn normalize_submission_ip_or_cidr(raw: &str) -> Result<IpNet, String> {
    let net = normalize_ip_or_cidr(raw)?;
    match net {
        IpNet::V4(v4) if v4.prefix_len() < MIN_SUBMISSION_IPV4_PREFIX => Err(format!(
            "IPv4 网段范围过大（最小允许 /{MIN_SUBMISSION_IPV4_PREFIX}）：{}",
            raw.trim()
        )),
        IpNet::V6(v6) if v6.prefix_len() < MIN_SUBMISSION_IPV6_PREFIX => Err(format!(
            "IPv6 网段范围过大（最小允许 /{MIN_SUBMISSION_IPV6_PREFIX}）：{}",
            raw.trim()
        )),
        _ => Ok(net),
    }
}

fn validate_contact_email(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EMAIL_CHARS {
        return Err("请填写有效的联系邮箱".to_owned());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err("联系邮箱不能包含空白或控制字符".to_owned());
    }
    let parsed: lettre::Address = trimmed.parse().map_err(|_| "联系邮箱格式无效".to_owned())?;
    let domain = parsed.domain();
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err("联系邮箱域名格式无效".to_owned());
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_submission(payload: &SubmitDoNotScanRequest) -> Result<ValidatedSubmission, String> {
    let title = payload.title.trim();
    let title_len = title.chars().count();
    if !(MIN_TITLE_CHARS..=MAX_TITLE_CHARS).contains(&title_len) {
        return Err(format!(
            "标题长度需在 {MIN_TITLE_CHARS} 到 {MAX_TITLE_CHARS} 个字符之间"
        ));
    }
    if has_disallowed_control_chars(title) {
        return Err("标题不能包含控制字符".to_owned());
    }

    let user_type = payload.user_type.trim();
    if !VALID_USER_TYPES.contains(&user_type) {
        return Err("请选择有效的用户类型".to_owned());
    }

    let contact_email = validate_contact_email(&payload.contact_email)?;

    let raw_ips: Vec<&str> = payload
        .ip_targets
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();
    let raw_domains: Vec<&str> = payload
        .domain_targets
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .collect();

    if raw_ips.is_empty() && raw_domains.is_empty() {
        return Err("请至少填写一个 IP/CIDR 或域名目标".to_owned());
    }
    if raw_ips.len() > MAX_IP_TARGETS_PER_REQUEST {
        return Err(format!(
            "单次提交的 IP/CIDR 目标不能超过 {MAX_IP_TARGETS_PER_REQUEST} 条"
        ));
    }
    if raw_domains.len() > MAX_DOMAIN_TARGETS_PER_REQUEST {
        return Err(format!(
            "单次提交的域名目标不能超过 {MAX_DOMAIN_TARGETS_PER_REQUEST} 条"
        ));
    }

    let mut normalized_ips = Vec::with_capacity(raw_ips.len());
    for raw in raw_ips {
        normalized_ips.push(normalize_submission_ip_or_cidr(raw)?);
    }
    let ip_targets = coalesce_ip_nets(normalized_ips)
        .into_iter()
        .map(|net| net.to_string())
        .collect::<Vec<_>>();

    let mut domain_set = BTreeSet::new();
    for raw in raw_domains {
        let canonical =
            canonical_exclusion(raw).map_err(|_| format!("无效的域名或通配符规则：{raw}"))?;
        domain_set.insert(canonical);
    }
    let domain_targets = domain_set.into_iter().collect::<Vec<_>>();

    Ok(ValidatedSubmission {
        title: title.to_owned(),
        ip_targets,
        domain_targets,
        contact_email,
        user_type: user_type.to_owned(),
    })
}

fn validate_review_note(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REVIEW_NOTE_CHARS {
        return Err(format!("审核备注最多 {MAX_REVIEW_NOTE_CHARS} 个字符"));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t')
    {
        return Err("审核备注包含非法控制字符".to_owned());
    }
    Ok(Some(trimmed.to_owned()))
}

fn coalesce_ip_nets(mut nets: Vec<IpNet>) -> Vec<IpNet> {
    for net in &mut nets {
        *net = net.trunc();
    }
    nets.sort_by_key(|net| match net {
        IpNet::V4(v4) => (0_u8, v4.prefix_len(), u128::from(u32::from(v4.network()))),
        IpNet::V6(v6) => (1_u8, v6.prefix_len(), u128::from(v6.network())),
    });

    let mut kept: Vec<IpNet> = Vec::with_capacity(nets.len());
    for net in nets {
        if kept
            .iter()
            .any(|existing| existing.contains(&net.network()))
        {
            continue;
        }
        kept.push(net);
    }
    kept
}

fn merge_cidr_lists(existing: &[String], additions: &[String]) -> Result<Vec<String>, String> {
    let mut nets = Vec::with_capacity(existing.len() + additions.len());
    for raw in existing.iter().chain(additions.iter()) {
        nets.push(normalize_ip_or_cidr(raw)?);
    }
    Ok(coalesce_ip_nets(nets)
        .into_iter()
        .map(|net| net.to_string())
        .collect())
}

fn merge_domain_lists(existing: &[String], additions: &[String]) -> Result<Vec<String>, String> {
    let mut merged = BTreeSet::new();
    for raw in existing.iter().chain(additions.iter()) {
        merged.insert(canonical_exclusion(raw)?);
    }

    let wildcards: Vec<String> = merged
        .iter()
        .filter_map(|rule| rule.strip_prefix("*.").map(str::to_owned))
        .collect();

    let compacted: Vec<String> = merged
        .into_iter()
        .filter(|rule| {
            let candidate = rule.strip_prefix("*.").unwrap_or(rule.as_str());
            !wildcards.iter().any(|base| {
                candidate.len() > base.len() + 1 && candidate.ends_with(&format!(".{base}"))
            })
        })
        .collect();

    if compacted.len() > MAX_EXCLUDED_DOMAINS {
        return Err(format!(
            "合并后排除域名总数将达到 {} 条，超过全局上限 {MAX_EXCLUDED_DOMAINS} 条",
            compacted.len()
        ));
    }

    Ok(compacted)
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_email_content(payload: &EmailNotificationPayload) -> (String, String, String) {
    let (subject, heading, status_text, summary) = match payload.kind {
        EmailNotificationKind::Approved => (
            format!("[Cyberspace Mapping] 不要扫描申请已通过（{}）", payload.id),
            "不要扫描申请已通过",
            "已通过并纳入排除名单",
            "您的不要扫描申请已通过管理员审核，对应目标已合并写入系统排除名单并立即生效。",
        ),
        EmailNotificationKind::Rejected => (
            format!("[Cyberspace Mapping] 不要扫描申请未通过（{}）", payload.id),
            "不要扫描申请未通过审核",
            "已拒绝",
            "您的不要扫描申请未通过管理员审核，相关目标未被加入排除名单。",
        ),
    };

    let ip_list = if payload.ip_targets.is_empty() {
        "无".to_owned()
    } else {
        payload.ip_targets.join(", ")
    };
    let domain_list = if payload.domain_targets.is_empty() {
        "无".to_owned()
    } else {
        payload.domain_targets.join(", ")
    };

    let mut plain = format!(
        "{heading}\n\n{summary}\n\n申请编号：{}\n申请标题：{}\n当前状态：{status_text}\nIP / CIDR：{ip_list}\n域名：{domain_list}\n",
        payload.id, payload.title
    );
    if let Some(note) = payload.review_note.as_deref() {
        plain.push_str(&format!("审核备注：{note}\n"));
    }
    plain.push_str("\n此邮件由 Cyberspace Mapping 系统自动发送，请勿直接回复。\n");

    let note_html = match payload.review_note.as_deref() {
        Some(note) => format!(
            "<tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">审核备注</td><td style=\"padding:6px 0;\">{}</td></tr>",
            escape_html(note)
        ),
        None => String::new(),
    };

    let html = format!(
        "<!DOCTYPE html><html lang=\"zh-CN\"><body style=\"font-family:system-ui,-apple-system,sans-serif;background:#f8f9fa;padding:24px;color:#18181b;\">\
         <div style=\"max-width:600px;margin:0 auto;background:#ffffff;border:1px solid #e4e4e7;border-radius:10px;padding:24px;\">\
         <h2 style=\"margin:0 0 12px;font-size:18px;\">{heading}</h2>\
         <p style=\"margin:0 0 16px;font-size:14px;line-height:1.6;color:#3f3f46;\">{summary}</p>\
         <table style=\"width:100%;border-collapse:collapse;font-size:14px;\">\
         <tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">申请编号</td><td style=\"padding:6px 0;font-family:monospace;\">{}</td></tr>\
         <tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">申请标题</td><td style=\"padding:6px 0;\">{}</td></tr>\
         <tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">当前状态</td><td style=\"padding:6px 0;font-weight:600;\">{status_text}</td></tr>\
         <tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">IP / CIDR</td><td style=\"padding:6px 0;font-family:monospace;\">{}</td></tr>\
         <tr><td style=\"padding:6px 12px 6px 0;color:#666;white-space:nowrap;\">域名</td><td style=\"padding:6px 0;font-family:monospace;\">{}</td></tr>\
         {note_html}\
         </table>\
         <p style=\"margin:20px 0 0;font-size:12px;color:#71717a;\">此邮件由 Cyberspace Mapping 系统自动发送，请勿直接回复。</p>\
         </div></body></html>",
        payload.id,
        escape_html(&payload.title),
        escape_html(&ip_list),
        escape_html(&domain_list),
    );

    (subject, plain, html)
}

async fn resolve_email_transport(
    pool: &Pool,
    encryption_key: &str,
) -> Result<(EmailConfig, u16), String> {
    if let Some(transport) = crate::notification::email_transport(pool, encryption_key)
        .await
        .map_err(|_| "邮件渠道传输配置无法读取".to_owned())?
    {
        return Ok(transport);
    }

    let settings = get_mail_settings_from_database(pool)
        .await
        .map_err(|error_value| error_value.to_string())?;
    if settings.smtp_host.trim().is_empty() || settings.sender.trim().is_empty() {
        return Err("尚未配置 SMTP 邮件服务器".to_owned());
    }
    let sender_key = get_mail_sender_key_from_database(pool, encryption_key)
        .await
        .map_err(|error_value| error_value.to_string())?
        .ok_or_else(|| "尚未配置发件邮箱密钥".to_owned())?;
    Ok((
        EmailConfig {
            proxy: Default::default(),
            host: settings.smtp_host,
            account_username: settings.sender,
            account_password: sender_key,
        },
        settings.smtp_port,
    ))
}

async fn send_status_email_now(
    pool: &Pool,
    encryption_key: &str,
    network_proxy: &GlobalProxyState,
    payload: &EmailNotificationPayload,
) -> Result<(), String> {
    let (email_config, port) = resolve_email_transport(pool, encryption_key).await?;
    let proxy = network_proxy
        .resolve(&email_config.proxy)
        .await
        .map_err(|_| "邮件代理配置无法读取".to_owned())?;
    let email_config = EmailConfig {
        proxy,
        ..email_config
    };

    let (subject, plain, html) = build_email_content(payload);
    let from_address = email_config
        .account_username
        .parse()
        .map_err(|_| "发件邮箱地址格式无效".to_owned())?;
    let to_address = payload
        .contact_email
        .parse()
        .map_err(|_| "收件邮箱地址格式无效".to_owned())?;
    let message = Message::builder()
        .from(Mailbox::new(
            Some("Cyberspace Mapping".to_owned()),
            from_address,
        ))
        .to(Mailbox::new(None, to_address))
        .subject(subject)
        .multipart(MultiPart::alternative_plain_html(plain, html))
        .map_err(|error_value| error_value.to_string())?;

    try_send_email(&email_config, port, message, MailRetryPolicy::Background)
        .await
        .map_err(|error_value| error_value.to_string())?;
    Ok(())
}

fn email_send_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(MAX_CONCURRENT_EMAIL_SENDS)))
}

fn spawn_status_email_if_enabled(
    auto_send_email: bool,
    pool: Pool,
    encryption_key: String,
    network_proxy: GlobalProxyState,
    payload: EmailNotificationPayload,
) {
    if !auto_send_email {
        return;
    }
    let Ok(permit) = Arc::clone(email_send_semaphore()).try_acquire_owned() else {
        warn!(
            event = "DoNotScanEmailConcurrencyLimitReached",
            request_id = %payload.id,
            notification_kind = ?payload.kind,
            max_concurrent = MAX_CONCURRENT_EMAIL_SENDS,
            "skipping Do Not Scan notification email because background send concurrency limit is reached"
        );
        return;
    };
    actix_web::rt::spawn(async move {
        let _permit = permit;
        let request_id_value = payload.id;
        let kind = payload.kind;
        match send_status_email_now(&pool, &encryption_key, &network_proxy, &payload).await {
            Ok(()) => {
                info!(
                    event = "DoNotScanEmailSent",
                    request_id = %request_id_value,
                    notification_kind = ?kind,
                    "sent Do Not Scan notification email"
                );
            }
            Err(error_value) => {
                warn!(
                    event = "DoNotScanEmailSendFailed",
                    request_id = %request_id_value,
                    notification_kind = ?kind,
                    error = %error_value,
                    "failed to send Do Not Scan notification email"
                );
            }
        }
    });
}

fn is_sensitive_header(name: &str) -> bool {
    const SENSITIVE_KEYWORDS: &[&str] =
        &["token", "secret", "auth", "jwt", "session", "key", "cookie"];
    matches!(
        name,
        "cookie"
            | "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "x-csrf-token"
            | "x-api-key"
    ) || SENSITIVE_KEYWORDS
        .iter()
        .any(|keyword| name.contains(keyword))
}

fn capture_request_headers(req: &HttpRequest) -> serde_json::Value {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if is_sensitive_header(&lower) {
            continue;
        }
        if !map.contains_key(&lower) && map.len() >= MAX_CAPTURED_HEADERS {
            continue;
        }
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let sanitized: String = raw
            .chars()
            .filter(|ch| !ch.is_control())
            .take(MAX_CAPTURED_HEADER_VALUE_CHARS)
            .collect();
        let trimmed = sanitized.trim();
        if trimmed.is_empty() {
            continue;
        }
        map.entry(lower)
            .and_modify(|existing| {
                let remaining = MAX_CAPTURED_HEADER_VALUE_CHARS
                    .saturating_sub(existing.chars().count().saturating_add(2));
                if remaining > 0 {
                    existing.push_str(", ");
                    existing.extend(trimmed.chars().take(remaining));
                }
            })
            .or_insert_with(|| trimmed.to_owned());
    }
    serde_json::Value::Object(
        map.into_iter()
            .map(|(k, v)| (k, serde_json::Value::String(v)))
            .collect(),
    )
}

fn row_to_record(row: &Row) -> DoNotScanRequestRecord {
    let user_agent: Option<String> = row.get("user_agent");
    let client_device = row
        .get::<_, Option<serde_json::Value>>("client_device")
        .and_then(|value| serde_json::from_value::<ClientDevice>(value).ok())
        .or_else(|| {
            user_agent
                .as_deref()
                .filter(|value| !value.trim().is_empty())
                .map(|value| parse_from_user_agent(Some(value)))
        });
    DoNotScanRequestRecord {
        id: row.get("id"),
        title: row.get("title"),
        ip_targets: row.get("ip_targets"),
        domain_targets: row.get("domain_targets"),
        contact_email: row.get("contact_email"),
        user_type: row.get("user_type"),
        status: row.get("status"),
        source_ip: row
            .get::<_, Option<IpAddr>>("source_ip")
            .map(|ip| ip.to_string()),
        user_agent,
        client_device,
        request_headers: row.get("request_headers"),
        request_id: row.get("request_id"),
        reviewed_by_user_id: row.get("reviewed_by_user_id"),
        reviewed_by_username: row.get("reviewed_by_username"),
        review_note: row.get("review_note"),
        reviewed_at: row.get("reviewed_at"),
        applied_cidrs: row.get("applied_cidrs"),
        applied_domains: row.get("applied_domains"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn row_to_public_record(row: &Row) -> PublicDoNotScanRequestRecord {
    PublicDoNotScanRequestRecord {
        id: row.get("id"),
        title: row.get("title"),
        ip_targets: row.get("ip_targets"),
        domain_targets: row.get("domain_targets"),
        contact_email: row.get("contact_email"),
        user_type: row.get("user_type"),
        status: row.get("status"),
        review_note: row.get("review_note"),
        reviewed_at: row.get("reviewed_at"),
        applied_cidrs: row.get("applied_cidrs"),
        applied_domains: row.get("applied_domains"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

async fn public_status(
    req: HttpRequest,
    runtime_settings: web::Data<RuntimeSettings>,
) -> HttpResponse {
    let settings = runtime_settings.do_not_scan.get().await.value;
    let mut response = HttpResponse::Ok();
    response.insert_header((actix_web::http::header::CACHE_CONTROL, "no-store"));
    if req.method() == Method::HEAD {
        response.finish()
    } else {
        response.json(json!({
            "success": true,
            "data": {
                "enabled": settings.enabled,
            }
        }))
    }
}

async fn get_settings(
    user: UserBaseI,
    pool: web::Data<Pool>,
    server_config: web::Data<ServerConfig>,
    runtime_settings: web::Data<RuntimeSettings>,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "message": "仅管理员可以查看不要扫描配置",
        }));
    }

    let snapshot = runtime_settings.do_not_scan.get().await;
    let mail_configured = resolve_email_transport(pool.get_ref(), &server_config.encrypt_key)
        .await
        .is_ok();

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "enabled": snapshot.value.enabled,
            "auto_send_email": snapshot.value.auto_send_email,
            "revision": snapshot.revision,
            "mail_configured": mail_configured,
        }
    }))
}

async fn update_settings(
    req: HttpRequest,
    user: UserBaseI,
    pool: web::Data<Pool>,
    server_config: web::Data<ServerConfig>,
    runtime_settings: web::Data<RuntimeSettings>,
    payload: web::Json<UpdateDoNotScanSettingsRequest>,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "message": "仅管理员可以修改不要扫描配置",
        }));
    }

    let previous = runtime_settings.do_not_scan.get().await;
    let next = DoNotScanSettings {
        enabled: payload.enabled,
        auto_send_email: payload.auto_send_email,
    };

    let revision = match persist(
        pool.get_ref(),
        NAMESPACE,
        payload.expected_revision,
        &next,
        "管理员更新不要扫描功能配置",
        user.id,
    )
    .await
    {
        Ok(revision) => revision,
        Err(PersistError::Conflict) => {
            return HttpResponse::Conflict().json(json!({
                "success": false,
                "message": "不要扫描配置已被其他管理员修改，请刷新后重试",
            }));
        }
        Err(PersistError::Other(message)) => {
            error!(
                event = "DoNotScanSettingsPersistError",
                error = %message,
                "failed to persist do_not_scan settings"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "保存不要扫描配置失败",
            }));
        }
    };

    runtime_settings
        .do_not_scan
        .replace(next.clone(), revision)
        .await;

    let mut audit_event = AuditEvent::user(
        "do_not_scan",
        "do_not_scan.settings_update",
        "success",
        &user,
    );
    audit_event.resource_type = Some("runtime_configuration".to_owned());
    audit_event.resource_id = Some(NAMESPACE.to_owned());
    audit_event.response_status = Some(200);
    audit_event.changes = Some(json!({
        "before": previous.value,
        "after": next,
    }));
    write_standalone(
        pool.get_ref(),
        &AuditContext::from_request(&req),
        &audit_event,
    )
    .await;

    let mail_configured = resolve_email_transport(pool.get_ref(), &server_config.encrypt_key)
        .await
        .is_ok();

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "enabled": next.enabled,
            "auto_send_email": next.auto_send_email,
            "revision": revision,
            "mail_configured": mail_configured,
        }
    }))
}

async fn submit_request(
    req: HttpRequest,
    pool: web::Data<Pool>,
    runtime_settings: web::Data<RuntimeSettings>,
    payload: web::Json<SubmitDoNotScanRequest>,
) -> HttpResponse {
    let settings = runtime_settings.do_not_scan.get().await.value;
    if !settings.enabled {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "code": "do_not_scan_disabled",
            "message": "管理员已关闭不要扫描申请功能",
        }));
    }

    let client_ip = request_ip(&req);

    let verification = match human_verification::for_request(&req).await {
        Ok(service) => service,
        Err(error_value) => {
            warn!(
                event = "DoNotScanHumanVerificationUnavailable",
                reason = error_value.reason(),
                "human verification config unavailable for do_not_scan request"
            );
            return error_value.response(&req);
        }
    };
    if let Err(error_value) = verification
        .verify_action(
            payload.human_verification.as_ref(),
            HUMAN_VERIFICATION_ACTION,
            client_ip,
        )
        .await
    {
        warn!(
            event = "DoNotScanHumanVerificationRejected",
            reason = error_value.reason(),
            "human verification failed for do_not_scan request"
        );
        return error_value.response(&req);
    }

    let validated = match validate_submission(&payload) {
        Ok(value) => value,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "code": "invalid_do_not_scan_request",
                "message": message,
            }));
        }
    };

    let id = Uuid::now_v7();
    let req_id = request_id(&req).to_string();
    let user_agent = req
        .headers()
        .get(actix_web::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(512).collect::<String>());
    let client_device = serde_json::to_value(parse_from_request(&req)).ok();
    let request_headers = capture_request_headers(&req);

    let client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error!(
                event = "DoNotScanSubmitPoolError",
                error = %error_value,
                "failed to acquire database connection for do_not_scan submit"
            );
            return HttpResponse::ServiceUnavailable().json(json!({
                "success": false,
                "message": "服务暂时不可用，请稍后重试",
            }));
        }
    };

    let row = match client
        .query_one(
            "INSERT INTO do_not_scan_request \
             (id, title, ip_targets, domain_targets, contact_email, user_type, status, source_ip, user_agent, client_device, request_headers, request_id) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10, $11) \
             RETURNING id, status, created_at;",
            &[
                &id,
                &validated.title,
                &validated.ip_targets,
                &validated.domain_targets,
                &validated.contact_email,
                &validated.user_type,
                &client_ip,
                &user_agent,
                &client_device,
                &request_headers,
                &req_id,
            ],
        )
        .await
    {
        Ok(row) => row,
        Err(error_value) => {
            error!(
                event = "DoNotScanSubmitInsertError",
                error = %error_value,
                "failed to insert do_not_scan_request"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "提交申请失败，请稍后重试",
            }));
        }
    };

    let mut audit_event = AuditEvent::anonymous("do_not_scan", "do_not_scan.submit", "success");
    audit_event.resource_type = Some("do_not_scan_request".to_owned());
    audit_event.resource_id = Some(id.to_string());
    audit_event.response_status = Some(201);
    audit_event.metadata = json!({
        "title": validated.title,
        "user_type": validated.user_type,
        "ip_target_count": validated.ip_targets.len(),
        "domain_target_count": validated.domain_targets.len(),
    });
    write_standalone(
        pool.get_ref(),
        &AuditContext::from_request(&req),
        &audit_event,
    )
    .await;

    let created_at: DateTime<Utc> = row.get("created_at");
    HttpResponse::Created().json(json!({
        "success": true,
        "data": {
            "id": id,
            "status": row.get::<_, String>("status"),
            "ip_targets": validated.ip_targets,
            "domain_targets": validated.domain_targets,
            "created_at": created_at,
        }
    }))
}

async fn query_request(
    pool: web::Data<Pool>,
    runtime_settings: web::Data<RuntimeSettings>,
    payload: web::Json<QueryDoNotScanRequest>,
) -> HttpResponse {
    let settings = runtime_settings.do_not_scan.get().await.value;
    if !settings.enabled {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "code": "do_not_scan_disabled",
            "message": "管理员已关闭不要扫描功能",
        }));
    }

    let id = match Uuid::parse_str(payload.id.trim()) {
        Ok(id) => id,
        Err(_) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "code": "invalid_request_id",
                "message": "申请编号格式无效",
            }));
        }
    };
    let contact_email = match validate_contact_email(&payload.contact_email) {
        Ok(email) => email,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "code": "invalid_contact_email",
                "message": message,
            }));
        }
    };

    let client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error!(
                event = "DoNotScanQueryPoolError",
                error = %error_value,
                "failed to acquire database connection for do_not_scan query"
            );
            return HttpResponse::ServiceUnavailable().json(json!({
                "success": false,
                "message": "服务暂时不可用，请稍后重试",
            }));
        }
    };

    let row = match client
        .query_opt(
            "SELECT id, title, ip_targets, domain_targets, contact_email, user_type, status, \
                    review_note, reviewed_at, applied_cidrs, applied_domains, created_at, updated_at \
             FROM do_not_scan_request \
             WHERE id = $1 AND LOWER(contact_email) = LOWER($2);",
            &[&id, &contact_email],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return HttpResponse::NotFound().json(json!({
                "success": false,
                "code": "do_not_scan_request_not_found",
                "message": "未找到匹配的不要扫描申请，请核对申请编号与联系邮箱",
            }));
        }
        Err(error_value) => {
            error!(
                event = "DoNotScanQueryError",
                error = %error_value,
                "failed to query do_not_scan_request"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "查询申请失败，请稍后重试",
            }));
        }
    };

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": row_to_public_record(&row),
    }))
}

async fn list_requests(
    user: UserBaseI,
    pool: web::Data<Pool>,
    query: web::Query<ListDoNotScanQuery>,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "message": "仅管理员可以审核排除扫描申请",
        }));
    }

    let status_filter = match query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        None | Some("pending") => Some("pending"),
        Some("approved") => Some("approved"),
        Some("rejected") => Some("rejected"),
        Some("all") => None,
        Some(_) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "message": "无效的状态筛选参数",
            }));
        }
    };

    let page = query.page.unwrap_or(1).max(1);
    let page_size = query.page_size.unwrap_or(20).clamp(1, 100);
    let offset = page.saturating_sub(1).saturating_mul(page_size);
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| {
            format!(
                "%{}%",
                escape_ilike_pattern(&value.chars().take(120).collect::<String>())
            )
        });

    let client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error!(
                event = "DoNotScanListPoolError",
                error = %error_value,
                "failed to acquire database connection for do_not_scan list"
            );
            return HttpResponse::ServiceUnavailable().json(json!({
                "success": false,
                "message": "暂时无法读取排除扫描申请",
            }));
        }
    };

    let count_rows = match client
        .query(
            "SELECT status, COUNT(*)::BIGINT AS total FROM do_not_scan_request GROUP BY status;",
            &[],
        )
        .await
    {
        Ok(rows) => rows,
        Err(error_value) => {
            error!(
                event = "DoNotScanListCountsError",
                error = %error_value,
                "failed to load do_not_scan status counts"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "读取申请统计失败",
            }));
        }
    };

    let mut counts = DoNotScanStatusCounts {
        pending: 0,
        approved: 0,
        rejected: 0,
        all: 0,
    };
    for row in count_rows {
        let status: String = row.get("status");
        let total: i64 = row.get("total");
        match status.as_str() {
            "pending" => counts.pending = total,
            "approved" => counts.approved = total,
            "rejected" => counts.rejected = total,
            _ => {}
        }
    }
    counts.all = counts.pending + counts.approved + counts.rejected;

    let total: i64 = match client
        .query_one(
            "SELECT COUNT(*)::BIGINT AS total FROM do_not_scan_request \
             WHERE ($1::TEXT IS NULL OR status = $1) \
               AND ($2::TEXT IS NULL \
                    OR title ILIKE $2 ESCAPE '\\' \
                    OR contact_email ILIKE $2 ESCAPE '\\' \
                    OR array_to_string(ip_targets, ',') ILIKE $2 ESCAPE '\\' \
                    OR array_to_string(domain_targets, ',') ILIKE $2 ESCAPE '\\');",
            &[&status_filter, &search],
        )
        .await
    {
        Ok(row) => row.get("total"),
        Err(error_value) => {
            error!(
                event = "DoNotScanListCountError",
                error = %error_value,
                "failed to count do_not_scan requests"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "读取排除扫描申请列表失败",
            }));
        }
    };

    let rows = match client
        .query(
            "SELECT id, title, ip_targets, domain_targets, contact_email, user_type, status, \
                    source_ip, user_agent, client_device, request_headers, request_id, \
                    reviewed_by_user_id, reviewed_by_username, review_note, \
                    reviewed_at, applied_cidrs, applied_domains, created_at, updated_at \
             FROM do_not_scan_request \
             WHERE ($1::TEXT IS NULL OR status = $1) \
               AND ($2::TEXT IS NULL \
                    OR title ILIKE $2 ESCAPE '\\' \
                    OR contact_email ILIKE $2 ESCAPE '\\' \
                    OR array_to_string(ip_targets, ',') ILIKE $2 ESCAPE '\\' \
                    OR array_to_string(domain_targets, ',') ILIKE $2 ESCAPE '\\') \
             ORDER BY created_at DESC, id DESC \
             LIMIT $3 OFFSET $4;",
            &[&status_filter, &search, &page_size, &offset],
        )
        .await
    {
        Ok(rows) => rows,
        Err(error_value) => {
            error!(
                event = "DoNotScanListQueryError",
                error = %error_value,
                "failed to query do_not_scan requests"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "读取排除扫描申请列表失败",
            }));
        }
    };

    let items: Vec<DoNotScanRequestRecord> = rows.iter().map(row_to_record).collect();

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": {
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "counts": counts,
        }
    }))
}

#[allow(clippy::too_many_arguments)]
async fn approve_request(
    req: HttpRequest,
    user: UserBaseI,
    pool: web::Data<Pool>,
    runtime_settings: web::Data<RuntimeSettings>,
    server_config: web::Data<ServerConfig>,
    network_proxy: web::Data<GlobalProxyState>,
    path: web::Path<Uuid>,
    payload: Option<web::Json<ReviewDecisionRequest>>,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "message": "仅管理员可以审核排除扫描申请",
        }));
    }

    let review_note = match validate_review_note(
        payload
            .as_ref()
            .map(|body| body.review_note.as_str())
            .unwrap_or(""),
    ) {
        Ok(note) => note,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "message": message,
            }));
        }
    };

    let target_id = path.into_inner();
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error!(
                event = "DoNotScanApprovePoolError",
                error = %error_value,
                "failed to acquire database connection for approve"
            );
            return HttpResponse::ServiceUnavailable().json(json!({
                "success": false,
                "message": "服务暂时不可用，请稍后重试",
            }));
        }
    };

    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error_value) => {
            error!(
                event = "DoNotScanApproveTxError",
                error = %error_value,
                "failed to begin transaction for approve"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "审核操作失败，请稍后重试",
            }));
        }
    };

    let row = match tx
        .query_opt(
            "SELECT id, title, ip_targets, domain_targets, contact_email, user_type, status, \
                    source_ip, user_agent, client_device, request_headers, request_id, \
                    reviewed_by_user_id, reviewed_by_username, review_note, \
                    reviewed_at, applied_cidrs, applied_domains, created_at, updated_at \
             FROM do_not_scan_request WHERE id = $1 FOR UPDATE;",
            &[&target_id],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return HttpResponse::NotFound().json(json!({
                "success": false,
                "message": "未找到对应的排除扫描申请",
            }));
        }
        Err(error_value) => {
            error!(
                event = "DoNotScanApproveLoadError",
                error = %error_value,
                "failed to load do_not_scan_request"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "读取排除扫描申请失败",
            }));
        }
    };

    let current_status: String = row.get("status");
    if current_status != "pending" {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "code": "request_already_reviewed",
            "message": "该申请已审核，无法重复操作",
        }));
    }

    let title: String = row.get("title");
    let contact_email: String = row.get("contact_email");
    let ip_targets: Vec<String> = row.get("ip_targets");
    let domain_targets: Vec<String> = row.get("domain_targets");

    let mut ipv4_additions = Vec::new();
    let mut ipv6_additions = Vec::new();
    for raw in &ip_targets {
        match normalize_ip_or_cidr(raw) {
            Ok(IpNet::V4(v4)) => ipv4_additions.push(v4.to_string()),
            Ok(IpNet::V6(v6)) => ipv6_additions.push(v6.to_string()),
            Err(message) => {
                return HttpResponse::UnprocessableEntity().json(json!({
                    "success": false,
                    "message": message,
                }));
            }
        }
    }

    let change_reason = format!("审核通过排除扫描申请 {target_id}（{title}）")
        .chars()
        .take(240)
        .collect::<String>();

    let mut updated_auto: Option<(AutomaticTargetConfig, i64)> = None;
    if !ip_targets.is_empty() {
        let cfg_row = match tx
            .query_opt(
                "SELECT revision, document FROM runtime_configuration WHERE namespace = $1 FOR UPDATE;",
                &[&AUTOMATIC_TARGET_NAMESPACE],
            )
            .await
        {
            Ok(Some(row)) => row,
            Ok(None) => {
                return HttpResponse::ServiceUnavailable().json(json!({
                    "success": false,
                    "message": "自动扫描排除配置尚未初始化，请稍后重试",
                }));
            }
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveLoadAutoConfigError",
                    error = %error_value,
                    "failed to load automatic_target runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "读取自动扫描排除配置失败",
                }));
            }
        };

        let revision: i64 = cfg_row.get("revision");
        let document: serde_json::Value = cfg_row.get("document");
        let mut config: AutomaticTargetConfig = match serde_json::from_value(document) {
            Ok(cfg) => cfg,
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveParseAutoConfigError",
                    error = %error_value,
                    "failed to parse automatic_target runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "解析自动扫描排除配置失败",
                }));
            }
        };

        if !ipv4_additions.is_empty() {
            match merge_cidr_lists(&config.excluded_cidrs, &ipv4_additions) {
                Ok(merged) => config.excluded_cidrs = merged,
                Err(message) => {
                    return HttpResponse::UnprocessableEntity().json(json!({
                        "success": false,
                        "message": message,
                    }));
                }
            }
        }
        if !ipv6_additions.is_empty() {
            match merge_cidr_lists(&config.ipv6_excluded_cidrs, &ipv6_additions) {
                Ok(merged) => config.ipv6_excluded_cidrs = merged,
                Err(message) => {
                    return HttpResponse::UnprocessableEntity().json(json!({
                        "success": false,
                        "message": message,
                    }));
                }
            }
        }

        if let Err(error_value) = config.validate() {
            return HttpResponse::UnprocessableEntity().json(json!({
                "success": false,
                "message": format!("合并自动扫描排除规则失败：{error_value}"),
            }));
        }

        let next_doc = match serde_json::to_value(&config) {
            Ok(value) => value,
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveSerializeAutoConfigError",
                    error = %error_value,
                    "failed to serialize automatic_target config"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "保存自动扫描排除配置失败",
                }));
            }
        };

        match persist_in_transaction(
            &tx,
            AUTOMATIC_TARGET_NAMESPACE,
            revision,
            &next_doc,
            &change_reason,
            Some(user.id),
        )
        .await
        {
            Ok(next_revision) => updated_auto = Some((config, next_revision)),
            Err(PersistError::Conflict) => {
                return HttpResponse::Conflict().json(json!({
                    "success": false,
                    "message": "运行配置正在被修改，请刷新后重试",
                }));
            }
            Err(PersistError::Other(message)) => {
                error!(
                    event = "DoNotScanApprovePersistAutoConfigError",
                    error = %message,
                    "failed to persist automatic_target runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "写入自动扫描排除配置失败",
                }));
            }
        }
    }

    let mut updated_dns: Option<(DnsFollowUpConfig, i64)> = None;
    if !ip_targets.is_empty() || !domain_targets.is_empty() {
        let cfg_row = match tx
            .query_opt(
                "SELECT revision, document FROM runtime_configuration WHERE namespace = $1 FOR UPDATE;",
                &[&DNS_FOLLOW_UP_NAMESPACE],
            )
            .await
        {
            Ok(Some(row)) => row,
            Ok(None) => {
                return HttpResponse::ServiceUnavailable().json(json!({
                    "success": false,
                    "message": "DNS 排除配置尚未初始化，请稍后重试",
                }));
            }
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveLoadDnsConfigError",
                    error = %error_value,
                    "failed to load dns_follow_up runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "读取 DNS 排除配置失败",
                }));
            }
        };

        let revision: i64 = cfg_row.get("revision");
        let document: serde_json::Value = cfg_row.get("document");
        let mut config: DnsFollowUpConfig = match serde_json::from_value(document) {
            Ok(cfg) => cfg,
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveParseDnsConfigError",
                    error = %error_value,
                    "failed to parse dns_follow_up runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "解析 DNS 排除配置失败",
                }));
            }
        };

        if !ip_targets.is_empty() {
            match merge_cidr_lists(&config.excluded_cidrs, &ip_targets) {
                Ok(merged) => config.excluded_cidrs = merged,
                Err(message) => {
                    return HttpResponse::UnprocessableEntity().json(json!({
                        "success": false,
                        "message": message,
                    }));
                }
            }
        }
        if !domain_targets.is_empty() {
            match merge_domain_lists(&config.excluded_domains, &domain_targets) {
                Ok(merged) => config.excluded_domains = merged,
                Err(message) => {
                    return HttpResponse::UnprocessableEntity().json(json!({
                        "success": false,
                        "message": message,
                    }));
                }
            }
        }

        if let Err(error_value) = config.validate() {
            return HttpResponse::UnprocessableEntity().json(json!({
                "success": false,
                "message": format!("合并 DNS 排除规则失败：{error_value}"),
            }));
        }

        let next_doc = match serde_json::to_value(&config) {
            Ok(value) => value,
            Err(error_value) => {
                error!(
                    event = "DoNotScanApproveSerializeDnsConfigError",
                    error = %error_value,
                    "failed to serialize dns_follow_up config"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "保存 DNS 排除配置失败",
                }));
            }
        };

        match persist_in_transaction(
            &tx,
            DNS_FOLLOW_UP_NAMESPACE,
            revision,
            &next_doc,
            &change_reason,
            Some(user.id),
        )
        .await
        {
            Ok(next_revision) => updated_dns = Some((config, next_revision)),
            Err(PersistError::Conflict) => {
                return HttpResponse::Conflict().json(json!({
                    "success": false,
                    "message": "运行配置正在被修改，请刷新后重试",
                }));
            }
            Err(PersistError::Other(message)) => {
                error!(
                    event = "DoNotScanApprovePersistDnsConfigError",
                    error = %message,
                    "failed to persist dns_follow_up runtime_configuration"
                );
                return HttpResponse::InternalServerError().json(json!({
                    "success": false,
                    "message": "写入 DNS 排除配置失败",
                }));
            }
        }
    }

    let updated_row = match tx
        .query_one(
            "UPDATE do_not_scan_request \
             SET status = 'approved', \
                 reviewed_by_user_id = $2, \
                 reviewed_by_username = $3, \
                 review_note = $4, \
                 reviewed_at = NOW(), \
                 applied_cidrs = $5, \
                 applied_domains = $6, \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING id, title, ip_targets, domain_targets, contact_email, user_type, status, \
                       source_ip, user_agent, client_device, request_headers, request_id, \
                       reviewed_by_user_id, reviewed_by_username, review_note, \
                       reviewed_at, applied_cidrs, applied_domains, created_at, updated_at;",
            &[
                &target_id,
                &user.id,
                &user.username,
                &review_note,
                &ip_targets,
                &domain_targets,
            ],
        )
        .await
    {
        Ok(row) => row,
        Err(error_value) => {
            error!(
                event = "DoNotScanApproveUpdateError",
                error = %error_value,
                "failed to update do_not_scan_request status"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "更新申请状态失败",
            }));
        }
    };

    let mut audit_event = AuditEvent::user("do_not_scan", "do_not_scan.approve", "success", &user);
    audit_event.resource_type = Some("do_not_scan_request".to_owned());
    audit_event.resource_id = Some(target_id.to_string());
    audit_event.response_status = Some(200);
    audit_event.metadata = json!({
        "title": title,
        "applied_cidrs": ip_targets,
        "applied_domains": domain_targets,
        "review_note": review_note,
    });
    if let Err(error_value) =
        write_audit(&tx, &AuditContext::from_request(&req), &audit_event).await
    {
        error!(
            event = "DoNotScanApproveAuditError",
            error = %error_value,
            "failed to write audit log for do_not_scan approval"
        );
        return HttpResponse::InternalServerError().json(json!({
            "success": false,
            "message": "记录审核审计日志失败",
        }));
    }

    if let Err(error_value) = tx.commit().await {
        error!(
            event = "DoNotScanApproveCommitError",
            error = %error_value,
            "failed to commit do_not_scan approval transaction"
        );
        return HttpResponse::InternalServerError().json(json!({
            "success": false,
            "message": "提交审核结果失败",
        }));
    }

    if let Some((config, revision)) = updated_auto {
        runtime_settings
            .automatic_target
            .replace(config, revision)
            .await;
    }
    if let Some((config, revision)) = updated_dns {
        runtime_settings
            .dns_follow_up
            .replace(config, revision)
            .await;
    }

    let auto_send_email = runtime_settings
        .do_not_scan
        .get()
        .await
        .value
        .auto_send_email;
    spawn_status_email_if_enabled(
        auto_send_email,
        pool.get_ref().clone(),
        server_config.encrypt_key.clone(),
        network_proxy.get_ref().clone(),
        EmailNotificationPayload {
            kind: EmailNotificationKind::Approved,
            id: target_id,
            title,
            contact_email,
            ip_targets,
            domain_targets,
            review_note,
        },
    );

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": row_to_record(&updated_row),
    }))
}

#[allow(clippy::too_many_arguments)]
async fn reject_request(
    req: HttpRequest,
    user: UserBaseI,
    pool: web::Data<Pool>,
    runtime_settings: web::Data<RuntimeSettings>,
    server_config: web::Data<ServerConfig>,
    network_proxy: web::Data<GlobalProxyState>,
    path: web::Path<Uuid>,
    payload: Option<web::Json<ReviewDecisionRequest>>,
) -> HttpResponse {
    if user.role != ADMIN {
        return HttpResponse::Forbidden().json(json!({
            "success": false,
            "message": "仅管理员可以审核排除扫描申请",
        }));
    }

    let review_note = match validate_review_note(
        payload
            .as_ref()
            .map(|body| body.review_note.as_str())
            .unwrap_or(""),
    ) {
        Ok(note) => note,
        Err(message) => {
            return HttpResponse::BadRequest().json(json!({
                "success": false,
                "message": message,
            }));
        }
    };

    let target_id = path.into_inner();
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error_value) => {
            error!(
                event = "DoNotScanRejectPoolError",
                error = %error_value,
                "failed to acquire database connection for reject"
            );
            return HttpResponse::ServiceUnavailable().json(json!({
                "success": false,
                "message": "服务暂时不可用，请稍后重试",
            }));
        }
    };

    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error_value) => {
            error!(
                event = "DoNotScanRejectTxError",
                error = %error_value,
                "failed to begin transaction for reject"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "审核操作失败，请稍后重试",
            }));
        }
    };

    let row = match tx
        .query_opt(
            "SELECT status, title, contact_email, ip_targets, domain_targets \
             FROM do_not_scan_request WHERE id = $1 FOR UPDATE;",
            &[&target_id],
        )
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => {
            return HttpResponse::NotFound().json(json!({
                "success": false,
                "message": "未找到对应的排除扫描申请",
            }));
        }
        Err(error_value) => {
            error!(
                event = "DoNotScanRejectLoadError",
                error = %error_value,
                "failed to load do_not_scan_request"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "读取排除扫描申请失败",
            }));
        }
    };

    let current_status: String = row.get("status");
    let title: String = row.get("title");
    let contact_email: String = row.get("contact_email");
    let ip_targets: Vec<String> = row.get("ip_targets");
    let domain_targets: Vec<String> = row.get("domain_targets");
    if current_status != "pending" {
        return HttpResponse::Conflict().json(json!({
            "success": false,
            "code": "request_already_reviewed",
            "message": "该申请已审核，无法重复操作",
        }));
    }

    let updated_row = match tx
        .query_one(
            "UPDATE do_not_scan_request \
             SET status = 'rejected', \
                 reviewed_by_user_id = $2, \
                 reviewed_by_username = $3, \
                 review_note = $4, \
                 reviewed_at = NOW(), \
                 updated_at = NOW() \
             WHERE id = $1 \
             RETURNING id, title, ip_targets, domain_targets, contact_email, user_type, status, \
                       source_ip, user_agent, client_device, request_headers, request_id, \
                       reviewed_by_user_id, reviewed_by_username, review_note, \
                       reviewed_at, applied_cidrs, applied_domains, created_at, updated_at;",
            &[&target_id, &user.id, &user.username, &review_note],
        )
        .await
    {
        Ok(row) => row,
        Err(error_value) => {
            error!(
                event = "DoNotScanRejectUpdateError",
                error = %error_value,
                "failed to reject do_not_scan_request"
            );
            return HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "更新申请状态失败",
            }));
        }
    };

    let mut audit_event = AuditEvent::user("do_not_scan", "do_not_scan.reject", "success", &user);
    audit_event.resource_type = Some("do_not_scan_request".to_owned());
    audit_event.resource_id = Some(target_id.to_string());
    audit_event.response_status = Some(200);
    audit_event.metadata = json!({
        "title": title,
        "review_note": review_note,
    });
    if let Err(error_value) =
        write_audit(&tx, &AuditContext::from_request(&req), &audit_event).await
    {
        error!(
            event = "DoNotScanRejectAuditError",
            error = %error_value,
            "failed to write audit log for do_not_scan rejection"
        );
        return HttpResponse::InternalServerError().json(json!({
            "success": false,
            "message": "记录审核审计日志失败",
        }));
    }

    if let Err(error_value) = tx.commit().await {
        error!(
            event = "DoNotScanRejectCommitError",
            error = %error_value,
            "failed to commit do_not_scan rejection transaction"
        );
        return HttpResponse::InternalServerError().json(json!({
            "success": false,
            "message": "提交审核结果失败",
        }));
    }

    let auto_send_email = runtime_settings
        .do_not_scan
        .get()
        .await
        .value
        .auto_send_email;
    spawn_status_email_if_enabled(
        auto_send_email,
        pool.get_ref().clone(),
        server_config.encrypt_key.clone(),
        network_proxy.get_ref().clone(),
        EmailNotificationPayload {
            kind: EmailNotificationKind::Rejected,
            id: target_id,
            title,
            contact_email,
            ip_targets,
            domain_targets,
            review_note,
        },
    );

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": row_to_record(&updated_row),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submission_normalizes_ipv4_ipv6_cidr_and_domains() {
        let payload = SubmitDoNotScanRequest {
            title: "  生产网段与域名排除  ".to_owned(),
            ip_targets: vec![
                "192.0.2.5".to_owned(),
                "192.0.2.10/24".to_owned(),
                "2001:db8::1".to_owned(),
                "2001:db8::5/64".to_owned(),
            ],
            domain_targets: vec![
                "Example.COM.".to_owned(),
                "*.Internal.Example.Org".to_owned(),
                "example.com".to_owned(),
            ],
            contact_email: " Security@Example.COM ".to_owned(),
            user_type: "enterprise".to_owned(),
            human_verification: None,
        };
        let validated = validate_submission(&payload).expect("valid submission");
        assert_eq!(validated.title, "生产网段与域名排除");
        assert_eq!(validated.ip_targets, vec!["192.0.2.0/24", "2001:db8::/64"]);
        assert_eq!(
            validated.domain_targets,
            vec!["*.internal.example.org", "example.com"]
        );
        assert_eq!(validated.contact_email, "security@example.com");
        assert_eq!(validated.user_type, "enterprise");
    }

    #[test]
    fn submission_rejects_missing_targets_bad_email_and_whole_internet_cidr() {
        let base = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec![],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&base).is_err());

        let zero_v4 = SubmitDoNotScanRequest {
            ip_targets: vec!["0.0.0.0/0".to_owned()],
            ..base
        };
        assert!(validate_submission(&zero_v4).is_err());

        let zero_v6 = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["::/0".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&zero_v6).is_err());

        let too_broad_v4 = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["198.51.0.0/15".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&too_broad_v4).is_err());

        let min_ok_v4 = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["198.51.0.0/16".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&min_ok_v4).is_ok());

        let too_broad_v6 = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["2001:db8::/31".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&too_broad_v6).is_err());

        let min_ok_v6 = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["2001:db8::/32".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&min_ok_v6).is_ok());

        let bad_email = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["192.0.2.1".to_owned()],
            domain_targets: vec![],
            contact_email: "not-an-email".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&bad_email).is_err());

        let bad_domain = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec![],
            domain_targets: vec!["https://example.com".to_owned()],
            contact_email: "ops@example.com".to_owned(),
            user_type: "personal".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&bad_domain).is_err());

        let bad_type = SubmitDoNotScanRequest {
            title: "排除测试".to_owned(),
            ip_targets: vec!["192.0.2.1".to_owned()],
            domain_targets: vec![],
            contact_email: "ops@example.com".to_owned(),
            user_type: "unknown_type".to_owned(),
            human_verification: None,
        };
        assert!(validate_submission(&bad_type).is_err());
    }

    #[test]
    fn merge_cidr_lists_coalesces_overlapping_and_duplicate_ranges() {
        let merged = merge_cidr_lists(
            &["192.0.2.5/32".into(), "198.51.100.0/24".into()],
            &[
                "192.0.2.0/24".into(),
                "198.51.100.42/32".into(),
                "2001:db8::1/128".into(),
            ],
        )
        .expect("merge succeeds");
        assert_eq!(
            merged,
            vec!["192.0.2.0/24", "198.51.100.0/24", "2001:db8::1/128"]
        );
    }

    #[test]
    fn merge_domain_lists_deduplicates_and_compacts_covered_descendants() {
        let merged = merge_domain_lists(
            &["a.example.com".into(), "example.com".into()],
            &["*.example.com".into(), "b.a.example.com".into()],
        )
        .expect("merge domains succeeds");
        assert_eq!(merged, vec!["*.example.com", "example.com"]);
    }

    #[test]
    fn public_request_allowlist_covers_status_submit_and_query_only() {
        assert!(is_public_request(&Method::GET, PUBLIC_STATUS_PATH));
        assert!(is_public_request(&Method::HEAD, PUBLIC_STATUS_PATH));
        assert!(is_public_request(&Method::POST, PUBLIC_SUBMIT_PATH));
        assert!(is_public_request(&Method::POST, PUBLIC_QUERY_PATH));

        assert!(!is_public_request(&Method::GET, PUBLIC_SUBMIT_PATH));
        assert!(!is_public_request(&Method::GET, PUBLIC_QUERY_PATH));
        assert!(!is_public_request(&Method::POST, PUBLIC_STATUS_PATH));
        assert!(!is_public_request(
            &Method::GET,
            "/api/admin/do-not-scan/requests"
        ));
        assert!(!is_public_request(
            &Method::PUT,
            "/api/admin/do-not-scan/settings"
        ));
    }

    #[test]
    fn email_content_escapes_html_and_includes_request_details() {
        let id = Uuid::nil();
        let (subject, plain, html) = build_email_content(&EmailNotificationPayload {
            kind: EmailNotificationKind::Approved,
            id,
            title: "<script>alert(1)</script> 排除".to_owned(),
            contact_email: "ops@example.com".to_owned(),
            ip_targets: vec!["192.0.2.0/24".to_owned()],
            domain_targets: vec!["example.com".to_owned()],
            review_note: Some("已通过 <ok>".to_owned()),
        });
        assert!(subject.contains(&id.to_string()));
        assert!(plain.contains("192.0.2.0/24"));
        assert!(plain.contains("example.com"));
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;ok&gt;"));
    }

    #[test]
    fn capture_request_headers_strips_sensitive_headers_and_keeps_safe_metadata() {
        let req = actix_web::test::TestRequest::post()
            .uri(PUBLIC_SUBMIT_PATH)
            .insert_header(("User-Agent", "Mozilla/5.0 TestBrowser/1.0"))
            .insert_header(("Accept-Language", "zh-CN,zh;q=0.9"))
            .insert_header(("Cookie", "session=secret-session"))
            .insert_header(("Authorization", "Bearer top-secret"))
            .insert_header(("X-CSRF-Token", "csrf-secret"))
            .insert_header(("CF-Access-Jwt-Assertion", "jwt-value"))
            .insert_header(("X-Auth-Request-Email", "user@example.com"))
            .insert_header(("X-Session-Id", "sess-123"))
            .insert_header(("X-Custom-Secret", "s3cr3t"))
            .insert_header(("X-Client-Key", "k3y"))
            .to_http_request();
        let captured = capture_request_headers(&req);
        let obj = captured.as_object().expect("headers json object");
        assert_eq!(
            obj.get("user-agent").and_then(|v| v.as_str()),
            Some("Mozilla/5.0 TestBrowser/1.0")
        );
        assert_eq!(
            obj.get("accept-language").and_then(|v| v.as_str()),
            Some("zh-CN,zh;q=0.9")
        );
        assert!(!obj.contains_key("cookie"));
        assert!(!obj.contains_key("authorization"));
        assert!(!obj.contains_key("x-csrf-token"));
        assert!(!obj.contains_key("cf-access-jwt-assertion"));
        assert!(!obj.contains_key("x-auth-request-email"));
        assert!(!obj.contains_key("x-session-id"));
        assert!(!obj.contains_key("x-custom-secret"));
        assert!(!obj.contains_key("x-client-key"));
    }

    #[test]
    fn escape_ilike_pattern_escapes_wildcards_and_backslash() {
        assert_eq!(escape_ilike_pattern(r"ops_100%\test"), r"ops\_100\%\\test");
    }
}
