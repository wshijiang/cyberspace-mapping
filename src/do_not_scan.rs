//! Public Do Not Scan (opt-out) request submission and administrator review workflow.
//!
//! Submitted targets stay pending until an administrator explicitly approves the request,
//! at which point IP/CIDR and domain targets are atomically merged into the runtime
//! exclusion policies (`automatic_target` and `dns_follow_up`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use actix_web::{HttpRequest, HttpResponse, http::Method, web};
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_postgres::Row;
use tracing::{error, warn};
use uuid::Uuid;

use crate::access::ADMIN;
use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write as write_audit, write_standalone};
use crate::client_ip::request_ip;
use crate::config::AutomaticTargetConfig;
use crate::dns_follow_up::{DnsFollowUpConfig, canonical_exclusion};
use crate::human_verification::{self, Proof};
use crate::logs::write::request_id;
use crate::runtime_config::{
    AUTOMATIC_TARGET_NAMESPACE, DNS_FOLLOW_UP_NAMESPACE, PersistError, RuntimeSettings,
    persist_in_transaction,
};

pub const PUBLIC_SUBMIT_PATH: &str = "/api/do-not-scan/requests";
pub const PUBLIC_BODY_LIMIT: usize = 32 * 1024;
pub const HUMAN_VERIFICATION_ACTION: &str = "do_not_scan";

const MAX_TITLE_CHARS: usize = 120;
const MIN_TITLE_CHARS: usize = 2;
const MAX_EMAIL_CHARS: usize = 254;
const MAX_REVIEW_NOTE_CHARS: usize = 500;
const MAX_IP_TARGETS_PER_REQUEST: usize = 100;
const MAX_DOMAIN_TARGETS_PER_REQUEST: usize = 100;
const MAX_EXCLUDED_DOMAINS: usize = 256;

const VALID_USER_TYPES: &[&str] = &[
    "personal",
    "enterprise",
    "isp",
    "government_education",
    "security_researcher",
    "other",
];

pub fn is_public_request(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == PUBLIC_SUBMIT_PATH
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource(PUBLIC_SUBMIT_PATH)
            .app_data(web::JsonConfig::default().limit(PUBLIC_BODY_LIMIT))
            .route(web::post().to(submit_request)),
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

fn has_disallowed_control_chars(value: &str) -> bool {
    value.chars().any(|ch| ch.is_control())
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
        normalized_ips.push(normalize_ip_or_cidr(raw)?);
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

fn row_to_record(row: &Row) -> DoNotScanRequestRecord {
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

async fn submit_request(
    req: HttpRequest,
    pool: web::Data<Pool>,
    payload: web::Json<SubmitDoNotScanRequest>,
) -> HttpResponse {
    let client_ip = request_ip(&req);

    if req
        .app_data::<web::Data<crate::human_verification::settings::ManagedVerification>>()
        .is_some()
        || req
            .app_data::<web::Data<crate::human_verification::HumanVerificationService>>()
            .is_some()
    {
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
             (id, title, ip_targets, domain_targets, contact_email, user_type, status, source_ip, user_agent, request_id) \
             VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9) \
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
    let offset = (page - 1) * page_size;
    let search = query
        .q
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| format!("%{}%", value.chars().take(120).collect::<String>()));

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
                    OR title ILIKE $2 \
                    OR contact_email ILIKE $2 \
                    OR array_to_string(ip_targets, ',') ILIKE $2 \
                    OR array_to_string(domain_targets, ',') ILIKE $2);",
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
                    source_ip, request_id, reviewed_by_user_id, reviewed_by_username, review_note, \
                    reviewed_at, applied_cidrs, applied_domains, created_at, updated_at \
             FROM do_not_scan_request \
             WHERE ($1::TEXT IS NULL OR status = $1) \
               AND ($2::TEXT IS NULL \
                    OR title ILIKE $2 \
                    OR contact_email ILIKE $2 \
                    OR array_to_string(ip_targets, ',') ILIKE $2 \
                    OR array_to_string(domain_targets, ',') ILIKE $2) \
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

async fn approve_request(
    req: HttpRequest,
    user: UserBaseI,
    pool: web::Data<Pool>,
    runtime_settings: web::Data<RuntimeSettings>,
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
                    source_ip, request_id, reviewed_by_user_id, reviewed_by_username, review_note, \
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
                       source_ip, request_id, reviewed_by_user_id, reviewed_by_username, review_note, \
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

    HttpResponse::Ok().json(json!({
        "success": true,
        "data": row_to_record(&updated_row),
    }))
}

async fn reject_request(
    req: HttpRequest,
    user: UserBaseI,
    pool: web::Data<Pool>,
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
            "SELECT status, title FROM do_not_scan_request WHERE id = $1 FOR UPDATE;",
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
                       source_ip, request_id, reviewed_by_user_id, reviewed_by_username, review_note, \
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
}
