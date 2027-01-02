//! Effective access and shared role administration for the web and local CLI.
use actix_web::{HttpMessage, HttpRequest, http::Method};
use chrono::{DateTime, Utc};
use deadpool_postgres::{GenericClient, Pool};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write as write_audit};

pub(crate) const ADMIN: i32 = 1;
pub(crate) const USER: i32 = 2;
pub(crate) const READ_ONLY: i32 = 3;
pub(crate) const AUDITOR: i32 = 4;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Permission {
    ReadResults,
    ReadWebDetection,
    ReadServiceIdentification,
    AccessAnalysis,
    CreateScan,
    CancelScan,
    RetryScan,
    ExportResults,
    ReadAudit,
    ExportAudit,
}

impl Permission {
    const ALL: [Self; 10] = [
        Self::ReadResults,
        Self::ReadWebDetection,
        Self::ReadServiceIdentification,
        Self::AccessAnalysis,
        Self::CreateScan,
        Self::CancelScan,
        Self::RetryScan,
        Self::ExportResults,
        Self::ReadAudit,
        Self::ExportAudit,
    ];

    fn grantable_to(self, role: i32) -> bool {
        use Permission::*;
        match role {
            USER => matches!(
                self,
                ReadResults
                    | ReadWebDetection
                    | ReadServiceIdentification
                    | AccessAnalysis
                    | CreateScan
                    | CancelScan
                    | RetryScan
                    | ExportResults
            ),
            READ_ONLY => matches!(
                self,
                ReadResults
                    | ReadWebDetection
                    | ReadServiceIdentification
                    | AccessAnalysis
                    | ExportResults
            ),
            AUDITOR => matches!(self, ReadAudit | ExportAudit),
            _ => false,
        }
    }
}

/// 兼容历史 `user_access_policy` 中可能残留的已废弃全局作用域权限名，
/// 防止老用户升级后因枚举移除而反序列化失败。
fn deserialize_permissions<'de, D>(deserializer: D) -> Result<Vec<Permission>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        if matches!(entry.as_str(), "search_all_data" | "read_all_assets") {
            continue;
        }
        let permission = serde_json::from_value::<Permission>(Value::String(entry))
            .map_err(serde::de::Error::custom)?;
        out.push(permission);
    }
    Ok(out)
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    #[serde(deserialize_with = "deserialize_permissions")]
    pub permissions: Vec<Permission>,
    pub expires_at: Option<DateTime<Utc>>,
    // Target scope is unrestricted only when both target lists are empty.
    pub target_cidrs: Vec<IpNet>,
    pub domains: Vec<String>,
    pub scanners: Vec<Uuid>,
    pub profiles: Vec<String>,
    pub max_priority: u8,
    // Zero disables the corresponding quota.
    pub max_targets: u32,
    pub max_ports: u16,
    pub port_ranges: Vec<String>,
    pub max_active_tasks: u32,
    pub tasks_per_day: u32,
    pub audit_categories: Vec<String>,
}

impl Policy {
    pub(crate) fn for_new_user(role: i32) -> Option<Self> {
        if role == ADMIN {
            return None;
        }
        Some(Self {
            permissions: Permission::ALL
                .into_iter()
                .filter(|permission| {
                    !matches!(permission, Permission::AccessAnalysis)
                        && permission.grantable_to(role)
                })
                .collect(),
            max_priority: if role == USER { 4 } else { 0 },
            ..Self::default()
        })
    }

    pub(crate) fn allows_scanner(&self, id: &Uuid) -> bool {
        self.scanners.is_empty() || self.scanners.contains(id)
    }

    pub(crate) fn allows_dispatch(&self, mode: &str, ids: &[Uuid]) -> bool {
        if self.scanners.is_empty() {
            return true;
        }
        mode == "selected" && !ids.is_empty() && ids.iter().all(|id| self.allows_scanner(id))
    }

    fn normalize_profiles(&mut self) {
        for profile in &mut self.profiles {
            if let Some(canonical) = crate::scan_control::profiles::ip_profile_alias(profile) {
                *profile = canonical.to_owned();
            }
        }
        self.profiles.sort_unstable();
        self.profiles.dedup();
    }

    pub(crate) fn validate(&mut self, role: i32) -> Result<(), &'static str> {
        use Permission::*;
        if !matches!(role, USER | READ_ONLY | AUDITOR)
            || self.permissions.len() > Permission::ALL.len()
            || self.permissions.iter().any(|p| !p.grantable_to(role))
        {
            return Err("角色或权限超出可授予范围");
        }
        for (index, permission) in self.permissions.iter().enumerate() {
            if self.permissions[..index].contains(permission) {
                return Err("权限不得重复");
            }
        }
        if self.expires_at.is_some_and(|at| at <= Utc::now()) {
            return Err("权限有效期必须晚于当前时间");
        }
        if self.target_cidrs.len() > 100
            || self.domains.len() > 100
            || self.scanners.len() > 100
            || self.profiles.len() > 25
            || self.port_ranges.len() > 100
            || self.audit_categories.len() > 50
            || self.max_priority > 4
        {
            return Err("权限范围超出数量或优先级限制");
        }
        for domain in &mut self.domains {
            *domain = crate::dns::canonical_scan_domain(domain).map_err(|_| "授权域名无效")?;
        }
        self.normalize_profiles();
        if self.profiles.iter().any(|p| {
            !(crate::scan_control::creation::is_ip_scan_profile(p)
                || matches!(p.as_str(), "udp_inventory" | "dns_records"))
        }) || self.audit_categories.iter().any(|c| !valid_label(c))
        {
            return Err("扫描模式或审计类别格式无效");
        }
        if self
            .port_ranges
            .iter()
            .any(|range| parse_port_range(range).is_none())
        {
            return Err("授权端口必须为单个端口或连续端口范围");
        }
        let scan = self.permissions.contains(&CreateScan);
        if scan
            && (self.max_targets > 65536
                || self.max_active_tasks > 100
                || self.tasks_per_day > 10000)
        {
            return Err("扫描任务配额超出允许范围");
        }
        if self.permissions.contains(&RetryScan) && !scan {
            return Err("重试扫描需要创建扫描权限");
        }
        if self.permissions.contains(&ReadWebDetection) && !self.permissions.contains(&ReadResults)
        {
            return Err("查看技术识别需要读取结果权限");
        }
        if self.permissions.contains(&ReadServiceIdentification)
            && !(self.permissions.contains(&ReadResults)
                || self.permissions.contains(&AccessAnalysis))
        {
            return Err("查看服务识别需要读取结果或平台数据分析权限");
        }
        if self.permissions.contains(&ExportResults) && !self.permissions.contains(&ReadResults) {
            return Err("导出结果需要读取结果权限");
        }
        if self.permissions.contains(&ExportAudit) && !self.permissions.contains(&ReadAudit) {
            return Err("导出审计需要读取审计权限");
        }
        Ok(())
    }

    pub(crate) async fn validate_scanners<C: GenericClient + Sync>(
        &self,
        client: &C,
    ) -> Result<(), UpdateError> {
        if !self.scanners.is_empty() {
            let ids: Vec<String> = self.scanners.iter().map(ToString::to_string).collect();
            let found = client.query("SELECT scanner_id FROM scanner_info WHERE scanner_id=ANY($1) AND deleted_at IS NULL FOR SHARE", &[&ids]).await?;
            if found.len() != ids.len() {
                return Err(UpdateError::Invalid("授权节点不存在、已删除或重复"));
            }
        }
        Ok(())
    }

    pub(crate) fn allows_targets(
        &self,
        ips: &[IpNet],
        domains: &[String],
        profile: &str,
        priority: u8,
        ports: &str,
    ) -> bool {
        let count = ips.iter().fold(domains.len() as u128, |count, net| {
            let address_bits = if matches!(net, IpNet::V4(_)) { 32 } else { 128 };
            count.saturating_add(
                1_u128
                    .checked_shl(u32::from(address_bits - net.prefix_len()))
                    .unwrap_or(u128::MAX),
            )
        });
        let allowed: Vec<_> = self
            .port_ranges
            .iter()
            .filter_map(|range| parse_port_range(range))
            .collect();
        let port_count = ports.split(',').try_fold(0_u32, |count, range| {
            let (start, end) = parse_port_range(range)?;
            if !self.port_ranges.is_empty()
                && !allowed
                    .iter()
                    .any(|(min, max)| *min <= start && end <= *max)
            {
                return None;
            }
            count.checked_add(u32::from(end - start) + 1)
        });
        let mapped: IpNet = "::ffff:0:0/96".parse().expect("valid mapped IPv4 prefix");
        !ips.iter().any(|net| match (net, &mapped) {
            (IpNet::V6(net), IpNet::V6(mapped)) => {
                net.contains(&mapped.network()) || mapped.contains(&net.network())
            }
            _ => false,
        }) && (self.max_targets == 0 || count <= u128::from(self.max_targets))
            && port_count
                .is_some_and(|count| self.max_ports == 0 || count <= u32::from(self.max_ports))
            && profile != "udp_passive"
            && priority <= self.max_priority
            && (self.profiles.is_empty() || self.profiles.iter().any(|p| p == profile))
            && ((self.target_cidrs.is_empty() && self.domains.is_empty())
                || (ips
                    .iter()
                    .all(|target| self.target_cidrs.iter().any(|scope| scope.contains(target)))
                    && domains.iter().all(|target| {
                        self.domains.iter().any(|scope| {
                            target == scope
                                || target
                                    .strip_suffix(scope)
                                    .is_some_and(|prefix| prefix.ends_with('.'))
                        })
                    })))
    }
}

pub(crate) fn parse_port_range(range: &str) -> Option<(u16, u16)> {
    let (start, end) = range.split_once('-').unwrap_or((range, range));
    let start: u16 = start.trim().parse().ok()?;
    let end: u16 = end.trim().parse().ok()?;
    (start > 0 && start <= end).then_some((start, end))
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Access {
    pub role: i32,
    pub version: i64,
    pub policy: Option<Policy>,
}

impl Access {
    pub(crate) fn legacy_user(&self) -> bool {
        self.role == USER && self.policy.is_none()
    }

    pub(crate) fn allows_automatic_scan(&self) -> bool {
        self.role == ADMIN || self.legacy_user()
    }

    pub(crate) fn allows(&self, permission: Permission) -> bool {
        self.role == ADMIN
            || (self.legacy_user()
                && matches!(
                    permission,
                    Permission::ReadResults
                        | Permission::ReadWebDetection
                        | Permission::ReadServiceIdentification
                        | Permission::CancelScan
                        | Permission::ExportResults
                ))
            || (permission.grantable_to(self.role)
                && self.policy.as_ref().is_some_and(|p| {
                    p.expires_at.is_none_or(|at| at > Utc::now())
                        && p.permissions.contains(&permission)
                }))
    }

    pub(crate) fn from_request(req: &HttpRequest) -> Option<Self> {
        req.extensions().get::<Self>().cloned()
    }

    pub(crate) fn from_row(row: &tokio_postgres::Row) -> serde_json::Result<Self> {
        let mut policy: Option<Policy> = row
            .get::<_, Option<Value>>("access_policy")
            .map(serde_json::from_value)
            .transpose()?;
        if let Some(policy) = &mut policy {
            policy.normalize_profiles();
        }
        Ok(Self {
            role: row.get("role"),
            version: row.get("access_version"),
            policy,
        })
    }

    pub(crate) fn allows_route(&self, method: &Method, path: &str) -> bool {
        use Permission::*;
        let path = if matches!(*method, Method::GET | Method::HEAD) {
            crate::realtime::query_path(path).unwrap_or(path)
        } else {
            path
        };
        if self.role == ADMIN {
            return true;
        }
        let read = matches!(*method, Method::GET | Method::HEAD);
        // Inbox handlers use the authenticated user's ID for every operation.
        if matches!(self.role, USER | READ_ONLY | AUDITOR)
            && ((read
                && matches!(
                    path,
                    "/api/inbox/notifications"
                        | "/api/inbox/unread-count"
                        | "/api/inbox/preferences"
                ))
                || (*method == Method::POST && path == "/api/inbox/read")
                || (*method == Method::PUT && path == "/api/inbox/preferences")
                || (*method == Method::DELETE
                    && resource_route(path, "/api/inbox/notifications/", "")))
        {
            return true;
        }
        // Personal configuration is available independently of scan permissions.
        // User collections are additionally protected by type/owner checks in the service.
        if path == "/api/config-groups/user-options"
            || resource_route(path, "/api/config-groups/", "/users")
        {
            return false;
        }
        if matches!(self.role, USER | READ_ONLY | AUDITOR)
            && ((path == "/api/config-groups"
                && matches!(*method, Method::GET | Method::HEAD | Method::POST))
                || (path == "/api/config-groups/asn-options"
                    && matches!(*method, Method::GET | Method::HEAD))
                || (path == "/api/config-groups/resolve" && *method == Method::POST)
                || (resource_route(path, "/api/config-groups/", "")
                    && matches!(
                        *method,
                        Method::GET | Method::HEAD | Method::PUT | Method::DELETE
                    )))
        {
            return true;
        }
        if path == "/api/dashboard/overview" {
            return false;
        }
        if (read
            && matches!(
                path,
                "/api/analysis/distribution"
                    | "/api/analysis/discovery-heatmap"
                    | "/api/analysis/statistics/catalog"
            ))
            || (*method == Method::POST
                && matches!(
                    path,
                    "/api/analysis/statistics/query" | "/api/analysis/statistics/details"
                ))
        {
            return self.allows(AccessAnalysis);
        }
        if self.legacy_user() {
            return !(*method == Method::POST
                && (matches!(path, "/api/task/create" | "/api/task/create-dns")
                    || resource_route(path, "/api/task/", "/retry")
                    || resource_route(path, "/api/task/", "/retry-failed-shards")));
        }
        if read
            && matches!(
                path,
                "/api/access"
                    | crate::frontend_deployment::SESSION_PATH
                    | "/api/userinfo/get"
                    | "/api/totp/get"
                    | "/api/user/security/login-ip-allowlist"
                    | "/api/user/security/verification-methods"
                    | "/api/user/security/verification-status"
                    | crate::sso::browser::INVITATION_START
                    | "/api/version"
                    | "/api/user/login-records"
                    | "/api/user/search-history"
                    | "/api/system/preferences"
                    | "/logout"
            )
        {
            return true;
        }
        if ((*method == Method::POST)
            && matches!(
                path,
                "/api/totp/verify"
                    | "/api/totp/bind"
                    | crate::frontend_deployment::SESSION_KEEPALIVE_PATH
                    | crate::sso::browser::INVITATION_START
                    | crate::sso::browser::REAUTH_START
                    | crate::sso::browser::LOGOUT
                    | "/api/user/password/update"
                    | "/api/userinfo/update"
                    | "/api/user/security/verify"
                    | "/api/user/security/verification-email"
            ))
            || (*method == Method::PUT && path == "/api/user/security/login-ip-allowlist")
        {
            return true;
        }
        if self.role == AUDITOR {
            return (read
                && (path == "/api/audit/events"
                    || resource_route(path, "/api/audit/events/", ""))
                && self.allows(ReadAudit))
                || (matches!(*method, Method::GET | Method::POST)
                    && path == "/api/audit/export"
                    && self.allows(ExportAudit))
                || (*method == Method::POST
                    && path == "/api/access/verify"
                    && self.allows(ExportAudit));
        }
        // Domain discovery scopes: read-only for restricted users with result access.
        if read
            && (path == "/api/domain-scopes"
                || path == "/api/domain-assets/search"
                || path.starts_with("/api/domain-scopes/"))
        {
            return self.allows(ReadResults);
        }
        if *method == Method::GET && path == "/api/config/scan" {
            return self.allows(CreateScan);
        }
        if read && resource_route(path, "/api/task/", "/export") {
            return self.allows(ExportResults);
        }
        if *method == Method::POST {
            if matches!(
                path,
                "/api/task/create" | "/api/task/create-dns" | "/api/task/placement-preview"
            ) {
                return self.allows(CreateScan);
            }
            if resource_route(path, "/api/task/", "/cancel") {
                return self.allows(CancelScan);
            }
            if resource_route(path, "/api/task/", "/retry")
                || resource_route(path, "/api/task/", "/retry-failed-shards")
            {
                return self.allows(RetryScan);
            }
            return matches!(
                path,
                "/api/search/v2" | "/api/search/statistics" | "/api/assets/auto-generate"
            ) && self.allows(ReadResults);
        }
        read && ((path == "/api/scanner/list"
            && (self.allows(ReadResults)
                || self.allows(CreateScan)
                || self.allows(AccessAnalysis)))
            || (self.allows(ReadResults)
                && (matches!(
                    path,
                    "/api/task/all"
                        | "/api/assets/summary"
                        | "/api/assets/domain-summary"
                        | "/api/assets/favicon"
                        | "/api/assets/domain-favicon"
                        | "/api/assets/ports"
                        | "/api/assets/port-history"
                        | "/api/assets/tags"
                        | "/api/tags"
                        | "/api/tag-categories"
                        | "/api/search/ip"
                        | "/api/search/network"
                        | "/api/search/port"
                        | "/api/search/values"
                ) || (self.allows(ReadServiceIdentification)
                    && matches!(path, "/api/search/service" | "/api/search/banner"))
                    || resource_route(path, "/api/task/", "")
                    || resource_route(path, "/api/task/", "/dns-comparison"))))
    }
}

pub(crate) fn allows_web_detection(req: &HttpRequest, user: &UserBaseI) -> bool {
    user.role == ADMIN
        || Access::from_request(req)
            .is_some_and(|access| access.allows(Permission::ReadWebDetection))
}

pub(crate) fn allows_service_identification(req: &HttpRequest, user: &UserBaseI) -> bool {
    user.role == ADMIN
        || Access::from_request(req)
            .is_some_and(|access| access.allows(Permission::ReadServiceIdentification))
}

fn resource_route(path: &str, prefix: &str, suffix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|tail| tail.strip_suffix(suffix))
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Update {
    pub role: i32,
    pub expected_version: i64,
    pub policy: Policy,
    pub reason: String,
}

pub(crate) enum Target<'a> {
    Id(i32),
    Username(&'a str),
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum UpdateError {
    #[error("用户不存在或不属于可管理角色")]
    Missing,
    #[error("权限已变更，请重新加载")]
    Conflict,
    #[error("扫描任务数已达到当前授权配额")]
    Quota,
    #[error("当前权限已失效")]
    Forbidden,
    #[error("{0}")]
    Invalid(&'static str),
    #[error(transparent)]
    Database(#[from] tokio_postgres::Error),
    #[error(transparent)]
    Pool(#[from] deadpool_postgres::PoolError),
    #[error(transparent)]
    Data(#[from] serde_json::Error),
}

pub(crate) async fn load<C: GenericClient + Sync>(
    client: &C,
    target: Target<'_>,
) -> Result<Access, UpdateError> {
    let row = match target {
        Target::Id(id) => client.query_opt(
            "SELECT role, access_version, access_policy FROM users WHERE id=$1 AND role IN (1,2,3,4) AND deleted_at IS NULL", &[&id]
        ).await?,
        Target::Username(username) => client.query_opt(
            "SELECT role, access_version, access_policy FROM users WHERE username=$1 AND role IN (1,2,3,4) AND deleted_at IS NULL", &[&username]
        ).await?,
    }.ok_or(UpdateError::Missing)?;
    Ok(Access::from_row(&row)?)
}

pub(crate) async fn update(
    pool: &Pool,
    target: Target<'_>,
    mut update: Update,
    actor: Option<&UserBaseI>,
    context: &AuditContext,
) -> Result<Access, UpdateError> {
    update
        .policy
        .validate(update.role)
        .map_err(UpdateError::Invalid)?;
    let reason = update.reason.trim();
    if reason.is_empty() || reason.chars().count() > 500 || reason.chars().any(char::is_control) {
        return Err(UpdateError::Invalid("请填写 1–500 字的变更原因"));
    }

    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    if let Some(actor) = actor {
        tx.query_opt("SELECT id FROM users WHERE id=$1 AND role=1 AND NOT limit_login AND disabled_at IS NULL AND deleted_at IS NULL FOR SHARE", &[&actor.id])
            .await?.ok_or(UpdateError::Forbidden)?;
    }
    let row = match target {
        Target::Id(id) => tx.query_opt("SELECT id, role, access_version, access_policy FROM users WHERE id=$1 AND role IN (2,3,4) AND deleted_at IS NULL FOR UPDATE", &[&id]).await?,
        Target::Username(name) => tx.query_opt("SELECT id, role, access_version, access_policy FROM users WHERE username=$1 AND role IN (2,3,4) AND deleted_at IS NULL FOR UPDATE", &[&name]).await?,
    }.ok_or(UpdateError::Missing)?;
    let before = Access::from_row(&row)?;
    if before.version != update.expected_version {
        return Err(UpdateError::Conflict);
    }
    let id: i32 = row.get("id");
    let policy = serde_json::to_value(&update.policy)?;
    update.policy.validate_scanners(&tx).await?;
    let after = Access::from_row(&tx.query_one(
        "UPDATE users SET role=$2, access_policy=$3, access_version=access_version+1, update_at=NOW()
         WHERE id=$1 RETURNING role, access_version, access_policy",
        &[&id, &update.role, &policy],
    ).await?)?;
    // Legacy delegated roles and stored tokens must not regain authority after a role change.
    tx.execute("DELETE FROM api_console_grant WHERE user_id=$1", &[&id])
        .await?;
    tx.execute("UPDATE api_credential SET revoked_at=NOW() WHERE revoked_at IS NULL AND client_id IN (SELECT id FROM api_client WHERE owner_user_id=$1)", &[&id]).await?;
    if before.role != after.role {
        tx.execute("UPDATE session SET is_enable=FALSE, deleted_at=NOW(), deletion_reason='access_role_changed', deleted_by_user_id=$2 WHERE user_id=$1 AND is_enable AND deleted_at IS NULL", &[&id,&actor.map(|u| u.id)]).await?;
    }
    let mut event = actor
        .map_or_else(
            || AuditEvent::system("user_security", "cli.user.access_update", "success"),
            |u| AuditEvent::user("user_security", "user.access_update", "success", u),
        )
        .resource("user", id.to_string());
    event.changes = Some(json!({"before":before,"after":after,"reason":reason}));
    write_audit(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(after)
}

/// Applies SCIM-driven role and permission changes within an existing transaction.
/// Administrators (`role = 1`) are never modified, and callers cannot escalate to `ADMIN`.
pub(crate) async fn apply_scim_access(
    tx: &deadpool_postgres::Transaction<'_>,
    user_id: i32,
    new_role: i32,
    mut policy: Policy,
    reason: &str,
    context: &AuditContext,
) -> Result<Option<Access>, UpdateError> {
    if !matches!(new_role, USER | READ_ONLY | AUDITOR) {
        return Err(UpdateError::Invalid("SCIM 权限同步不允许授予管理员角色"));
    }
    policy.validate(new_role).map_err(UpdateError::Invalid)?;
    let row = tx
        .query_opt(
            "SELECT role, access_version, access_policy FROM users
             WHERE id=$1 AND role IN (2,3,4) AND deleted_at IS NULL FOR UPDATE",
            &[&user_id],
        )
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let before = Access::from_row(&row)?;
    if before.role == new_role && before.policy.as_ref() == Some(&policy) {
        return Ok(None);
    }
    policy.validate_scanners(tx).await?;
    let policy_value = serde_json::to_value(&policy)?;
    let after = Access::from_row(
        &tx.query_one(
            "UPDATE users SET role=$2, access_policy=$3, access_version=access_version+1, update_at=NOW()
             WHERE id=$1 RETURNING role, access_version, access_policy",
            &[&user_id, &new_role, &policy_value],
        )
        .await?,
    )?;
    tx.execute(
        "DELETE FROM api_console_grant WHERE user_id=$1",
        &[&user_id],
    )
    .await?;
    tx.execute(
        "UPDATE api_credential SET revoked_at=NOW()
         WHERE revoked_at IS NULL AND client_id IN (SELECT id FROM api_client WHERE owner_user_id=$1)",
        &[&user_id],
    )
    .await?;
    if before.role != after.role {
        tx.execute(
            "UPDATE session SET is_enable=FALSE, deleted_at=NOW(), deletion_reason='access_role_changed'
             WHERE user_id=$1 AND is_enable AND deleted_at IS NULL",
            &[&user_id],
        )
        .await?;
    }
    let mut event = AuditEvent::system("user_security", "scim.user_access_update", "success")
        .resource("user", user_id.to_string());
    event.changes = Some(json!({"before":before,"after":after,"reason":reason}));
    write_audit(tx, context, &event).await?;
    Ok(Some(after))
}

pub(crate) async fn ensure_scan_authorized<C: GenericClient + Sync>(
    client: &C,
    owner: i32,
    version: Option<i64>,
) -> Result<(), UpdateError> {
    ensure_scan_batch_authorized(client, owner, version, 1).await
}

pub(crate) async fn ensure_scan_batch_authorized<C: GenericClient + Sync>(
    client: &C,
    owner: i32,
    version: Option<i64>,
    task_count: i64,
) -> Result<(), UpdateError> {
    let row = client.query_opt(
        "SELECT access_policy FROM users WHERE id=$1 AND deleted_at IS NULL AND disabled_at IS NULL
         AND (role=0 AND $2::BIGINT IS NULL OR NOT limit_login AND (
           (role=1 OR role=2 AND access_policy IS NULL) AND $2 IS NULL
           OR role=2 AND access_version=$2 AND access_policy->'permissions' ? 'create_scan'
             AND (access_policy->>'expires_at' IS NULL OR (access_policy->>'expires_at')::TIMESTAMPTZ>NOW())
         )) FOR NO KEY UPDATE",
        &[&owner, &version],
    ).await?.ok_or(UpdateError::Forbidden)?;
    if let Some(value) = row.get::<_, Option<Value>>("access_policy") {
        let policy: Policy = serde_json::from_value(value)?;
        if policy.max_active_tasks == 0 && policy.tasks_per_day == 0 {
            return Ok(());
        }
        let usage = client.query_one(
            "SELECT COUNT(*) FILTER (WHERE task_status IN ('pending','running')) AS active,
                COUNT(*) FILTER (WHERE task_create_time >= (EXTRACT(EPOCH FROM NOW()-INTERVAL '24 hours')*1000)::BIGINT) AS daily
             FROM scan_task WHERE user_id=$1 AND (task_status IN ('pending','running')
                OR task_create_time >= (EXTRACT(EPOCH FROM NOW()-INTERVAL '24 hours')*1000)::BIGINT)",
            &[&owner],
        ).await?;
        if (policy.max_active_tasks > 0
            && usage.get::<_, i64>("active").saturating_add(task_count)
                > i64::from(policy.max_active_tasks))
            || (policy.tasks_per_day > 0
                && usage.get::<_, i64>("daily").saturating_add(task_count)
                    > i64::from(policy.tasks_per_day))
        {
            return Err(UpdateError::Quota);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_users_receive_all_role_permissions_with_no_scan_limits() {
        use Permission::*;
        assert!(Policy::for_new_user(ADMIN).is_none());
        for (role, expected) in [
            (
                USER,
                vec![
                    ReadResults,
                    ReadWebDetection,
                    ReadServiceIdentification,
                    CreateScan,
                    CancelScan,
                    RetryScan,
                    ExportResults,
                ],
            ),
            (
                READ_ONLY,
                vec![
                    ReadResults,
                    ReadWebDetection,
                    ReadServiceIdentification,
                    ExportResults,
                ],
            ),
            (AUDITOR, vec![ReadAudit, ExportAudit]),
        ] {
            let mut policy = Policy::for_new_user(role).unwrap();
            policy.validate(role).unwrap();
            assert_eq!(policy.permissions, expected);
            if role == USER {
                assert!(policy.allows_dispatch("automatic", &[]));
                assert!(policy.allows_dispatch("selected", &[Uuid::new_v4()]));
                assert!(policy.allows_targets(
                    &["192.0.2.0/24".parse().unwrap()],
                    &[],
                    "port_only",
                    4,
                    "1-65535"
                ));
                assert!(policy.allows_targets(
                    &[],
                    &["example.org".into()],
                    "dns_records",
                    4,
                    "53"
                ));
                assert!(!policy.allows_targets(&[], &[], "port_only", 4, "0"));
                assert_eq!((policy.max_active_tasks, policy.tasks_per_day), (0, 0));
            }
        }
    }

    #[test]
    fn analysis_permission_only_opens_analysis_and_scoped_scanner_list() {
        let routes = [
            (Method::GET, "/api/analysis/distribution"),
            (Method::GET, "/api/analysis/discovery-heatmap"),
            (Method::GET, "/api/analysis/statistics/catalog"),
            (Method::POST, "/api/analysis/statistics/query"),
            (Method::POST, "/api/analysis/statistics/details"),
        ];
        for role in [USER, READ_ONLY] {
            let analyst = scoped(role, vec![Permission::AccessAnalysis]);
            let reader = scoped(role, vec![Permission::ReadResults]);
            let mut policy = Policy {
                permissions: vec![Permission::AccessAnalysis],
                ..Policy::default()
            };
            assert!(policy.validate(role).is_ok());
            for (method, path) in &routes {
                assert!(analyst.allows_route(method, path));
                assert!(!reader.allows_route(method, path));
            }
            assert!(analyst.allows_route(&Method::GET, "/api/scanner/list"));
            for (method, path) in [
                (Method::POST, "/api/search/v2"),
                (Method::GET, "/api/task/all"),
                (Method::POST, "/api/task/create"),
                (Method::GET, "/api/dashboard/overview"),
                (Method::GET, "/api/analysis/statistics/cache"),
            ] {
                assert!(!analyst.allows_route(&method, path));
            }
        }
        let legacy = Access {
            role: USER,
            version: 0,
            policy: None,
        };
        for (method, path) in &routes {
            assert!(!legacy.allows_route(method, path));
        }
        assert!(
            !scoped(AUDITOR, vec![Permission::AccessAnalysis]).allows(Permission::AccessAnalysis)
        );
    }

    #[test]
    fn policy_deserialization_ignores_retired_global_scope_permissions() {
        let mut policy: Policy = serde_json::from_value(json!({
            "permissions": [
                "read_results",
                "search_all_data",
                "read_all_assets",
                "export_results"
            ]
        }))
        .expect("legacy policy with retired global permissions should deserialize");
        assert_eq!(
            policy.permissions,
            vec![Permission::ReadResults, Permission::ExportResults]
        );
        assert!(policy.validate(READ_ONLY).is_ok());

        let invalid = serde_json::from_value::<Policy>(json!({
            "permissions": ["read_results", "nonexistent_permission"]
        }));
        assert!(invalid.is_err());
    }

    #[test]
    fn web_and_service_identification_permissions_follow_default_and_dependencies() {
        use Permission::*;
        for role in [USER, READ_ONLY] {
            let mut only_web = Policy {
                permissions: vec![ReadWebDetection],
                ..Policy::default()
            };
            assert!(only_web.validate(role).is_err());
            only_web.permissions.push(ReadResults);
            assert!(only_web.validate(role).is_ok());

            let mut only_service = Policy {
                permissions: vec![ReadServiceIdentification],
                ..Policy::default()
            };
            assert!(only_service.validate(role).is_err());
            only_service.permissions.push(AccessAnalysis);
            assert!(only_service.validate(role).is_ok());

            let no_service = scoped(role, vec![ReadResults]);
            assert!(!no_service.allows(ReadWebDetection));
            assert!(!no_service.allows(ReadServiceIdentification));
            assert!(!no_service.allows_route(&Method::GET, "/api/search/service"));
            assert!(!no_service.allows_route(&Method::GET, "/api/search/banner"));
            assert!(no_service.allows_route(&Method::GET, "/api/search/ip"));

            let with_service = scoped(role, vec![ReadResults, ReadServiceIdentification]);
            assert!(with_service.allows_route(&Method::GET, "/api/search/service"));
            assert!(with_service.allows_route(&Method::GET, "/api/search/banner"));
        }
        let legacy = Access {
            role: USER,
            version: 0,
            policy: None,
        };
        assert!(legacy.allows(ReadWebDetection));
        assert!(legacy.allows(ReadServiceIdentification));
        assert!(!scoped(AUDITOR, vec![ReadWebDetection]).allows(ReadWebDetection));
        assert!(
            !scoped(AUDITOR, vec![ReadServiceIdentification]).allows(ReadServiceIdentification)
        );
    }

    #[test]
    fn dashboard_is_admin_only_including_legacy_users() {
        let legacy = Access {
            role: USER,
            version: 0,
            policy: None,
        };
        for access in [
            legacy,
            scoped(USER, vec![Permission::ReadResults]),
            scoped(READ_ONLY, vec![Permission::ReadResults]),
            scoped(AUDITOR, vec![Permission::ReadAudit]),
        ] {
            assert!(!access.allows_route(&Method::GET, "/api/dashboard/overview"));
        }
        assert!(scoped(ADMIN, vec![]).allows_route(&Method::GET, "/api/dashboard/overview"));
    }

    #[test]
    fn resource_streams_inherit_the_corresponding_read_policy() {
        let reader = scoped(READ_ONLY, vec![Permission::ReadResults]);
        let task = Uuid::new_v4();
        assert!(reader.allows_route(&Method::GET, &format!("/api/task/{task}/events")));
        assert!(!reader.allows_route(&Method::POST, &format!("/api/task/{task}/events")));
        assert!(!reader.allows_route(&Method::GET, "/api/data-import/tasks/events"));
        assert!(!reader.allows_route(&Method::GET, "/api/reports/events"));
        assert!(!reader.allows_route(&Method::GET, "/api/config/scan"));
        assert!(!reader.allows_route(&Method::GET, "/api/task/invalid/events"));
    }

    #[test]
    fn personal_inbox_is_available_without_business_permissions() {
        let notification = format!("/api/inbox/notifications/{}", Uuid::new_v4());
        for role in [USER, READ_ONLY, AUDITOR] {
            let access = scoped(role, vec![]);
            for (method, path) in [
                (Method::GET, "/api/inbox/notifications"),
                (Method::GET, "/api/inbox/unread-count"),
                (Method::GET, "/api/inbox/events"),
                (Method::GET, "/api/inbox/preferences"),
                (Method::PUT, "/api/inbox/preferences"),
                (Method::POST, "/api/inbox/read"),
                (Method::DELETE, notification.as_str()),
            ] {
                assert!(
                    access.allows_route(&method, path),
                    "{role}: {method} {path}"
                );
            }
            for (method, path) in [
                (Method::POST, "/api/inbox/events"),
                (Method::DELETE, "/api/inbox/notifications"),
                (Method::DELETE, "/api/inbox/notifications/invalid"),
                (Method::GET, "/api/notifications/preferences"),
                (Method::PUT, "/api/notifications/preferences"),
            ] {
                assert!(
                    !access.allows_route(&method, path),
                    "{role}: {method} {path}"
                );
            }
        }
    }

    #[test]
    fn legacy_accounts_must_be_granted_explicit_permission_to_create_or_retry_scans() {
        let legacy = Access {
            role: USER,
            version: 0,
            policy: None,
        };
        let scoped = scoped(USER, vec![Permission::CreateScan, Permission::RetryScan]);
        for permission in [Permission::CreateScan, Permission::RetryScan] {
            assert!(!legacy.allows(permission));
            assert!(scoped.allows(permission));
        }
        assert!(legacy.allows(Permission::ReadResults));
        assert!(legacy.allows_automatic_scan());
        let retry = format!("/api/task/{}/retry", Uuid::new_v4());
        let retry_shards = format!("/api/task/{}/retry-failed-shards", Uuid::new_v4());
        let reader_only = self::scoped(USER, vec![Permission::ReadResults]);
        for path in [
            "/api/task/create",
            "/api/task/create-dns",
            retry.as_str(),
            retry_shards.as_str(),
        ] {
            assert!(!legacy.allows_route(&Method::POST, path));
            assert!(scoped.allows_route(&Method::POST, path));
            assert!(!reader_only.allows_route(&Method::POST, path));
        }
        assert!(scoped.allows_route(&Method::GET, "/api/config/scan"));
        assert!(!scoped.allows_route(&Method::POST, "/api/config/scan"));
        assert!(legacy.allows_route(&Method::GET, "/api/task/all"));
    }

    fn scoped(role: i32, permissions: Vec<Permission>) -> Access {
        Access {
            role,
            version: 1,
            policy: Some(Policy {
                permissions,
                ..Policy::default()
            }),
        }
    }

    #[test]
    fn personal_groups_do_not_open_admin_user_rosters_or_other_routes() {
        let id = "0190f0a0-0000-7000-8000-000000000000";
        for role in [USER, READ_ONLY, AUDITOR] {
            for policy in [Some(Policy::default()), None] {
                let access = Access {
                    role,
                    version: 1,
                    policy,
                };
                assert!(access.allows_route(&Method::GET, "/api/config-groups"));
                assert!(access.allows_route(&Method::GET, "/api/config-groups/asn-options"));
                assert!(access.allows_route(&Method::POST, "/api/config-groups"));
                assert!(access.allows_route(&Method::POST, "/api/config-groups/resolve"));
                assert!(access.allows_route(&Method::PUT, &format!("/api/config-groups/{id}")));
                assert!(!access.allows_route(&Method::GET, "/api/config-groups/user-options"));
                assert!(
                    !access.allows_route(&Method::GET, &format!("/api/config-groups/{id}/users"))
                );
            }
        }
        assert!(
            !scoped(READ_ONLY, vec![]).allows_route(&Method::POST, "/api/config-groups/fake-route")
        );
    }

    #[test]
    fn roles_and_expiry_bound_effective_permissions() {
        use Permission::*;
        assert!(
            Access {
                role: ADMIN,
                version: 0,
                policy: None
            }
            .allows_automatic_scan()
        );
        assert!(
            Access {
                role: USER,
                version: 0,
                policy: None
            }
            .allows_automatic_scan()
        );
        let scanner = scoped(USER, vec![ReadResults, CreateScan]);
        assert!(!scanner.allows_automatic_scan());
        assert!(!scanner.allows_route(&Method::GET, "/api/dns/resolvers"));
        let reader = scoped(READ_ONLY, vec![ReadResults, CreateScan]);
        assert!(reader.allows_route(&Method::POST, "/api/search/v2"));
        assert!(reader.allows_route(&Method::POST, "/api/search/statistics"));
        assert!(!scoped(READ_ONLY, vec![]).allows_route(&Method::POST, "/api/search/statistics"));
        assert!(reader.allows_route(&Method::GET, "/api/search/values"));
        assert!(!scoped(READ_ONLY, vec![]).allows_route(&Method::GET, "/api/search/values"));
        assert!(reader.allows_route(&Method::GET, "/api/assets/favicon"));
        assert!(!scoped(READ_ONLY, vec![]).allows_route(&Method::GET, "/api/assets/favicon"));
        assert!(reader.allows_route(&Method::GET, "/api/assets/domain-favicon"));
        assert!(
            !scoped(READ_ONLY, vec![]).allows_route(&Method::GET, "/api/assets/domain-favicon")
        );
        assert!(reader.allows_route(&Method::GET, "/api/assets/domain-summary"));
        assert!(
            !scoped(READ_ONLY, vec![]).allows_route(&Method::GET, "/api/assets/domain-summary")
        );
        assert!(!reader.allows_route(&Method::POST, "/api/task/create"));
        assert!(!reader.allows_route(&Method::GET, "/api/scanner/anything"));

        let mut auditor = scoped(AUDITOR, vec![ReadAudit]);
        assert!(auditor.allows_route(&Method::GET, "/api/audit/events"));
        assert!(!auditor.allows_route(&Method::POST, "/api/audit/export"));
        assert!(!auditor.allows_route(&Method::GET, "/api/task/all"));
        assert!(!auditor.allows_route(&Method::GET, "/api/assets/favicon"));
        assert!(!auditor.allows_route(&Method::GET, "/api/assets/domain-favicon"));
        assert!(!auditor.allows_route(&Method::GET, "/api/search/values"));
        auditor.policy.as_mut().unwrap().expires_at =
            Some(Utc::now() - chrono::TimeDelta::seconds(1));
        assert!(!auditor.allows_route(&Method::GET, "/api/audit/events"));
        assert!(auditor.allows_route(&Method::POST, "/api/user/password/update"));
    }

    #[test]
    fn both_audit_export_methods_require_an_active_export_grant() {
        use Permission::*;
        let reader = scoped(AUDITOR, vec![ReadAudit]);
        let mut exporter = scoped(AUDITOR, vec![ReadAudit, ExportAudit]);
        let export = "/api/audit/export";
        for method in [Method::GET, Method::POST] {
            assert!(!reader.allows_route(&method, export));
            assert!(exporter.allows_route(&method, export));
        }
        assert!(!exporter.allows_route(&Method::PUT, export));
        exporter.policy.as_mut().unwrap().expires_at = Some(Utc::now());
        assert!(!exporter.allows_route(&Method::GET, export));
        assert!(!exporter.allows_route(&Method::POST, export));
    }

    #[test]
    fn scan_scope_checks_cidr_containment_dns_boundary_and_limits() {
        let scope = Policy {
            target_cidrs: vec!["192.0.2.0/25".parse().unwrap()],
            domains: vec!["example.org".into()],
            profiles: vec!["port_only".into(), "dns_records".into()],
            max_priority: 2,
            max_targets: 128,
            max_ports: 3,
            port_ranges: vec!["53".into(), "80".into(), "443-444".into()],
            ..Policy::default()
        };
        let ip = |cidr: &str| [cidr.parse().unwrap()];
        assert!(scope.allows_targets(&ip("192.0.2.0/25"), &[], "port_only", 2, "80,443-444"));
        assert!(!scope.allows_targets(&ip("192.0.2.0/24"), &[], "port_only", 2, "80"));
        assert!(!scope.allows_targets(&ip("192.0.2.0/25"), &[], "port_only", 2, "80-83"));
        assert!(scope.allows_targets(&[], &["docs.example.org".into()], "dns_records", 0, "53"));
        assert!(!scope.allows_targets(&[], &["otherexample.org".into()], "dns_records", 0, "53"));
    }

    #[test]
    fn legacy_profile_grants_authorize_the_canonical_ip_profile() {
        let mut policy = Policy {
            permissions: vec![Permission::CreateScan],
            profiles: vec!["legacy".into()],
            scanners: vec![Uuid::new_v4()],
            target_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            port_ranges: vec!["80".into()],
            max_targets: 1,
            max_ports: 1,
            max_active_tasks: 1,
            tasks_per_day: 1,
            ..Policy::default()
        };
        policy.validate(USER).unwrap();
        assert_eq!(policy.profiles, ["port_only"]);
        assert!(policy.allows_targets(
            &["192.0.2.1/32".parse().unwrap()],
            &[],
            "port_only",
            0,
            "80"
        ));
        assert!(!policy.allows_targets(
            &["192.0.2.1/32".parse().unwrap()],
            &[],
            "service_inventory",
            0,
            "80"
        ));
    }

    #[actix_web::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn access_update_revokes_scoped_dispatch_and_checks_web_actor() {
        let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let schema = format!("access_test_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .max_size(2)
        .build()
        .unwrap();
        let client = pool.get().await.unwrap();
        client
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../source/database/init.sql"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!("../source/database/migrate_open_api.sql"))
            .await
            .unwrap();
        client
            .batch_execute(crate::sso::LOGIN_SCHEMA)
            .await
            .unwrap();
        let scanner = Uuid::now_v7();
        client.batch_execute("INSERT INTO users(id,username,password,role) VALUES (1,'admin','unused',1),(2,'owner','unused',2),(3,'reader','unused',3);").await.unwrap();
        client.execute("INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,dispatch_scope) VALUES($1,'test',1,true,'shared')", &[&scanner.to_string()]).await.unwrap();
        let actor = |id, role| UserBaseI {
            id,
            role,
            username: "fixture".into(),
            email: None,
            limit_login: false,
            enable_2fa: false,
        };
        let context = AuditContext::cli("user access set");
        let policy = Policy {
            permissions: vec![Permission::CreateScan, Permission::RetryScan],
            target_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
            profiles: vec!["legacy".into()],
            scanners: vec![scanner],
            max_targets: 10,
            max_ports: 10,
            port_ranges: vec!["80".into()],
            max_active_tasks: 1,
            tasks_per_day: 1,
            ..Policy::default()
        };
        let change = |role, expected_version, policy| Update {
            role,
            expected_version,
            policy,
            reason: "test".into(),
        };
        assert!(matches!(
            update(
                &pool,
                Target::Id(2),
                change(USER, 0, policy.clone()),
                Some(&actor(3, READ_ONLY)),
                &context
            )
            .await,
            Err(UpdateError::Forbidden)
        ));
        let grant = update(
            &pool,
            Target::Username("owner"),
            change(USER, 0, policy),
            None,
            &context,
        )
        .await
        .unwrap();
        let stored_profiles: Value = client
            .query_one(
                "SELECT access_policy->'profiles' FROM users WHERE id=2",
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(stored_profiles, json!(["port_only"]));
        client
            .execute("UPDATE users SET access_policy=jsonb_set(access_policy,'{profiles}',$1) WHERE id=2", &[&json!(["legacy"])])
            .await
            .unwrap();
        let existing = load(&client, Target::Id(2)).await.unwrap();
        assert_eq!(existing.policy.unwrap().profiles, ["port_only"]);
        ensure_scan_batch_authorized(&client, 2, Some(grant.version), 1)
            .await
            .unwrap();
        assert!(matches!(
            ensure_scan_batch_authorized(&client, 2, Some(grant.version), 2).await,
            Err(UpdateError::Quota)
        ));
        let default_policy = serde_json::to_value(Policy::for_new_user(USER).unwrap()).unwrap();
        client.execute(
            "INSERT INTO users(id,username,password,role,access_policy) VALUES (4,'new-owner','unused',2,$1)",
            &[&default_policy],
        ).await.unwrap();
        ensure_scan_authorized(&client, 4, Some(0)).await.unwrap();
        let default_task_id = Uuid::now_v7().to_string();
        client.execute("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,user_access_version) VALUES(4,$1,'new-owner',ARRAY['192.0.2.1'::INET],0)", &[&default_task_id]).await.unwrap();
        let foreign_scanner = Uuid::now_v7().to_string();
        client.execute("INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,dispatch_scope,dispatch_owner_id) VALUES($1,'private',1,true,'dedicated',2)", &[&foreign_scanner]).await.unwrap();
        for (candidate, allowed) in [(scanner.to_string(), true), (foreign_scanner, false)] {
            let eligible: bool = client.query_one("SELECT api_scan_task_enabled(t) AND user_scan_scanner_allowed(t,$2) FROM scan_task t WHERE task_id=$1", &[&default_task_id, &candidate]).await.unwrap().get(0);
            assert_eq!(eligible, allowed);
        }
        let task_id = Uuid::now_v7().to_string();
        client.execute("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,user_access_version) VALUES(2,$1,'owner',ARRAY['192.0.2.1'::INET],$2)", &[&task_id, &grant.version]).await.unwrap();
        for (candidate, allowed) in [(scanner, true), (Uuid::now_v7(), false)] {
            let eligible: bool = client.query_one("SELECT api_scan_task_enabled(t) AND user_scan_scanner_allowed(t,$2) FROM scan_task t WHERE task_id=$1", &[&task_id, &candidate.to_string()]).await.unwrap().get(0);
            assert_eq!(eligible, allowed);
        }
        drop(client);
        use crate::handlers;
        use crate::middlewares::{csrfmiddleware::CsrfMiddleware, smiddleware::AuthMiddleware};
        use actix_web::{App, cookie::Cookie, http::StatusCode, test, web};
        let password = "fixture-password";
        let hash = crate::identity::generate_hash_password(
            password,
            crate::config::PasswordHashConfig { m: 1, t: 1, p: 1 },
        )
        .unwrap();
        let client = pool.get().await.unwrap();
        client
            .execute("UPDATE users SET password=$1 WHERE id=1", &[&hash])
            .await
            .unwrap();
        client
            .batch_execute(
                "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES(1,'https://fixture.example.test','administrator');
             INSERT INTO session(user_id,token,csrf_token,totp_verify_successful,oidc_identity_id)
             VALUES (1,'admin-session','test-csrf',true,(SELECT id FROM oidc_identity WHERE user_id=1)),
                    (3,'reader-session','reader-csrf',true,NULL)",
            )
            .await
            .unwrap();
        drop(client);

        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(crate::config::PasswordHashConfig {
                    m: 1,
                    t: 1,
                    p: 1,
                }))
                .wrap(CsrfMiddleware)
                .wrap(AuthMiddleware)
                .wrap(crate::api_response::ApiErrorMiddleware)
                .service(handlers::access::current)
                .service(handlers::admin_user::create_user)
                .service(handlers::access::verify)
                .service(handlers::access::put_user_access),
        )
        .await;
        let client = pool.get().await.unwrap();
        client
            .batch_execute("SELECT setval(pg_get_serial_sequence('users', 'id'), (SELECT MAX(id) FROM users));")
            .await
            .unwrap();
        let create_request = |username, policy| {
            test::TestRequest::post()
                .uri("/api/admin/users")
                .cookie(Cookie::new("session", "admin-session"))
                .insert_header(("X-CSRF-Token", "test-csrf"))
                .set_json(json!({
                    "username": username,
                    "password": "initial-password",
                    "role": READ_ONLY,
                    "policy": policy
                }))
                .to_request()
        };
        let rejected = test::call_service(
            &app,
            create_request("wizard-user", json!({"permissions": ["create_scan"]})),
        )
        .await;
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        let created = test::call_service(
            &app,
            create_request("wizard-user", json!({"permissions": ["read_results"]})),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let created = load(&client, Target::Username("wizard-user"))
            .await
            .unwrap();
        assert_eq!(
            created.policy.unwrap().permissions,
            [Permission::ReadResults]
        );
        drop(client);
        let web_change = |session, csrf| {
            test::TestRequest::put()
            .uri("/api/admin/users/2/access")
            .cookie(Cookie::new("session", session))
            .insert_header(("X-CSRF-Token", csrf))
            .set_json(json!({"role":READ_ONLY,"expected_version":grant.version,"policy":{},"reason":"readonly"}))
            .to_request()
        };
        let denied = test::call_service(&app, web_change("reader-session", "reader-csrf")).await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        let body: Value = test::read_body_json(denied).await;
        assert_eq!(body["code"], "permission_denied");
        let proof_needed = test::call_service(&app, web_change("admin-session", "test-csrf")).await;
        assert_eq!(proof_needed.status(), StatusCode::FORBIDDEN);
        let body: Value = test::read_body_json(proof_needed).await;
        assert_eq!(body["code"], "step_up_required");
        assert_eq!(body["error"]["code"], "step_up_required");
        let verified = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/access/verify")
                .cookie(Cookie::new("session", "admin-session"))
                .insert_header(("X-CSRF-Token", "test-csrf"))
                .set_json(json!({"password":password}))
                .to_request(),
        )
        .await;
        assert_eq!(verified.status(), StatusCode::OK);
        let changed = test::call_service(&app, web_change("admin-session", "test-csrf")).await;
        assert_eq!(changed.status(), StatusCode::OK);
        let body: Value = test::read_body_json(changed).await;
        assert_eq!(body["data"]["version"], grant.version + 1);
        assert!(matches!(
            update(
                &pool,
                Target::Id(2),
                change(USER, grant.version, Policy::default()),
                None,
                &context
            )
            .await,
            Err(UpdateError::Conflict)
        ));
        let client = pool.get().await.unwrap();
        let can_dispatch: bool = client
            .query_one(
                "SELECT api_scan_task_enabled(t) FROM scan_task t WHERE task_id=$1",
                &[&task_id],
            )
            .await
            .unwrap()
            .get(0);
        assert!(!can_dispatch);
        client
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
}
