//! Durable, administrator-managed notification channels with shared event subscriptions.
mod email;
mod inbox;
mod outcome;
pub use outcome::Outcome;
pub mod feishu;
mod feishu_binding;
mod feishu_ws;
mod routes;
pub mod telegram;
mod template_context;
mod template_render;
mod templates;
#[cfg(test)]
mod tests;
mod worker;

use actix_web::http::StatusCode;
use chrono::{DateTime, Utc};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_postgres::{Row, Transaction};
use uuid::Uuid;

use crate::network_proxy::GlobalProxyState;
use crate::outbound_proxy::{ProxyConfig, ProxyMode};
use crate::{
    admin::UserBaseI,
    audit::{AuditContext, AuditEvent},
};
pub(crate) use feishu_ws::run as run_feishu_binding;
pub use routes::configure;
pub(crate) use worker::run;

pub const EVENT_TYPES: [&str; 14] = [
    "health.alert",
    "scanner.offline",
    "scanner.recovered",
    "user.login",
    "report.daily",
    "report.weekly",
    "report.monthly",
    "task.completed",
    "task.failed",
    "task.cancelled",
    "monitor.change",
    "monitor.availability",
    "monitor.cert_expiring",
    "domain.change",
];
pub type Result<T> = std::result::Result<T, Error>;

/// info < warning < critical；渠道按最低级别订阅，存量 warning 渠道不受 info 事件影响。
pub(crate) fn severity_rank(severity: &str) -> i32 {
    match severity {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

const SEVERITY_ADMITS_SQL: &str = "(CASE $2 WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END >= CASE minimum_severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END)";

#[derive(Debug)]
pub struct Error {
    pub status: StatusCode,
    pub message: &'static str,
}
impl Error {
    pub fn bad(message: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message,
        }
    }
    pub fn missing() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: "通知渠道或投递记录不存在",
        }
    }
    pub fn conflict() -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: "配置已变化或当前状态不可操作，请刷新后重试",
        }
    }
    pub fn internal() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: "通知服务暂时不可用",
        }
    }
}
impl From<tokio_postgres::Error> for Error {
    fn from(value: tokio_postgres::Error) -> Self {
        tracing::error!(event="NotificationDatabaseError", code=?value.code(), "通知数据库操作失败");
        Self::internal()
    }
}
impl From<deadpool_postgres::PoolError> for Error {
    fn from(_: deadpool_postgres::PoolError) -> Self {
        Self::internal()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChannelInput {
    #[serde(default = "default_provider")]
    pub provider: String,
    pub name: String,
    pub enabled: bool,
    pub event_types: Vec<String>,
    pub minimum_severity: String,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub signing_secret: String,
    #[serde(default)]
    pub feishu_app_secret: String,
    #[serde(default)]
    pub clear_feishu_app_secret: bool,
    #[serde(default)]
    pub clear_signing_secret: bool,
    #[serde(default)]
    pub bot_token: String,
    #[serde(default)]
    pub smtp_password: String,
    #[serde(default)]
    pub proxy_mode: Option<ProxyMode>,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub clear_proxy: bool,
    #[serde(default)]
    pub settings: ChannelSettings,
    pub expected_revision: Option<i64>,
}

fn default_provider() -> String {
    "feishu".into()
}
fn default_smtp_port() -> u16 {
    465
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChannelSettings {
    #[serde(default)]
    pub smtp_host: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub smtp_sender: String,
    /// Empty means the currently active administrators, never the legacy SMTP test recipient.
    #[serde(default)]
    pub recipients: Vec<String>,
    #[serde(default)]
    pub chat_id: String,
    #[serde(default)]
    pub feishu_app_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub feishu_bot_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub feishu_chat_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub feishu_target_type: Option<FeishuTargetType>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub feishu_open_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FeishuTargetType {
    Group,
    User,
}

impl ChannelSettings {
    fn feishu_application(&self) -> bool {
        self.feishu_bot_type == "app"
    }

    fn feishu_target(&self) -> FeishuTargetType {
        self.feishu_target_type.unwrap_or(FeishuTargetType::Group)
    }

    fn feishu_target_id(&self) -> &str {
        match self.feishu_target() {
            FeishuTargetType::Group => &self.feishu_chat_id,
            FeishuTargetType::User => &self.feishu_open_id,
        }
    }

    fn validate_feishu_target_update(&self, previous: &Self) -> Result<()> {
        if previous.feishu_application()
            && previous.feishu_target() == FeishuTargetType::User
            && self.feishu_target_type.is_none()
        {
            return Err(Error::bad("请使用新版页面明确选择飞书接收对象"));
        }
        if self.feishu_application()
            && self.feishu_target() == FeishuTargetType::User
            && previous.feishu_target() == FeishuTargetType::User
            && previous.feishu_app_id != self.feishu_app_id
            && !previous.feishu_open_id.is_empty()
            && previous.feishu_open_id == self.feishu_open_id
        {
            return Err(Error::bad("更换飞书应用时须填写新应用对应的用户 Open ID"));
        }
        Ok(())
    }

    fn feishu_destination_changed(&self, previous: &Self) -> bool {
        self.feishu_app_id != previous.feishu_app_id
            || self.feishu_target() != previous.feishu_target()
            || self.feishu_target_id() != previous.feishu_target_id()
    }
}

impl ChannelInput {
    fn validate(&self, creating: bool) -> Result<()> {
        if self.clear_proxy && !self.proxy_url.is_empty() {
            return Err(Error::bad("替换和清除代理不能同时进行"));
        }
        if !self.proxy_url.is_empty() {
            crate::outbound_proxy::validate_url(&self.proxy_url)
                .map_err(|_| Error::bad("代理地址无效，仅支持 HTTP、HTTPS、SOCKS5 和 SOCKS5H"))?;
        }
        if self.name.trim().is_empty() || self.name.trim().chars().count() > 80 {
            return Err(Error::bad("渠道名称须为 1 至 80 个字符"));
        }
        if (creating && self.event_types.is_empty())
            || self.event_types.len() > EVENT_TYPES.len()
            || self
                .event_types
                .iter()
                .any(|v| !EVENT_TYPES.contains(&v.as_str()))
            || self
                .event_types
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                != self.event_types.len()
        {
            return Err(Error::bad("请选择有效且不重复的通知事件"));
        }
        if !["info", "warning", "critical"].contains(&self.minimum_severity.as_str()) {
            return Err(Error::bad("通知级别须为 info、warning 或 critical"));
        }
        match self.provider.as_str() {
            "feishu" => {
                if !matches!(
                    self.settings.feishu_bot_type.as_str(),
                    "" | "webhook" | "app"
                ) {
                    return Err(Error::bad("飞书机器人类型无效"));
                }
                if self.settings.feishu_application() {
                    let pending_user = self.settings.feishu_target() == FeishuTargetType::User
                        && self.settings.feishu_open_id.is_empty()
                        && !self.enabled;
                    if !self.webhook_url.is_empty()
                        || !self.signing_secret.is_empty()
                        || self.clear_signing_secret
                        || self.settings.feishu_app_id.is_empty()
                        || (self.settings.feishu_target_id().is_empty() && !pending_user)
                        || self.settings.feishu_target_id().len() > 128
                        || self
                            .settings
                            .feishu_target_id()
                            .chars()
                            .any(|c| c.is_whitespace() || c.is_control())
                        || (self.settings.feishu_target() == FeishuTargetType::User
                            && !pending_user
                            && (!self.settings.feishu_open_id.starts_with("ou_")
                                || self.settings.feishu_open_id.len() <= 3))
                        || (self.settings.feishu_target() == FeishuTargetType::User
                            && !self.settings.feishu_chat_id.is_empty())
                        || (self.settings.feishu_target() == FeishuTargetType::Group
                            && !self.settings.feishu_open_id.is_empty())
                        || self.clear_feishu_app_secret
                        || (creating && self.feishu_app_secret.is_empty())
                    {
                        return Err(Error::bad("应用机器人须配置应用 ID、密钥和有效的接收目标"));
                    }
                } else if creating || !self.webhook_url.is_empty() {
                    feishu::validate_url(&self.webhook_url).map_err(Error::bad)?;
                }
                if self.signing_secret.len() > 512
                    || (self.clear_signing_secret && !self.signing_secret.is_empty())
                    || self.feishu_app_secret.len() > 512
                    || (self.clear_feishu_app_secret && !self.feishu_app_secret.is_empty())
                    || self.settings.feishu_app_id.len() > 128
                    || self.settings.feishu_app_id.chars().any(char::is_whitespace)
                {
                    return Err(Error::bad("签名密钥设置无效"));
                }
            }
            "telegram" => {
                if !telegram::validate_chat_id(&self.settings.chat_id)
                    || ((creating || !self.bot_token.is_empty())
                        && !telegram::validate_token(&self.bot_token))
                {
                    return Err(Error::bad("Telegram Bot Token 或 Chat ID 无效"));
                }
            }
            "email" => {
                let s = &self.settings;
                if s.smtp_host.is_empty()
                    || s.smtp_host.len() > 253
                    || s.smtp_host
                        .chars()
                        .any(|c| c.is_whitespace() || "/\\:@?#".contains(c))
                    || s.smtp_port == 0
                    || s.smtp_sender.parse::<lettre::message::Mailbox>().is_err()
                    || s.recipients.len() > 32
                    || s.recipients
                        .iter()
                        .any(|r| r.parse::<lettre::message::Mailbox>().is_err())
                    || self.smtp_password.len() > 1024
                    || (creating && self.smtp_password.is_empty())
                {
                    return Err(Error::bad(
                        "请填写有效的 SMTP 服务器、端口、发件人、密钥和收件人",
                    ));
                }
            }
            _ => return Err(Error::bad("不支持的通知渠道类型")),
        }
        if !creating && self.expected_revision.is_none_or(|v| v < 1) {
            return Err(Error::bad("缺少配置版本"));
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct Channel {
    pub id: Uuid,
    pub provider: String,
    pub name: String,
    pub enabled: bool,
    pub event_types: Vec<String>,
    pub minimum_severity: String,
    pub webhook_configured: bool,
    pub signing_secret_configured: bool,
    pub credential_configured: bool,
    pub feishu_app_secret_configured: bool,
    pub proxy_mode: ProxyMode,
    pub proxy_configured: bool,
    pub proxy_endpoint: String,
    pub settings: ChannelSettings,
    pub revision: i64,
    pub updated_at: DateTime<Utc>,
}
fn channel(row: &Row) -> Channel {
    let settings: ChannelSettings = serde_json::from_value(row.get("settings")).unwrap_or_default();
    let custom_bot = !settings.feishu_application();
    Channel {
        id: row.get("id"),
        provider: row.get("provider"),
        name: row.get("name"),
        enabled: row.get("enabled"),
        event_types: row.get("event_types"),
        minimum_severity: row.get("minimum_severity"),
        webhook_configured: row.get::<_, String>("provider") == "feishu" && custom_bot,
        signing_secret_configured: row.get::<_, String>("provider") == "feishu"
            && custom_bot
            && row.get("secret_configured"),
        credential_configured: row.get("secret_configured"),
        feishu_app_secret_configured: row.get("feishu_app_secret_configured"),
        proxy_mode: row
            .get::<_, String>("proxy_mode")
            .parse()
            .unwrap_or_default(),
        proxy_configured: row.get("proxy_configured"),
        proxy_endpoint: row.get("proxy_endpoint"),
        settings,
        revision: row.get("revision"),
        updated_at: row.get("updated_at"),
    }
}
const CHANNEL_COLUMNS: &str = "id, provider, settings, proxy_mode, proxy_endpoint, proxy_ciphertext IS NOT NULL AS proxy_configured, name, enabled, event_types, minimum_severity, secret_ciphertext IS NOT NULL AS secret_configured, feishu_app_secret_ciphertext IS NOT NULL AS feishu_app_secret_configured, revision, updated_at";

pub fn encrypt(value: &str, encoded_key: &str) -> Result<Vec<u8>> {
    let key = openssl::base64::decode_block(encoded_key).map_err(|_| Error::internal())?;
    if key.len() != 32 {
        return Err(Error::internal());
    }
    let (nonce, tag, bytes) =
        crate::identity::encrypt_data(value.as_bytes(), &key).map_err(|_| Error::internal())?;
    Ok([nonce, tag, bytes].concat())
}
pub(crate) fn decrypt(bytes: &[u8], encoded_key: &str) -> Result<String> {
    if bytes.len() < 28 {
        return Err(Error::internal());
    }
    let key = openssl::base64::decode_block(encoded_key).map_err(|_| Error::internal())?;
    if key.len() != 32 {
        return Err(Error::internal());
    }
    let value = crate::identity::decrypt_data(bytes, &key).map_err(|_| Error::internal())?;
    String::from_utf8(value).map_err(|_| Error::internal())
}

pub async fn list(pool: &Pool) -> Result<Vec<Channel>> {
    Ok(pool.get().await?.query(&format!("SELECT {CHANNEL_COLUMNS} FROM notification_channel WHERE deleted_at IS NULL ORDER BY created_at,id"), &[])
        .await?.iter().map(channel).collect())
}

async fn audit(
    tx: &deadpool_postgres::Transaction<'_>,
    user: &UserBaseI,
    context: &AuditContext,
    action: &str,
    id: Uuid,
) -> Result<()> {
    let mut event = AuditEvent::user("configuration", action, "success", user)
        .resource("notification", id.to_string());
    event.response_status = Some(200);
    crate::audit::write(tx, context, &event).await?;
    Ok(())
}

pub async fn save(
    pool: &Pool,
    key: &str,
    id: Option<Uuid>,
    input: ChannelInput,
    user: &UserBaseI,
    context: &AuditContext,
) -> Result<Channel> {
    input.validate(id.is_none())?;
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    // Serialize channel count checks, including concurrent creations.
    tx.query_one("SELECT pg_advisory_xact_lock(728104, 1)", &[])
        .await?;
    let target = id.unwrap_or_else(Uuid::now_v7);
    let mut stored_settings = input.settings.clone();
    if !stored_settings.feishu_application() {
        stored_settings.feishu_bot_type.clear();
        stored_settings.feishu_chat_id.clear();
        stored_settings.feishu_target_type = None;
        stored_settings.feishu_open_id.clear();
    } else if stored_settings.feishu_target() == FeishuTargetType::Group {
        // Keep historical group settings readable by older workers.
        stored_settings.feishu_target_type = None;
    }
    let settings = serde_json::to_value(&stored_settings).map_err(|_| Error::internal())?;
    let credential = match input.provider.as_str() {
        "email" => &input.smtp_password,
        "telegram" => &input.bot_token,
        _ => &input.signing_secret,
    };
    let secret = if credential.is_empty() {
        None
    } else {
        Some(encrypt(credential, key)?)
    };
    if let Some(id) = id {
        let row = tx.query_opt("SELECT revision,provider,settings,proxy_mode,proxy_ciphertext,proxy_endpoint,secret_ciphertext IS NOT NULL AS secret_configured,feishu_app_secret_ciphertext IS NOT NULL AS app_secret_configured FROM notification_channel WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", &[&id]).await?.ok_or_else(Error::missing)?;
        if Some(row.get::<_, i64>("revision")) != input.expected_revision {
            return Err(Error::conflict());
        }
        if row.get::<_, String>("provider") != input.provider {
            return Err(Error::bad("渠道类型不可修改，请创建新渠道"));
        }
        if input.provider != "feishu"
            && secret.is_none()
            && !row.get::<_, bool>("secret_configured")
        {
            return Err(Error::bad("首次配置渠道须填写凭据"));
        }
        let url = if input.provider != "feishu" || input.webhook_url.is_empty() {
            None
        } else {
            Some(encrypt(&input.webhook_url, key)?)
        };
        let clear = input.provider == "feishu" && input.clear_signing_secret;
        let previous_mode: ProxyMode = row
            .get::<_, String>("proxy_mode")
            .parse()
            .map_err(|_| Error::internal())?;
        let (proxy_mode, proxy_ciphertext, proxy_endpoint) = proxy_update(
            &input,
            previous_mode,
            row.get("proxy_ciphertext"),
            row.get("proxy_endpoint"),
            key,
        )?;
        // Imported settings may omit optional keys that the Web DTO fills with defaults.
        // Compare their meaning so renames/subscription edits retain offline receipts.
        let previous_settings: ChannelSettings =
            serde_json::from_value(row.get("settings")).map_err(|_| Error::internal())?;
        if input.provider == "feishu" {
            if previous_settings.feishu_application() != input.settings.feishu_application() {
                return Err(Error::bad("机器人类型不可修改，请创建新渠道"));
            }
            input
                .settings
                .validate_feishu_target_update(&previous_settings)?;
            let configured = (!input.feishu_app_secret.is_empty()
                || row.get::<_, bool>("app_secret_configured"))
                && !input.clear_feishu_app_secret;
            if configured == input.settings.feishu_app_id.is_empty()
                || (input.settings.feishu_application() && !configured)
                || (previous_settings.feishu_app_id != input.settings.feishu_app_id
                    && configured
                    && input.feishu_app_secret.is_empty())
            {
                return Err(Error::bad(
                    "飞书应用 ID 与密钥须同时配置，变更应用 ID 时须重新填写密钥",
                ));
            }
        }
        let destination_changed = url.is_some()
            || (input.provider != "feishu" && previous_settings != input.settings)
            || (input.provider == "feishu"
                && input.settings.feishu_application()
                && input
                    .settings
                    .feishu_destination_changed(&previous_settings))
            || (input.provider == "telegram" && secret.is_some());
        tx.execute("UPDATE notification_channel SET name=$2,enabled=$3,event_types=$4,minimum_severity=$5,webhook_ciphertext=COALESCE($6,webhook_ciphertext),secret_ciphertext=CASE WHEN $8 THEN NULL ELSE COALESCE($7,secret_ciphertext) END,settings=$9,revision=revision+1,destination_revision=destination_revision+CASE WHEN $10 THEN 1 ELSE 0 END,proxy_mode=$11,proxy_ciphertext=$12,proxy_endpoint=$13,updated_at=NOW() WHERE id=$1", &[&id,&input.name.trim(),&input.enabled,&input.event_types,&input.minimum_severity,&url,&secret,&clear,&settings,&destination_changed,&proxy_mode.as_str(),&proxy_ciphertext,&proxy_endpoint]).await?;
        // An edit cancels queued work. In-flight requests may already have left the process.
        tx.execute("UPDATE notification_delivery SET status='cancelled',last_error='channel_changed',finished_at=NOW(),claim_token=NULL,lease_until=NULL WHERE channel_id=$1 AND status IN ('pending','sending')", &[&id]).await?;
        tx.execute("UPDATE feishu_binding_request SET status='cancelled',completed_at=NOW() WHERE channel_id=$1 AND status='pending'", &[&id]).await?;
    } else {
        if input.provider == "feishu"
            && (input.settings.feishu_app_id.is_empty() != input.feishu_app_secret.is_empty())
        {
            return Err(Error::bad("飞书应用 ID 与密钥须同时配置"));
        }
        let maximum = crate::platform_capacity::read(&tx)
            .await?
            .value
            .notification_channels;
        if maximum != 0 {
            let count: i64 = tx
                .query_one(
                    "SELECT COUNT(*) FROM notification_channel WHERE deleted_at IS NULL",
                    &[],
                )
                .await?
                .get(0);
            if count >= i64::from(maximum) {
                return Err(Error::bad("已达到通知渠道数量上限"));
            }
        }
        let url = if input.provider == "feishu" && !input.settings.feishu_application() {
            encrypt(&input.webhook_url, key)?
        } else {
            Vec::new()
        };
        let (proxy_mode, proxy_ciphertext, proxy_endpoint) =
            proxy_update(&input, ProxyMode::System, None, String::new(), key)?;
        tx.execute("INSERT INTO notification_channel(id,provider,name,enabled,event_types,minimum_severity,webhook_ciphertext,secret_ciphertext,settings,proxy_mode,proxy_ciphertext,proxy_endpoint) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)", &[&target,&input.provider,&input.name.trim(),&input.enabled,&input.event_types,&input.minimum_severity,&url,&secret,&settings,&proxy_mode.as_str(),&proxy_ciphertext,&proxy_endpoint]).await?;
    }
    if input.provider == "feishu" {
        let app_secret = if input.feishu_app_secret.is_empty() {
            None
        } else {
            Some(encrypt(&input.feishu_app_secret, key)?)
        };
        tx.execute("UPDATE notification_channel SET feishu_app_secret_ciphertext=CASE WHEN $2 THEN NULL ELSE COALESCE($3,feishu_app_secret_ciphertext) END WHERE id=$1", &[&target,&input.clear_feishu_app_secret,&app_secret]).await?;
    }
    if input.provider == "email" {
        // Deferred legacy work is handed off atomically with the first usable Web email setup.
        tx.batch_execute("SELECT notification_transfer_legacy_mail()")
            .await?;
        sync_email_transport(&tx).await?;
    }
    audit(&tx, user, context, "notification.channel_save", target).await?;
    let row = tx
        .query_one(
            &format!("SELECT {CHANNEL_COLUMNS} FROM notification_channel WHERE id=$1"),
            &[&target],
        )
        .await?;
    tx.commit().await?;
    Ok(channel(&row))
}

pub async fn remove(
    pool: &Pool,
    id: Uuid,
    revision: i64,
    user: &UserBaseI,
    context: &AuditContext,
) -> Result<()> {
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    tx.query_one("SELECT pg_advisory_xact_lock(728104, 1)", &[])
        .await?;
    let changed = tx.execute("UPDATE notification_channel SET enabled=FALSE,deleted_at=NOW(),revision=revision+1,webhook_ciphertext=''::BYTEA,secret_ciphertext=NULL,feishu_app_secret_ciphertext=NULL,proxy_mode='system',proxy_ciphertext=NULL,proxy_endpoint='' WHERE id=$1 AND revision=$2 AND deleted_at IS NULL", &[&id,&revision]).await?;
    if changed != 1 {
        return Err(Error::conflict());
    }
    if tx
        .query_one(
            "SELECT provider FROM notification_channel WHERE id=$1",
            &[&id],
        )
        .await?
        .get::<_, String>(0)
        == "email"
    {
        sync_email_transport(&tx).await?;
    }
    tx.execute("UPDATE notification_delivery SET status='cancelled',last_error='channel_deleted',finished_at=NOW(),claim_token=NULL,lease_until=NULL WHERE channel_id=$1 AND status IN ('pending','sending')", &[&id]).await?;
    tx.execute("UPDATE feishu_binding_request SET status='cancelled',completed_at=NOW() WHERE channel_id=$1 AND status='pending'", &[&id]).await?;
    audit(&tx, user, context, "notification.channel_delete", id).await?;
    tx.commit().await?;
    Ok(())
}

// Keep explicitly requested report emails and template tests using the first email transport.
// Notification subscriptions themselves are read exclusively from notification_channel.
async fn sync_email_transport(tx: &deadpool_postgres::Transaction<'_>) -> Result<()> {
    let Some(row) = tx.query_opt("SELECT settings,secret_ciphertext FROM notification_channel WHERE provider='email' AND deleted_at IS NULL ORDER BY created_at,id LIMIT 1", &[]).await? else {
        tx.execute("DELETE FROM setting WHERE item_type='smtp' AND key IN ('host','port','sender','sender_key')", &[]).await?;
        return Ok(());
    };
    let settings: ChannelSettings =
        serde_json::from_value(row.get("settings")).map_err(|_| Error::internal())?;
    let encrypted: Option<Vec<u8>> = row.get("secret_ciphertext");
    for (name, value) in [
        ("host", settings.smtp_host),
        ("port", settings.smtp_port.to_string()),
        ("sender", settings.smtp_sender),
        (
            "sender_key",
            encrypted
                .map(|bytes| openssl::base64::encode_block(&bytes))
                .unwrap_or_default(),
        ),
    ] {
        tx.execute("INSERT INTO setting(item_type,key,value) VALUES('smtp',$1,$2) ON CONFLICT(item_type,key) DO UPDATE SET value=EXCLUDED.value,update_at=NOW()", &[&name,&value]).await?;
    }
    Ok(())
}

pub(crate) async fn enqueue(
    tx: &Transaction<'_>,
    event_type: &str,
    severity: &str,
    dedup: &str,
    title: &str,
    body: &str,
    outage: Option<i64>,
) -> std::result::Result<(), tokio_postgres::Error> {
    enqueue_with_context(
        tx,
        event_type,
        severity,
        dedup,
        title,
        body,
        outage,
        json!({}),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn enqueue_with_context(
    tx: &Transaction<'_>,
    event_type: &str,
    severity: &str,
    dedup: &str,
    title: &str,
    body: &str,
    outage: Option<i64>,
    context: Value,
) -> std::result::Result<(), tokio_postgres::Error> {
    enqueue_inner(
        tx, event_type, severity, dedup, title, body, outage, context, true,
    )
    .await
}

/// 仅产生事件与站内扇出，不投递外部渠道（监控跳过等系统提示）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn enqueue_inbox_only(
    tx: &Transaction<'_>,
    event_type: &str,
    severity: &str,
    dedup: &str,
    title: &str,
    body: &str,
    outage: Option<i64>,
    context: Value,
) -> std::result::Result<(), tokio_postgres::Error> {
    enqueue_inner(
        tx, event_type, severity, dedup, title, body, outage, context, false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn enqueue_inner(
    tx: &Transaction<'_>,
    event_type: &str,
    severity: &str,
    dedup: &str,
    title: &str,
    body: &str,
    outage: Option<i64>,
    context: Value,
    channels: bool,
) -> std::result::Result<(), tokio_postgres::Error> {
    let id = Uuid::now_v7();
    let inserted = tx.execute("INSERT INTO notification_event(id,dedup_key,event_type,severity,title,body,outage_id,context) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT(dedup_key) DO NOTHING", &[&id,&dedup,&event_type,&severity,&title,&body,&outage,&context]).await?;
    if inserted == 0 {
        return Ok(());
    }
    // Lock matching channels against concurrent edits/deletion until fanout commits.
    let rows = if channels {
        tx.query(&format!("SELECT id,destination_revision,legacy_email FROM notification_channel WHERE enabled AND deleted_at IS NULL AND $1=ANY(event_types) AND {SEVERITY_ADMITS_SQL} FOR SHARE"), &[&event_type,&severity]).await?
    } else {
        Vec::new()
    };
    for row in rows {
        let channel: Uuid = row.get("id");
        let destination: i64 = row.get("destination_revision");
        if event_type == "scanner.recovered" {
            // Prepared legacy email recoveries were transferred separately per recipient.
            // Other channels still use their own offline receipts to prepare recovery.
            let legacy = row.get::<_, bool>("legacy_email");
            let sent: bool = tx.query_one("SELECT EXISTS(SELECT 1 FROM notification_delivery d JOIN notification_event e ON e.id=d.event_id WHERE e.outage_id=$1 AND e.event_type='scanner.offline' AND d.channel_id=$2 AND d.destination_revision=$3 AND d.status='sent') AND NOT EXISTS(SELECT 1 FROM scanner_outage WHERE id=$1 AND recovery_delivery_prepared AND $4) AND NOT EXISTS(SELECT 1 FROM notification_delivery d JOIN notification_event e ON e.id=d.event_id WHERE d.channel_id=$2 AND d.destination_revision=$3 AND e.outage_id=$1 AND e.event_type='scanner.recovered' AND e.context ? 'legacy_recipient')", &[&outage,&channel,&destination,&legacy]).await?.get(0);
            if !sent {
                continue;
            }
        }
        tx.execute("INSERT INTO notification_delivery(id,event_id,channel_id,destination_revision) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", &[&Uuid::now_v7(),&id,&channel,&destination]).await?;
    }
    inbox::fanout(tx, id, event_type, severity, title, body, &context).await?;
    Ok(())
}

pub(crate) async fn enqueue_report(
    tx: &Transaction<'_>,
    report: Uuid,
) -> std::result::Result<(), tokio_postgres::Error> {
    let Some(row) = tx.query_opt("SELECT period_type,period_start,period_end,recipient_ids FROM report_run WHERE id=$1 AND status='ready'", &[&report]).await? else { return Ok(()) };
    let kind: String = row.get("period_type");
    let label = match kind.as_str() {
        "daily" => "日报",
        "weekly" => "周报",
        _ => "月报",
    };
    // 订阅者只进入站内收件箱；外部渠道与邮件仍按管理员选择的收件人投递。
    let subscribers: Vec<i32> = tx
        .query(
            "SELECT s.user_id FROM report_subscription s \
             JOIN users u ON u.id=s.user_id AND u.deleted_at IS NULL AND u.disabled_at IS NULL \
             WHERE s.period_type=$1 ORDER BY s.user_id",
            &[&kind],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect();
    enqueue_with_context(
        tx,
        &format!("report.{kind}"),
        "warning",
        &format!("report:{report}"),
        &format!("{label}已生成"),
        &format!(
            "报告周期：{} 至 {}\n报告 ID：{report}\n请登录平台报告中心查看。",
            row.get::<_, DateTime<Utc>>("period_start"),
            row.get::<_, DateTime<Utc>>("period_end")
        ),
        None,
        json!({"report_id":report,"recipient_ids":row.get::<_,Vec<i32>>("recipient_ids"),"subscriber_ids":subscribers}),
    )
    .await
}

/// 任务终态跃迁通知所需字段，由 `refresh_task_aggregate` 的 RETURNING 行构造。
pub(crate) struct TaskTerminal<'a> {
    pub user_id: i32,
    pub task_id: &'a str,
    pub initiator: &'a str,
    pub targets: Vec<String>,
    pub dns_targets: Vec<String>,
    pub ports: &'a str,
    pub profile: &'a str,
    pub kind: &'a str,
    pub source: &'a str,
    pub status: &'a str,
    pub started_at: Option<i64>,
    pub ended_at: Option<i64>,
    pub attempts: i32,
    pub failure_reason: Option<String>,
}

const TASK_TERMINAL_STATES: [&str; 4] = ["succeeded", "partial", "failed", "cancelled"];

fn format_task_time(ms: Option<i64>) -> String {
    ms.and_then(chrono::DateTime::from_timestamp_millis)
        .map(|at| at.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| "-".into())
}

fn format_task_duration(started_at: Option<i64>, ended_at: Option<i64>) -> String {
    let Some((start, end)) = started_at.zip(ended_at) else {
        return "-".into();
    };
    let seconds = (end - start).max(0) / 1000;
    let (hours, minutes, secs) = (seconds / 3600, (seconds % 3600) / 60, seconds % 60);
    if hours > 0 {
        format!("{hours} 小时 {minutes} 分")
    } else if minutes > 0 {
        format!("{minutes} 分 {secs} 秒")
    } else {
        format!("{secs} 秒")
    }
}

fn task_targets_summary(task: &TaskTerminal<'_>) -> String {
    let values = if task.kind == "dns" {
        &task.dns_targets
    } else {
        &task.targets
    };
    if values.is_empty() {
        return task.ports.to_owned();
    }
    let head = values
        .iter()
        .take(5)
        .cloned()
        .collect::<Vec<_>>()
        .join("、");
    if values.len() > 5 {
        format!("{head} 等 {} 个目标", values.len())
    } else {
        head
    }
}

/// 仅在任务进入终态的跃迁时产生通知；全局开关决定是否产生事件，dedup_key 保证幂等。
pub(crate) async fn enqueue_task_terminal(
    tx: &Transaction<'_>,
    previous_status: &str,
    task: TaskTerminal<'_>,
) -> std::result::Result<(), tokio_postgres::Error> {
    if TASK_TERMINAL_STATES.contains(&previous_status)
        || !TASK_TERMINAL_STATES.contains(&task.status)
    {
        return Ok(());
    }
    // 监控任务的信号由 monitor.* 事件承载，不再重复产生任务通知。
    if task.source == "monitor" {
        return Ok(());
    }
    let (event_type, severity, status_label, pref_key, default_enabled) = match task.status {
        "succeeded" => ("task.completed", "info", "完成", "notify_on_complete", true),
        "partial" => (
            "task.completed",
            "warning",
            "部分完成",
            "notify_on_complete",
            true,
        ),
        "failed" => ("task.failed", "warning", "失败", "notify_on_stuck", true),
        "cancelled" => (
            "task.cancelled",
            "info",
            "已取消",
            "notify_on_cancel",
            false,
        ),
        _ => return Ok(()),
    };
    let enabled: bool = tx
        .query_opt(
            "SELECT value::boolean FROM setting WHERE item_type='notification' AND key=$1",
            &[&pref_key],
        )
        .await?
        .map(|row| row.get::<_, bool>(0))
        .unwrap_or(default_enabled);
    if !enabled {
        return Ok(());
    }
    let targets = task_targets_summary(&task);
    let profile = crate::scan_control::creation::display_scan_profile(task.profile, None);
    let started_at = format_task_time(task.started_at);
    let ended_at = format_task_time(task.ended_at);
    let duration = format_task_duration(task.started_at, task.ended_at);
    let failure_reason = task.failure_reason.clone().unwrap_or_default();
    let detail_path = format!("/task/{}", task.task_id);
    let mail_template = if event_type == "task.failed" {
        crate::mail_template::TASK_FAILED_TEMPLATE_KEY
    } else {
        crate::mail_template::TASK_COMPLETED_TEMPLATE_KEY
    };
    let mail_context = json!({
        "system_name": "Cyberspace Mapping",
        "task_id": task.task_id,
        "status_label": status_label,
        "username": task.initiator,
        "targets": targets,
        "scan_profile": profile,
        "started_at": started_at,
        "ended_at": ended_at,
        "duration_label": duration,
        "attempt_count": task.attempts,
        "failure_reason": failure_reason,
        "detail_path": detail_path,
    });
    let title = format!("扫描任务{status_label}");
    let mut body = format!(
        "任务 ID：{}\n目标：{targets}\n扫描模式：{profile}\n耗时：{duration}",
        task.task_id
    );
    if !failure_reason.is_empty() {
        body.push_str(&format!("\n失败原因：{failure_reason}"));
    }
    enqueue_with_context(
        tx,
        event_type,
        severity,
        &format!("task:{}:{}", task.task_id, task.status),
        &title,
        &body,
        None,
        json!({
            "user_id": task.user_id,
            "task_id": task.task_id,
            "task_source": task.source,
            "mail_template": mail_template,
            "mail_context": mail_context,
        }),
    )
    .await
}

/// 全局通知偏好（事件产生闸 + 站内通知配置），管理员在通知管理页维护。
pub async fn preferences(pool: &Pool) -> Result<crate::config::NotificationPreferences> {
    Ok(crate::admin::get_mail_settings_from_database(pool)
        .await
        .map_err(|_| Error::internal())?
        .notification_prefs)
}

pub async fn save_preferences(
    pool: &Pool,
    prefs: crate::config::NotificationPreferences,
    user: &UserBaseI,
    context: &AuditContext,
) -> Result<crate::config::NotificationPreferences> {
    crate::admin::write_notification_preferences_to_database(pool, &prefs)
        .await
        .map_err(|_| Error::internal())?;
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    let mut event = AuditEvent::user(
        "configuration",
        "notification.preferences_save",
        "success",
        user,
    )
    .resource("notification", "preferences");
    event.response_status = Some(200);
    event.changes = Some(serde_json::to_value(&prefs).map_err(|_| Error::internal())?);
    crate::audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    preferences(pool).await
}

pub async fn test_send(
    pool: &Pool,
    id: Uuid,
    user: &UserBaseI,
    context: &AuditContext,
) -> Result<Uuid> {
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    let channel = tx.query_opt("UPDATE notification_channel SET last_test_at=NOW() WHERE id=$1 AND deleted_at IS NULL AND enabled AND (last_test_at IS NULL OR last_test_at<NOW()-INTERVAL '30 seconds') RETURNING destination_revision", &[&id]).await?.ok_or_else(Error::conflict)?;
    let event = Uuid::now_v7();
    let delivery = Uuid::now_v7();
    tx.execute("INSERT INTO notification_event(id,dedup_key,event_type,severity,title,body) VALUES($1,$2,'notification.test','warning','通知渠道测试','管理员从 Web 控制台发起测试。')", &[&event,&format!("test:{event}")]).await?;
    tx.execute("INSERT INTO notification_delivery(id,event_id,channel_id,destination_revision) VALUES($1,$2,$3,$4)", &[&delivery,&event,&id,&channel.get::<_,i64>("destination_revision")]).await?;
    audit(&tx, user, context, "notification.test", id).await?;
    tx.commit().await?;
    Ok(delivery)
}

#[derive(Deserialize)]
pub struct DeliveryQuery {
    pub channel_id: Option<Uuid>,
    pub status: Option<String>,
    pub before: Option<Uuid>,
}
pub async fn deliveries(pool: &Pool, query: DeliveryQuery) -> Result<Value> {
    if query.status.as_ref().is_some_and(|v| {
        !["pending", "sending", "sent", "failed", "cancelled"].contains(&v.as_str())
    }) {
        return Err(Error::bad("投递状态无效"));
    }
    let conn = pool.get().await?;
    let rows = conn.query("SELECT d.id,d.channel_id,c.name,d.status,d.attempts,d.last_error,d.response_status,d.provider_code,d.created_at,d.finished_at,d.available_at,e.event_type,e.severity,e.title FROM notification_delivery d JOIN notification_channel c ON c.id=d.channel_id JOIN notification_event e ON e.id=d.event_id WHERE ($1::UUID IS NULL OR d.channel_id=$1) AND ($2::TEXT IS NULL OR d.status=$2) AND ($3::UUID IS NULL OR d.id<$3) ORDER BY d.id DESC LIMIT 51", &[&query.channel_id,&query.status,&query.before]).await?;
    let items: Vec<Value> = rows.iter().take(50).map(|row| json!({
        "id":row.get::<_,Uuid>("id"),"channel_id":row.get::<_,Uuid>("channel_id"),"channel_name":row.get::<_,String>("name"),
        "status":row.get::<_,String>("status"),"attempts":row.get::<_,i32>("attempts"),"last_error":row.get::<_,Option<String>>("last_error"),
        "response_status":row.get::<_,Option<i32>>("response_status"),"provider_code":row.get::<_,Option<i64>>("provider_code"),
        "created_at":row.get::<_,DateTime<Utc>>("created_at"),"finished_at":row.get::<_,Option<DateTime<Utc>>>("finished_at"),
        "available_at":row.get::<_,DateTime<Utc>>("available_at"),"event_type":row.get::<_,String>("event_type"),
        "severity":row.get::<_,String>("severity"),"title":row.get::<_,String>("title")
    })).collect();
    let next = if rows.len() > 50 {
        items.last().and_then(|v| v.get("id")).cloned()
    } else {
        None
    };
    Ok(json!({"items":items,"next_before":next}))
}

pub async fn retry(pool: &Pool, id: Uuid, user: &UserBaseI, context: &AuditContext) -> Result<()> {
    let mut conn = pool.get().await?;
    let tx = conn.transaction().await?;
    let changed = tx.execute("UPDATE notification_delivery d SET status='pending',attempts=0,available_at=NOW(),finished_at=NULL,last_error=NULL FROM notification_channel c,notification_event e WHERE d.id=$1 AND d.channel_id=c.id AND d.event_id=e.id AND d.status='failed' AND c.enabled AND c.deleted_at IS NULL AND c.destination_revision=d.destination_revision AND (e.event_type='notification.test' OR (e.event_type LIKE 'report.%' AND e.context->>'manual_report'='true') OR (e.event_type=ANY(c.event_types) AND (CASE e.severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END >= CASE c.minimum_severity WHEN 'critical' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END))) AND (e.event_type<>'scanner.offline' OR EXISTS(SELECT 1 FROM scanner_outage o JOIN scanner_info s ON s.scanner_id=o.scanner_id WHERE o.id=e.outage_id AND o.recovered_at IS NULL AND s.deleted_at IS NULL AND s.is_enable))", &[&id]).await?;
    if changed != 1 {
        return Err(Error::conflict());
    }
    audit(&tx, user, context, "notification.retry", id).await?;
    tx.commit().await?;
    Ok(())
}

pub async fn delivery_detail(pool: &Pool, id: Uuid) -> Result<Value> {
    let conn = pool.get().await?;
    let row = conn.query_opt("SELECT d.id,d.channel_id,d.status,d.last_error,d.attempts,d.finished_at,e.title FROM notification_delivery d JOIN notification_event e ON e.id=d.event_id WHERE d.id=$1", &[&id]).await?.ok_or_else(Error::missing)?;
    Ok(
        json!({"id":row.get::<_,Uuid>("id"),"channel_id":row.get::<_,Uuid>("channel_id"),"status":row.get::<_,String>("status"),"last_error":row.get::<_,Option<String>>("last_error"),"attempts":row.get::<_,i32>("attempts"),"finished_at":row.get::<_,Option<DateTime<Utc>>>("finished_at"),"title":row.get::<_,String>("title")}),
    )
}

fn proxy_update(
    input: &ChannelInput,
    previous: ProxyMode,
    previous_ciphertext: Option<Vec<u8>>,
    previous_endpoint: String,
    key: &str,
) -> Result<(ProxyMode, Option<Vec<u8>>, String)> {
    let mode = input.proxy_mode.unwrap_or(if input.clear_proxy {
        ProxyMode::System
    } else {
        previous
    });
    if mode != ProxyMode::Custom {
        if !input.proxy_url.is_empty() {
            return Err(Error::bad("只有指定代理模式可以填写代理地址"));
        }
        return Ok((mode, None, String::new()));
    }
    if input.clear_proxy {
        return Err(Error::bad(
            "指定代理模式不能清空代理地址，请选择直连或沿用系统",
        ));
    }
    if !input.proxy_url.is_empty() {
        let endpoint = crate::outbound_proxy::endpoint(&input.proxy_url)
            .map_err(|_| Error::bad("代理地址无效"))?;
        return Ok((mode, Some(encrypt(&input.proxy_url, key)?), endpoint));
    }
    if previous != ProxyMode::Custom || previous_ciphertext.is_none() {
        return Err(Error::bad("首次指定代理须填写完整代理地址"));
    }
    Ok((mode, previous_ciphertext, previous_endpoint))
}
fn decrypted_proxy(mode: ProxyMode, ciphertext: Option<&[u8]>, key: &str) -> Result<ProxyConfig> {
    let url = if mode == ProxyMode::Custom {
        decrypt(ciphertext.ok_or_else(Error::internal)?, key)?
    } else {
        String::new()
    };
    if mode == ProxyMode::Custom {
        crate::outbound_proxy::validate_url(&url).map_err(|_| Error::internal())?;
    }
    Ok(ProxyConfig { mode, url })
}
/// The same first-email transport is used by legacy template tests and manual reports.
pub(crate) async fn email_proxy(
    pool: &Pool,
    key: &str,
    network_proxy: &GlobalProxyState,
) -> Result<ProxyConfig> {
    let row=pool.get().await?.query_opt("SELECT proxy_mode,proxy_ciphertext FROM notification_channel WHERE provider='email' AND deleted_at IS NULL ORDER BY created_at,id LIMIT 1", &[]).await?;
    let local = match row {
        None => ProxyConfig::default(),
        Some(row) => decrypted_proxy(
            row.get::<_, String>("proxy_mode")
                .parse()
                .map_err(|_| Error::internal())?,
            row.get::<_, Option<Vec<u8>>>("proxy_ciphertext").as_deref(),
            key,
        )?,
    };
    network_proxy
        .resolve(&local)
        .await
        .map_err(|_| Error::internal())
}

/// Read the entire selected transport in one MVCC snapshot: never mix one
/// channel's SMTP password with another channel's proxy during an edit.
pub(crate) async fn email_transport(
    pool: &Pool,
    key: &str,
) -> Result<Option<(crate::config::EmailConfig, u16)>> {
    let row=pool.get().await?.query_opt("SELECT settings,secret_ciphertext,proxy_mode,proxy_ciphertext FROM notification_channel WHERE provider='email' AND deleted_at IS NULL ORDER BY created_at,id LIMIT 1", &[]).await?;
    let Some(row) = row else { return Ok(None) };
    let settings: ChannelSettings =
        serde_json::from_value(row.get("settings")).map_err(|_| Error::internal())?;
    let secret: Option<Vec<u8>> = row.get("secret_ciphertext");
    let password = decrypt(secret.as_deref().ok_or_else(Error::internal)?, key)?;
    let mode = row
        .get::<_, String>("proxy_mode")
        .parse()
        .map_err(|_| Error::internal())?;
    let cipher: Option<Vec<u8>> = row.get("proxy_ciphertext");
    Ok(Some((
        crate::config::EmailConfig {
            host: settings.smtp_host,
            account_username: settings.smtp_sender,
            account_password: password,
            proxy: decrypted_proxy(mode, cipher.as_deref(), key)?,
        },
        settings.smtp_port,
    )))
}
