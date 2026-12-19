use actix_web::http::StatusCode;
use deadpool_postgres::Pool;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::admin::{UserBaseI, UserSession};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::{ApiError, Result};
use crate::runtime_config::{PersistError, persist_in_transaction};

pub(crate) mod browser;
pub(crate) mod cli;
pub(crate) mod http;
mod lifecycle;
pub(crate) mod logout;
pub(crate) mod provider;
mod registration;
pub(crate) mod scim;

pub(crate) const LOGIN_SCHEMA: &str = include_str!("../../source/database/migrate_sso_login.sql");
pub(crate) const SCIM_SCHEMA: &str = include_str!("../../source/database/migrate_sso_scim.sql");

const NAMESPACE: &str = "sso";
const CALLBACK_PATH: &str = "/api/auth/oidc/callback";
const SECRET_LIMIT: usize = 2048;
const CLAIM_NAME_LIMIT: usize = 256;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum ClientAuthentication {
    ClientSecretBasic,
    ClientSecretPost,
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum RegistrationMode {
    #[default]
    Invitation,
    Automatic,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    display_name: String,
    issuer: String,
    client_id: String,
    client_authentication: ClientAuthentication,
    redirect_uri: String,
    web_origin: String,
    session_ttl_seconds: u32,
    #[serde(default)]
    registration_mode: RegistrationMode,
    #[serde(default = "default_username_claim")]
    username_claim: String,
    #[serde(default = "default_email_claim")]
    email_claim: String,
}

fn default_username_claim() -> String {
    "preferred_username".into()
}

fn default_email_claim() -> String {
    "email".into()
}

impl Settings {
    fn validate(&self) -> Result<()> {
        if !valid_text(&self.display_name, 100) || !valid_text(&self.client_id, 256) {
            return Err(ApiError::bad("入口名称或客户端 ID 无效"));
        }
        https_url(&self.issuer).ok_or_else(|| ApiError::bad("Issuer 必须为规范化 HTTPS URL"))?;
        if !https_url(&self.redirect_uri).is_some_and(|url| url.path() == CALLBACK_PATH) {
            return Err(ApiError::bad(
                "回调必须为 HTTPS URL，路径为 /api/auth/oidc/callback",
            ));
        }
        crate::frontend_deployment::validate_origin(&self.web_origin).map_err(ApiError::bad)?;
        if !(60..=28_800).contains(&self.session_ttl_seconds) {
            return Err(ApiError::bad("会话时长上限必须在 60 至 28800 秒之间"));
        }
        if !valid_text(&self.username_claim, CLAIM_NAME_LIMIT)
            || !valid_text(&self.email_claim, CLAIM_NAME_LIMIT)
        {
            return Err(ApiError::bad("用户名或邮箱字段名无效，最多 256 字节"));
        }
        Ok(())
    }
}

fn https_url(value: &str) -> Option<Url> {
    if !valid_text(value, 2048) {
        return None;
    }
    let url = Url::parse(value).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some_and(|host| !host.contains('*'))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && (url.as_str() == value
            || (url.path() == "/" && url.as_str().strip_suffix('/') == Some(value))))
    .then_some(url)
}

fn valid_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_bytes
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn optional_text(value: &str, max_bytes: usize) -> bool {
    value.is_empty() || valid_text(value, max_bytes)
}

#[derive(Clone, Deserialize, Serialize)]
struct Draft {
    document: Option<Settings>,
    secret_version: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: i64,
    #[serde(default)]
    change_reason: String,
}

enum Change {
    Settings(Settings),
    Secret(String),
}

#[derive(Clone, Copy)]
enum Actor<'a> {
    Admin(&'a UserBaseI, &'a UserSession),
    Cli,
}

fn status(revision: i64, draft: &Draft, active_revision: Option<i64>, tested: bool) -> Value {
    json!({"revision": revision, "active_revision": active_revision, "trial_passed": tested, "draft": draft})
}

async fn read(pool: &Pool) -> Result<Value> {
    let client = pool.get().await?;
    let row = client
        .query_one(
            "SELECT r.document, r.revision, a.active_revision,
                    EXISTS (SELECT 1 FROM oidc_invitation i
                            JOIN oidc_identity b ON b.id=i.trial_identity_id AND b.revoked_at IS NULL
                            JOIN users u ON u.id=b.user_id AND u.disabled_at IS NULL
                                 AND u.deleted_at IS NULL AND NOT u.limit_login AND u.role BETWEEN 1 AND 4
                            WHERE i.purpose='trial' AND i.revision=r.revision
                                 AND i.secret_version=(r.document->>'secret_version')::BIGINT
                                 AND i.completed_at IS NOT NULL) AS tested
             FROM runtime_configuration r CROSS JOIN sso_activation a WHERE r.namespace=$1 AND a.singleton",
            &[&NAMESPACE],
        )
        .await?;
    Ok(status(
        row.get("revision"),
        &decode(row.get("document"))?,
        row.get("active_revision"),
        row.get("tested"),
    ))
}

fn decode(document: Value) -> Result<Draft> {
    serde_json::from_value(document).map_err(|_| ApiError::unavailable())
}

async fn history(pool: &Pool) -> Result<Value> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT revision, changed_at, changed_by_user_id, change_reason, document
             FROM runtime_configuration_revision WHERE namespace = $1
             ORDER BY revision DESC LIMIT 50",
            &[&NAMESPACE],
        )
        .await?;
    let revisions = rows
        .into_iter()
        .map(|row| {
            Ok(json!({
                "revision": row.get::<_, i64>("revision"),
                "changed_at": row.get::<_, chrono::DateTime<chrono::Utc>>("changed_at"),
                "changed_by_user_id": row.get::<_, Option<i32>>("changed_by_user_id"),
                "change_reason": row.get::<_, String>("change_reason"),
                "draft": decode(row.get("document"))?,
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"revisions": revisions}))
}

async fn validate(pool: &Pool, revision: Option<i64>, encoded_key: &str) -> Result<Value> {
    let client = pool.get().await?;
    let row = match revision {
        Some(revision) => client
            .query_opt(
                "SELECT document, revision FROM runtime_configuration_revision
                 WHERE namespace = $1 AND revision = $2",
                &[&NAMESPACE, &revision],
            )
            .await?
            .ok_or_else(ApiError::missing)?,
        None => {
            client
                .query_one(
                    "SELECT document, revision FROM runtime_configuration WHERE namespace = $1",
                    &[&NAMESPACE],
                )
                .await?
        }
    };
    let draft = decode(row.get("document"))?;
    draft
        .document
        .ok_or_else(|| ApiError::bad("请先保存 SSO 草稿"))?
        .validate()?;
    let version = draft
        .secret_version
        .ok_or_else(|| ApiError::bad("请先配置客户端密钥"))?;
    let secret: Vec<u8> = client
        .query_opt(
            "SELECT ciphertext FROM sso_client_secret WHERE version = $1",
            &[&version],
        )
        .await?
        .ok_or_else(ApiError::unavailable)?
        .get("ciphertext");
    if secret.len() <= 28 || secret.len() > 28 + SECRET_LIMIT {
        return Err(ApiError::unavailable());
    }
    crate::identity::decrypt_data(&secret, &encryption_key(encoded_key)?)
        .map_err(|_| ApiError::unavailable())?;
    Ok(
        json!({"revision": row.get::<_, i64>("revision"), "secret_version": version, "validation": "local"}),
    )
}

fn encryption_key(encoded_key: &str) -> Result<[u8; 32]> {
    openssl::base64::decode_block(encoded_key)
        .ok()
        .and_then(|key| key.try_into().ok())
        .ok_or_else(ApiError::unavailable)
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "revision_conflict",
        "配置已更新，请重新加载",
    )
}

async fn save(
    pool: &Pool,
    revision: Revision,
    change: Change,
    encoded_key: &str,
    actor: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if revision.expected_revision < 1 || !optional_text(&revision.change_reason, 500) {
        return Err(ApiError::bad(
            "请提供有效的草稿修订号，变更原因最多 500 字节",
        ));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let (user_id, mut event) = match actor {
        Actor::Admin(user, session) => {
            crate::account_security::require_sso_admin(&tx, user.id, &session.session).await?;
            (
                Some(user.id),
                AuditEvent::user("configuration", "config.sso.update", "success", user),
            )
        }
        Actor::Cli => (
            None,
            AuditEvent::system("configuration", "config.sso.update", "success"),
        ),
    };
    let row = tx
        .query_one(
            "SELECT document, revision FROM runtime_configuration WHERE namespace = $1 FOR UPDATE",
            &[&NAMESPACE],
        )
        .await?;
    if row.get::<_, i64>("revision") != revision.expected_revision {
        return Err(conflict());
    }
    let mut draft = decode(row.get("document"))?;
    let previous_secret_version = draft.secret_version;
    match change {
        Change::Settings(settings) => {
            settings.validate()?;
            if draft.document.as_ref().is_some_and(|previous| {
                previous.issuer != settings.issuer || previous.client_id != settings.client_id
            }) {
                draft.secret_version = None;
            }
            draft.document = Some(settings);
        }
        Change::Secret(secret) => {
            if draft.document.is_none() {
                return Err(ApiError::bad("请先保存 SSO 草稿"));
            }
            if !valid_text(&secret, SECRET_LIMIT) {
                return Err(ApiError::bad(
                    "客户端密钥不能为空、超过 2048 字节或包含首尾空白及控制字符",
                ));
            }
            let (nonce, tag, ciphertext) =
                crate::identity::encrypt_data(secret.as_bytes(), &encryption_key(encoded_key)?)
                    .map_err(|_| ApiError::unavailable())?;
            let ciphertext = [nonce, tag, ciphertext].concat();
            let version = revision
                .expected_revision
                .checked_add(1)
                .ok_or_else(ApiError::unavailable)?;
            tx.execute(
                "INSERT INTO sso_client_secret (version, ciphertext) VALUES ($1, $2)",
                &[&version, &ciphertext],
            )
            .await?;
            draft.secret_version = Some(version);
        }
    }
    let document = serde_json::to_value(&draft).map_err(|_| ApiError::unavailable())?;
    let new_revision = persist_in_transaction(
        &tx,
        NAMESPACE,
        revision.expected_revision,
        &document,
        &revision.change_reason,
        user_id,
    )
    .await
    .map_err(|error| match error {
        PersistError::Conflict => conflict(),
        PersistError::Other(_) => ApiError::unavailable(),
    })?;
    event = event.resource("configuration", NAMESPACE);
    event.metadata = json!({
        "revision": new_revision,
        "change_reason": revision.change_reason,
        "secret_version": draft.secret_version,
        "secret_changed": previous_secret_version != draft.secret_version,
    });
    audit::write(&tx, context, &event).await?;
    let active_revision = tx
        .query_one(
            "SELECT active_revision FROM sso_activation WHERE singleton",
            &[],
        )
        .await?
        .get(0);
    tx.commit().await?;
    Ok(status(new_revision, &draft, active_revision, false))
}

#[cfg(test)]
mod tests;
