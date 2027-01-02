use actix_web::http::StatusCode;
use deadpool_postgres::{Pool, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio_postgres::{Row, error::SqlState};
use totp_rs::{Algorithm, Builder, Totp};

use crate::admin::{UserBaseI, UserBaseInfo};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::{ApiError, Result};

pub(crate) mod email;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Purpose {
    TotpBinding,
    ProfileUpdate,
    SsoConfiguration,
    OidcLink,
}

impl Purpose {
    pub(crate) fn column(self) -> &'static str {
        match self {
            Self::TotpBinding => "account_binding_verified_until",
            Self::ProfileUpdate => "account_profile_verified_until",
            Self::SsoConfiguration => "sso_configuration_verified_until",
            Self::OidcLink => "oidc_link_verified_until",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::TotpBinding => "totp_binding",
            Self::ProfileUpdate => "profile_update",
            Self::SsoConfiguration => "sso_configuration",
            Self::OidcLink => "oidc_link",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        match name {
            "totp_binding" => Some(Self::TotpBinding),
            "profile_update" => Some(Self::ProfileUpdate),
            "sso_configuration" => Some(Self::SsoConfiguration),
            "oidc_link" => Some(Self::OidcLink),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerificationInput {
    pub purpose: Purpose,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub email: String,
}

pub(crate) enum Credential<'a> {
    Password(&'a str),
    Totp(&'a str),
    Email(&'a str),
}

impl<'a> Credential<'a> {
    pub(crate) fn from_fields(password: &'a str, totp: &'a str, email: &'a str) -> Result<Self> {
        match (password.is_empty(), totp.is_empty(), email.is_empty()) {
            (false, true, true) if password.chars().count() <= 256 => Ok(Self::Password(password)),
            (true, false, true) if totp.len() <= 6 => Ok(Self::Totp(totp)),
            (true, true, false) if email.len() <= 6 => Ok(Self::Email(email)),
            _ => Err(ApiError::bad("请选择一种方式验证身份")),
        }
    }
}

fn invalid_verification() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "verification_failed",
        "密码或验证码无效",
    )
}

fn session_ineligible() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "session_ineligible",
        "当前会话不可用于此操作",
    )
}

fn totp_code_reused() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "totp_code_reused",
        "该 2FA 验证码刚已使用，请等待认证器刷新下一组 6 位验证码",
    )
}

fn rate_limited() -> ApiError {
    ApiError::new(
        StatusCode::TOO_MANY_REQUESTS,
        "verification_rate_limited",
        "验证次数过多，请一分钟后重试",
    )
}

fn step_up_required() -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, "step_up_required", "请重新验证身份")
}

async fn lock_account(tx: &Transaction<'_>, user_id: i32) -> Result<Row> {
    tx.query_opt(
        "SELECT username, password, email, enable_2fa, totp_secret, totp_last_step, role, sso_only
         FROM users WHERE id=$1 AND disabled_at IS NULL AND deleted_at IS NULL
           AND NOT limit_login AND role BETWEEN 1 AND 4 FOR UPDATE",
        &[&user_id],
    )
    .await?
    .ok_or_else(session_ineligible)
}

async fn lock_session(
    tx: &Transaction<'_>,
    user_id: i32,
    token: &str,
    verified: bool,
) -> Result<Row> {
    tx.query_opt(
        "SELECT id, oidc_identity_id IS NOT NULL AS sso_session,
             account_binding_verified_until>clock_timestamp() AS binding_verified,
             account_profile_verified_until>clock_timestamp() AS profile_verified
         FROM session WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
           AND totp_verify_successful=$3
           AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000
         FOR UPDATE",
        &[&token, &user_id, &verified],
    )
    .await?
    .ok_or_else(session_ineligible)
}

#[derive(Serialize)]
pub(crate) struct VerificationMethods {
    password: bool,
    totp: bool,
    email: bool,
    sso: bool,
    default_method: Option<&'static str>,
    password_change_allowed: bool,
}

impl VerificationMethods {
    #[allow(clippy::too_many_arguments)]
    fn compute(
        sso_only: bool,
        sso_session: bool,
        purpose: Option<Purpose>,
        enable_2fa: bool,
        has_totp_secret: bool,
        has_email: bool,
        smtp_ready: bool,
        sso_reauth_ready: bool,
    ) -> Self {
        let totp =
            !(sso_only && purpose == Some(Purpose::TotpBinding)) && enable_2fa && has_totp_secret;
        let email = smtp_ready && has_email;
        let password = !sso_only && (sso_session || (!totp && !email));
        let sso = sso_session && sso_reauth_ready;
        let ordered = if sso_session {
            [
                (password, "password"),
                (totp, "totp"),
                (email, "email"),
                (sso, "sso"),
            ]
        } else {
            [
                (totp, "totp"),
                (email, "email"),
                (password, "password"),
                (sso, "sso"),
            ]
        };
        let default_method = ordered
            .into_iter()
            .find_map(|(allowed, method)| allowed.then_some(method));
        Self {
            password,
            totp,
            email,
            sso,
            default_method,
            password_change_allowed: !sso_only,
        }
    }

    fn for_session(
        account: &Row,
        sso_session: bool,
        purpose: Option<Purpose>,
        smtp_ready: bool,
        sso_reauth_ready: bool,
    ) -> Self {
        Self::compute(
            account.get::<_, bool>("sso_only"),
            sso_session,
            purpose,
            account.get::<_, Option<bool>>("enable_2fa") == Some(true),
            account
                .get::<_, Option<&str>>("totp_secret")
                .is_some_and(|secret| !secret.is_empty()),
            email::address(account).is_some(),
            smtp_ready,
            sso_reauth_ready,
        )
    }
}

pub(crate) async fn session_is_oidc(pool: &Pool, user_id: i32, token: &str) -> Result<bool> {
    let row = pool
        .get()
        .await?
        .query_opt(
            "SELECT oidc_identity_id IS NOT NULL AS sso_session FROM session
             WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
               AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000",
            &[&token, &user_id],
        )
        .await?
        .ok_or_else(session_ineligible)?;
    Ok(row.get("sso_session"))
}

#[cfg(test)]
pub(crate) async fn verification_methods(
    pool: &Pool,
    user_id: i32,
    token: &str,
    purpose: Option<Purpose>,
) -> Result<VerificationMethods> {
    verification_methods_with_sso(pool, user_id, token, purpose, None).await
}

pub(crate) async fn verification_methods_with_sso(
    pool: &Pool,
    user_id: i32,
    token: &str,
    purpose: Option<Purpose>,
    sso_provider: Option<&crate::sso::provider::Provider>,
) -> Result<VerificationMethods> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT u.enable_2fa,u.totp_secret,u.email,u.sso_only,
                    s.oidc_identity_id,
                    s.oidc_identity_id IS NOT NULL AS sso_session
             FROM session s JOIN users u ON u.id=s.user_id
             WHERE s.user_id=$1 AND s.token=$2 AND s.is_enable AND s.deleted_at IS NULL AND s.totp_verify_successful
               AND s.create_time+s.ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000
               AND u.disabled_at IS NULL AND u.deleted_at IS NULL AND NOT u.limit_login",
            &[&user_id, &token],
        )
        .await?
        .ok_or_else(session_ineligible)?;
    let sso_session: bool = row.get("sso_session");
    let smtp_ready = email::smtp_ready(&client).await?;
    let sso_reauth_ready = if sso_session {
        if let Some(provider) = sso_provider {
            let identity_id: Option<i64> = row.get("oidc_identity_id");
            crate::sso::browser::reauth_available(&client, provider, user_id, identity_id).await?
        } else {
            false
        }
    } else {
        false
    };
    Ok(VerificationMethods::for_session(
        &row,
        sso_session,
        purpose,
        smtp_ready,
        sso_reauth_ready,
    ))
}

pub(crate) async fn is_verified(
    pool: &Pool,
    user_id: i32,
    token: &str,
    purpose: Option<Purpose>,
) -> Result<bool> {
    let client = pool.get().await?;
    if let Some(purpose) = purpose {
        let verified = client
            .query_opt(
                &format!(
                    "SELECT id FROM session WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
                     AND totp_verify_successful AND {}>clock_timestamp()
                     AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000",
                    purpose.column()
                ),
                &[&token, &user_id],
            )
            .await?
            .is_some();
        return Ok(verified);
    }
    let session_active = client
        .query_opt(
            "SELECT id FROM session WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
             AND totp_verify_successful
             AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000",
            &[&token, &user_id],
        )
        .await?
        .is_some();
    if !session_active {
        return Ok(false);
    }
    let hash = crate::open_api::fingerprint(token.as_bytes());
    let verified = client
        .query_opt(
            "SELECT user_id FROM api_console_verification
             WHERE session_hash=$1 AND user_id=$2 AND expires_at>NOW()",
            &[&hash, &user_id],
        )
        .await?
        .is_some();
    Ok(verified)
}

pub(crate) async fn require_recent(
    pool: &Pool,
    user_id: i32,
    token: &str,
    purpose: Purpose,
) -> Result<()> {
    let client = pool.get().await?;
    let permitted = client.query_opt(
        &format!(
            "SELECT id FROM session WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
             AND totp_verify_successful AND {}>clock_timestamp()
             AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000",
            purpose.column()
        ),
        &[&token, &user_id],
    ).await?;
    permitted.ok_or_else(step_up_required)?;
    Ok(())
}

pub(crate) async fn require_sso_admin(
    tx: &Transaction<'_>,
    user_id: i32,
    token: &str,
) -> Result<()> {
    lock_oidc_verification(tx, user_id, token, Purpose::SsoConfiguration, true).await?;
    Ok(())
}

pub(crate) async fn lock_oidc_verification(
    tx: &Transaction<'_>,
    user_id: i32,
    token: &str,
    purpose: Purpose,
    admin: bool,
) -> Result<i32> {
    if lock_account(tx, user_id).await?.get::<_, i32>("role") != 1 && admin {
        return Err(ApiError::forbidden());
    }
    let permitted = tx.query_opt(
        &format!("SELECT id FROM session WHERE token=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
         AND totp_verify_successful AND {}>clock_timestamp()
         AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000 FOR UPDATE", purpose.column()),
        &[&token, &user_id],
    ).await?;
    Ok(permitted.ok_or_else(step_up_required)?.get(0))
}

pub(crate) enum Verification {
    Accepted(i32),
    Denied(ApiError),
}

async fn verification_rate_limited(tx: &Transaction<'_>, user_id: i32) -> Result<bool> {
    let limited = tx
        .query_opt(
            "SELECT attempts FROM api_console_verification_attempt
             WHERE user_id=$1 AND bucket_start=date_trunc('minute',NOW()) AND attempts>=5
             FOR UPDATE",
            &[&user_id],
        )
        .await?
        .is_some();
    Ok(limited)
}

async fn consume_verification_attempt(tx: &Transaction<'_>, user_id: i32) -> Result<bool> {
    let allowed = tx
        .query_opt(
            "INSERT INTO api_console_verification_attempt(user_id,bucket_start,attempts)
             VALUES($1,date_trunc('minute',NOW()),1)
             ON CONFLICT(user_id,bucket_start) DO UPDATE SET attempts=api_console_verification_attempt.attempts+1
             WHERE api_console_verification_attempt.attempts<5 RETURNING attempts",
            &[&user_id],
        )
        .await?
        .is_some();
    Ok(allowed)
}

/// All credential checks take the account lock before the session lock.
pub(crate) async fn verify_credentials(
    tx: &Transaction<'_>,
    user_id: i32,
    session_token: &str,
    purpose: Option<Purpose>,
    credential: Credential<'_>,
    encryption_key: &str,
) -> Result<Verification> {
    let account = lock_account(tx, user_id).await?;
    let session = lock_session(tx, user_id, session_token, true).await?;
    if verification_rate_limited(tx, user_id).await? {
        return Ok(Verification::Denied(rate_limited()));
    }
    let session_id = session.get("id");
    let smtp_ready = email::smtp_ready(tx).await?;
    let methods = VerificationMethods::for_session(
        &account,
        session.get("sso_session"),
        purpose,
        smtp_ready,
        false,
    );
    if let Credential::Totp(totp) = credential
        && methods.totp
    {
        return match check_active_totp(tx, user_id, &account, totp, encryption_key).await? {
            TotpCheck::Reused => Ok(Verification::Denied(totp_code_reused())),
            TotpCheck::RateLimited => Ok(Verification::Denied(rate_limited())),
            TotpCheck::Accepted => {
                if !consume_verification_attempt(tx, user_id).await? {
                    return Ok(Verification::Denied(rate_limited()));
                }
                Ok(Verification::Accepted(session_id))
            }
            TotpCheck::Rejected => {
                if !consume_verification_attempt(tx, user_id).await? {
                    return Ok(Verification::Denied(rate_limited()));
                }
                Ok(Verification::Denied(invalid_verification()))
            }
        };
    }
    if !consume_verification_attempt(tx, user_id).await? {
        return Ok(Verification::Denied(rate_limited()));
    }
    let valid = match credential {
        Credential::Password(password) if methods.password => {
            crate::identity::verify_password(password, account.get::<_, &str>("password"))
        }
        Credential::Email(code) if methods.email => {
            email::consume(
                tx,
                user_id,
                session_id,
                purpose,
                &account,
                code,
                encryption_key,
            )
            .await?
        }
        _ => false,
    };
    Ok(if valid {
        Verification::Accepted(session_id)
    } else {
        Verification::Denied(invalid_verification())
    })
}

pub(crate) async fn verify_for_purpose(
    pool: &Pool,
    user: &UserBaseI,
    session_token: &str,
    input: &VerificationInput,
    encryption_key: &str,
    audit_context: &AuditContext,
) -> Result<()> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let verification = verify_credentials(
        &tx,
        user.id,
        session_token,
        Some(input.purpose),
        Credential::from_fields(&input.password, &input.totp, &input.email)?,
        encryption_key,
    )
    .await?;
    let session_id = match verification {
        Verification::Accepted(id) => id,
        Verification::Denied(error) => {
            tx.commit().await?;
            return Err(error);
        }
    };
    tx.execute(
        &format!(
            "UPDATE session SET {}=clock_timestamp()+INTERVAL '5 minutes' WHERE id=$1",
            input.purpose.column()
        ),
        &[&session_id],
    )
    .await?;
    let mut event = AuditEvent::user(
        "user_security",
        "user.account_verification",
        "success",
        user,
    );
    event.response_status = Some(200);
    event.metadata = json!({"purpose": input.purpose.name()});
    audit::write(&tx, audit_context, &event)
        .await
        .map_err(|_| ApiError::unavailable())?;
    tx.commit().await?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TotpCheck {
    Accepted,
    Rejected,
    Reused,
    RateLimited,
}

pub(crate) fn build_totp(
    secret: &[u8],
    username: Option<&str>,
) -> std::result::Result<Totp, totp_rs::TotpError> {
    let mut builder = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret.to_vec());
    if let Some(name) = username {
        builder = builder
            .with_issuer(Some("Cyberspace Mapping"))
            .with_account_name(name);
    }
    builder.build()
}

fn matching_step(totp: &Totp, token: &str, now: u64) -> Option<i64> {
    if token.len() != usize::from(totp.digits()) || !token.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let current = now / totp.step();
    let skew = u64::from(totp.skew());
    (current.saturating_sub(skew)..=current + skew)
        .rev()
        .find(|step| {
            openssl::memcmp::eq(
                totp.generate(step * totp.step()).to_string().as_bytes(),
                token.as_bytes(),
            )
        })
        .and_then(|step| i64::try_from(step).ok())
}

/// A per-account window starts with the first attempt and survives restarts and instance changes.
async fn check_active_totp(
    tx: &Transaction<'_>,
    user_id: i32,
    account: &Row,
    token: &str,
    encryption_key: &str,
) -> Result<TotpCheck> {
    let state = tx
        .query_one(
            "WITH t AS (SELECT clock_timestamp() AS now)
             SELECT floor(EXTRACT(EPOCH FROM t.now))::BIGINT AS now_epoch,
                    (u.totp_attempt_window IS NOT NULL
                     AND u.totp_attempt_window > t.now - INTERVAL '60 seconds'
                     AND u.totp_attempt_count >= 5) AS rate_limited
             FROM users u, t WHERE u.id=$1",
            &[&user_id],
        )
        .await?;
    if state.get::<_, bool>("rate_limited") {
        return Ok(TotpCheck::RateLimited);
    }
    let Some(encrypted_secret) = account.get::<_, Option<&str>>("totp_secret") else {
        return Ok(TotpCheck::Rejected);
    };
    let totp = (|| {
        let key = openssl::base64::decode_block(encryption_key)?;
        let secret = openssl::base64::decode_block(encrypted_secret)?;
        if secret.len() < 28 {
            return Err("invalid stored TOTP secret".into());
        }
        let clear = crate::identity::decrypt_data(&secret, &key)?;
        Ok::<_, Box<dyn std::error::Error>>(build_totp(&clear, None)?)
    })()
    .map_err(|_| ApiError::unavailable())?;
    let now =
        u64::try_from(state.get::<_, i64>("now_epoch")).map_err(|_| ApiError::unavailable())?;
    let matched_step = matching_step(&totp, token, now);
    if let Some(step) = matched_step
        && account
            .get::<_, Option<i64>>("totp_last_step")
            .is_some_and(|last| step <= last)
    {
        return Ok(TotpCheck::Reused);
    }
    let reservation = tx.query_opt(
        "WITH t AS (SELECT clock_timestamp() AS now)
         UPDATE users SET
           totp_attempt_count=CASE WHEN totp_attempt_window > t.now-INTERVAL '60 seconds' THEN totp_attempt_count+1 ELSE 1 END,
           totp_attempt_window=CASE WHEN totp_attempt_window > t.now-INTERVAL '60 seconds' THEN totp_attempt_window ELSE t.now END
         FROM t WHERE id=$1 AND (totp_attempt_window IS NULL OR totp_attempt_window <= t.now-INTERVAL '60 seconds'
                                OR totp_attempt_count<5)
         RETURNING id",
        &[&user_id],
    ).await?;
    if reservation.is_none() {
        return Ok(TotpCheck::RateLimited);
    }
    let Some(step) = matched_step else {
        return Ok(TotpCheck::Rejected);
    };
    tx.execute(
        "UPDATE users SET totp_last_step=$2 WHERE id=$1",
        &[&user_id, &step],
    )
    .await?;
    Ok(TotpCheck::Accepted)
}

pub(crate) async fn verify_login_totp(
    pool: &Pool,
    user_id: i32,
    session_token: &str,
    token: &str,
    encryption_key: &str,
) -> Result<TotpCheck> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let account = lock_account(&tx, user_id).await?;
    if !account.get::<_, bool>("enable_2fa") {
        return Err(session_ineligible());
    }
    let session = lock_session(&tx, user_id, session_token, false).await?;
    let result = check_active_totp(&tx, user_id, &account, token, encryption_key).await?;
    if result == TotpCheck::Accepted {
        tx.execute(
            "UPDATE session SET totp_verify_successful=TRUE WHERE id=$1",
            &[&session.get::<_, i32>("id")],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(result)
}

pub(crate) async fn update_profile(
    pool: &Pool,
    user: &UserBaseI,
    session_token: &str,
    input: &UserBaseInfo,
    audit_context: &AuditContext,
) -> Result<()> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let account = lock_account(&tx, user.id).await?;
    let session = lock_session(&tx, user.id, session_token, true).await?;
    let current_name: &str = account.get("username");
    let current_email: Option<&str> = account.get("email");
    let username = input.username.trim();
    let email = input.email.trim();
    let name_changed = username != current_name;
    let email_changed = email != current_email.unwrap_or("").trim();
    if email_changed && account.get::<_, bool>("sso_only") {
        return Err(ApiError::bad("企业账户邮箱由身份提供方管理"));
    }
    if !(name_changed || email_changed) {
        return Ok(());
    }
    if !session
        .get::<_, Option<bool>>("profile_verified")
        .unwrap_or(false)
    {
        return Err(step_up_required());
    }
    if email_changed && email.is_empty()
        && tx.query_one(
            "SELECT EXISTS(SELECT 1 FROM oidc_identity WHERE user_id=$1 AND revoked_at IS NULL)",
            &[&user.id],
        ).await?.get::<_,bool>(0)
    {
        return Err(ApiError::bad("已绑定企业身份的账户必须保留邮箱"));
    }
    if name_changed {
        crate::handlers::admin_user::validate_username(username).map_err(ApiError::bad)?;
    }
    let email = if email_changed {
        crate::handlers::admin_user::normalize_email(Some(email)).map_err(ApiError::bad)?
    } else {
        current_email.map(str::to_owned)
    };
    let result = tx
        .execute(
            "UPDATE users SET username=$1,email=$2,update_at=NOW() WHERE id=$3",
            &[&username, &email, &user.id],
        )
        .await;
    if let Err(error) = result {
        if error.code() == Some(&SqlState::UNIQUE_VIOLATION) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "username_taken",
                "该登录名已被使用",
            ));
        }
        return Err(error.into());
    }
    let mut event = AuditEvent::user("user_security", "user.profile_update", "success", user)
        .resource("user", user.id.to_string());
    event.response_status = Some(200);
    event.changes = Some(json!({"username_changed":name_changed,"email_changed":email_changed}));
    audit::write(&tx, audit_context, &event)
        .await
        .map_err(|_| ApiError::unavailable())?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admin, config::PasswordHashConfig, identity};
    use uuid::Uuid;

    const PASSWORD: &str = "fixture-password";

    async fn database() -> (Pool, String, UserBaseI, String) {
        let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .expect("use a disposable PostgreSQL database")
            .parse()
            .unwrap();
        let schema = format!("account_security_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .max_size(8)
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
            .batch_execute(include_str!(
                "../source/database/migrate_account_security.sql"
            ))
            .await
            .unwrap();
        client
            .batch_execute(crate::sso::LOGIN_SCHEMA)
            .await
            .unwrap();
        let password_hash =
            identity::generate_hash_password(PASSWORD, PasswordHashConfig { m: 1, t: 1, p: 1 })
                .unwrap();
        let id = client.query_one(
            "INSERT INTO users(username,password,role,email) VALUES('reader',$1,3,'old@example.test') RETURNING id",
            &[&password_hash],
        ).await.unwrap().get(0);
        client.execute("INSERT INTO oidc_identity(user_id,issuer,subject) VALUES($1,'https://fixture.example.test','reader')",&[&id]).await.unwrap();
        let user = UserBaseI {
            id,
            username: "reader".into(),
            role: 3,
            email: Some("old@example.test".into()),
            limit_login: false,
            enable_2fa: false,
        };
        let key = openssl::base64::encode_block(&[17; 32]);
        drop(client);
        (pool, schema, user, key)
    }

    async fn make_session(pool: &Pool, user_id: i32, token: &str, verified: bool) {
        pool.get().await.unwrap().execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful,oidc_identity_id)
             VALUES($1,$2,$2,$3,(SELECT id FROM oidc_identity WHERE user_id=$1 LIMIT 1))",
            &[&user_id, &token, &verified],
        ).await.unwrap();
    }

    async fn cleanup(pool: Pool, schema: &str) {
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        pool.close();
    }

    fn input(purpose: Purpose, totp: &str) -> VerificationInput {
        VerificationInput {
            purpose,
            password: if totp.is_empty() {
                PASSWORD.into()
            } else {
                String::new()
            },
            totp: totp.into(),
            email: String::new(),
        }
    }

    #[actix_web::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn administrator_can_verify_and_save_profile_through_http_middleware() {
        use actix_web::{App, cookie::Cookie, test, web};

        let (pool, schema, user, key) = database().await;
        pool.get()
            .await
            .unwrap()
            .execute("UPDATE users SET role=1 WHERE id=$1", &[&user.id])
            .await
            .unwrap();
        make_session(&pool, user.id, "admin-session", true).await;
        let app = test::init_service(
            App::new()
                .app_data(web::Data::new(pool.clone()))
                .app_data(web::Data::new(crate::config::ServerConfig {
                    host: "127.0.0.1".into(),
                    hosts: Vec::new(),
                    port: 0,
                    encrypt_key: key,
                    max_body_size: crate::config::default_max_body_size(),
                }))
                .wrap(crate::middlewares::csrfmiddleware::CsrfMiddleware)
                .wrap(crate::middlewares::smiddleware::AuthMiddleware)
                .wrap(crate::api_response::ApiErrorMiddleware)
                .service(crate::handlers::user::update_user_info_h)
                .service(crate::handlers::user::verify_account_action),
        )
        .await;
        let request = |path: &str, input| {
            test::TestRequest::post()
                .uri(path)
                .cookie(Cookie::new("session", "admin-session"))
                .insert_header(("X-CSRF-Token", "admin-session"))
                .set_json(input)
                .to_request()
        };
        let update = || {
            request(
                "/api/userinfo/update",
                json!({"username": "admin.updated", "email": "new@example.test"}),
            )
        };
        let challenge = test::call_service(&app, update()).await;
        assert_eq!(challenge.status(), StatusCode::FORBIDDEN);
        let body: serde_json::Value = test::read_body_json(challenge).await;
        assert_eq!(body["code"], "step_up_required");
        assert_eq!(body["error"]["code"], "step_up_required");

        let verification = test::call_service(
            &app,
            request(
                "/api/user/security/verify",
                json!({"purpose": "profile_update", "password": PASSWORD}),
            ),
        )
        .await;
        assert_eq!(verification.status(), StatusCode::OK);
        assert_eq!(
            test::call_service(&app, update()).await.status(),
            StatusCode::OK
        );

        let row = pool
            .get()
            .await
            .unwrap()
            .query_one("SELECT username,email FROM users WHERE id=$1", &[&user.id])
            .await
            .unwrap();
        assert_eq!(row.get::<_, &str>("username"), "admin.updated");
        assert_eq!(row.get::<_, &str>("email"), "new@example.test");
        cleanup(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn profile_proof_is_session_and_purpose_bound_and_changes_are_audited() {
        let (pool, schema, user, key) = database().await;
        let audit = AuditContext::cli("account-security-test");
        make_session(&pool, user.id, "profile-session", true).await;
        make_session(&pool, user.id, "other-session", true).await;
        let update = UserBaseInfo {
            username: "reader.new".into(),
            email: "new@example.test".into(),
        };
        verify_for_purpose(
            &pool,
            &user,
            "profile-session",
            &input(Purpose::TotpBinding, ""),
            &key,
            &audit,
        )
        .await
        .unwrap();
        assert_eq!(
            update_profile(&pool, &user, "profile-session", &update, &audit)
                .await
                .unwrap_err()
                .code,
            "step_up_required"
        );
        verify_for_purpose(
            &pool,
            &user,
            "profile-session",
            &input(Purpose::ProfileUpdate, ""),
            &key,
            &audit,
        )
        .await
        .unwrap();
        assert_eq!(
            update_profile(&pool, &user, "other-session", &update, &audit)
                .await
                .unwrap_err()
                .code,
            "step_up_required"
        );
        let invalid = UserBaseInfo {
            username: "bad name".into(),
            email: update.email.clone(),
        };
        assert_eq!(
            update_profile(&pool, &user, "profile-session", &invalid, &audit)
                .await
                .unwrap_err()
                .code,
            "invalid_parameter"
        );
        update_profile(&pool, &user, "profile-session", &update, &audit)
            .await
            .unwrap();
        let client = pool.get().await.unwrap();
        let saved = client
            .query_one("SELECT username,email FROM users WHERE id=$1", &[&user.id])
            .await
            .unwrap();
        assert_eq!(saved.get::<_, &str>("username"), update.username);
        assert_eq!(saved.get::<_, &str>("email"), update.email);
        let change = client
            .query_one(
                "SELECT changes FROM audit_event WHERE action='user.profile_update'",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(
            change.get::<_, serde_json::Value>(0),
            json!({"username_changed":true,"email_changed":true})
        );
        drop(client);
        cleanup(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn totp_binding_requires_both_recent_proof_and_authorized_pending_state() {
        let (pool, schema, user, key) = database().await;
        let audit = AuditContext::cli("account-security-test");
        make_session(&pool, user.id, "binding-session", true).await;
        assert!(
            admin::bind_twofa(user.id, "binding-session", &pool, &key)
                .await
                .is_err()
        );
        let request = input(Purpose::TotpBinding, "");
        verify_for_purpose(&pool, &user, "binding-session", &request, &key, &audit)
            .await
            .unwrap();
        let binding = admin::bind_twofa(user.id, "binding-session", &pool, &key)
            .await
            .unwrap();
        let totp = Totp::from_url(binding.url).unwrap();
        let code = totp.generate_current().to_string();
        let client = pool.get().await.unwrap();
        client
            .batch_execute("UPDATE session SET pending_totp_authorized=FALSE")
            .await
            .unwrap();
        assert!(
            admin::confirm_twofa_binding(user.id, "binding-session", &code, &pool, &key)
                .await
                .unwrap()
                .rejection
                .is_some()
        );
        client.batch_execute("UPDATE session SET pending_totp_authorized=TRUE, account_binding_verified_until=NOW()-INTERVAL '1 second'").await.unwrap();
        assert!(
            admin::confirm_twofa_binding(user.id, "binding-session", &code, &pool, &key)
                .await
                .unwrap()
                .rejection
                .is_some()
        );
        verify_for_purpose(&pool, &user, "binding-session", &request, &key, &audit)
            .await
            .unwrap();
        assert!(
            admin::confirm_twofa_binding(user.id, "binding-session", &code, &pool, &key)
                .await
                .unwrap()
                .rejection
                .is_none()
        );
        let session = client
            .query_one(
                "SELECT is_enable FROM session WHERE token='binding-session'",
                &[],
            )
            .await
            .unwrap();
        assert!(!session.get::<_, bool>(0));
        drop(client);
        cleanup(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn email_code_is_single_use_and_scoped_to_session_purpose_and_address() {
        let (pool, schema, user, key) = database().await;
        let audit = AuditContext::cli("account-security-test");
        for token in ["email-session", "other-email-session"] {
            make_session(&pool, user.id, token, true).await;
        }
        let client = pool.get().await.unwrap();
        client
            .batch_execute(
                "UPDATE session SET oidc_identity_id=NULL;
                 INSERT INTO setting(item_type,key,value) VALUES
                   ('smtp','host','smtp.example.invalid'),
                   ('smtp','sender','noreply@example.invalid'),
                   ('smtp','sender_key','encrypted-fixture')
                 ON CONFLICT DO NOTHING",
            )
            .await
            .unwrap();
        client
            .execute(
                "UPDATE users SET email='original@example.invalid' WHERE id=$1",
                &[&user.id],
            )
            .await
            .unwrap();
        let code = "045881";
        let purpose = Purpose::TotpBinding;
        email::reserve_code(&pool, user.id, "email-session", Some(purpose), &key, code)
            .await
            .unwrap();
        assert_eq!(
            email::reserve_code(&pool, user.id, "email-session", Some(purpose), &key, code)
                .await
                .unwrap_err()
                .code,
            "email_verification_rate_limited"
        );
        let request = VerificationInput {
            purpose,
            password: String::new(),
            totp: String::new(),
            email: code.into(),
        };
        let other_purpose = VerificationInput {
            purpose: Purpose::ProfileUpdate,
            email: code.into(),
            password: String::new(),
            totp: String::new(),
        };
        for (token, request) in [
            ("other-email-session", &request),
            ("email-session", &other_purpose),
        ] {
            assert_eq!(
                verify_for_purpose(&pool, &user, token, request, &key, &audit)
                    .await
                    .unwrap_err()
                    .code,
                "verification_failed"
            );
        }
        client
            .execute(
                "UPDATE users SET email='changed@example.invalid' WHERE id=$1",
                &[&user.id],
            )
            .await
            .unwrap();
        assert_eq!(
            verify_for_purpose(&pool, &user, "email-session", &request, &key, &audit)
                .await
                .unwrap_err()
                .code,
            "verification_failed"
        );
        client
            .execute(
                "UPDATE users SET email='original@example.invalid' WHERE id=$1",
                &[&user.id],
            )
            .await
            .unwrap();
        verify_for_purpose(&pool, &user, "email-session", &request, &key, &audit)
            .await
            .unwrap();
        assert_eq!(
            verify_for_purpose(&pool, &user, "email-session", &request, &key, &audit)
                .await
                .unwrap_err()
                .code,
            "verification_failed"
        );
        drop(client);
        cleanup(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn available_factors_follow_the_current_login_method_and_account_type() {
        let (pool, schema, user, key) = database().await;
        let audit = AuditContext::cli("account-security-test");
        for token in ["local-session", "oidc-session"] {
            make_session(&pool, user.id, token, true).await;
        }
        let client = pool.get().await.unwrap();
        client
            .batch_execute(
                "UPDATE session SET oidc_identity_id=NULL WHERE token='local-session';
                 INSERT INTO setting(item_type,key,value) VALUES
                   ('smtp','host','smtp.example.invalid'),
                   ('smtp','sender','noreply@example.invalid'),
                   ('smtp','sender_key','encrypted-fixture')
                 ON CONFLICT DO NOTHING",
            )
            .await
            .unwrap();
        let local = verification_methods(&pool, user.id, "local-session", None)
            .await
            .unwrap();
        assert!(
            local.password
                && !local.totp
                && local.email
                && !local.sso
                && local.password_change_allowed
        );
        assert_eq!(local.default_method, Some("email"));
        let proof = input(Purpose::ProfileUpdate, "");
        verify_for_purpose(&pool, &user, "local-session", &proof, &key, &audit)
            .await
            .unwrap();
        verify_for_purpose(&pool, &user, "oidc-session", &proof, &key, &audit)
            .await
            .unwrap();
        client
            .batch_execute("UPDATE users SET enable_2fa=TRUE, totp_secret='fixture'")
            .await
            .unwrap();
        let oidc = verification_methods(&pool, user.id, "oidc-session", None)
            .await
            .unwrap();
        assert!(oidc.password && oidc.totp && oidc.email);
        assert_eq!(oidc.default_method, Some("password"));
        client
            .batch_execute("UPDATE users SET sso_only=TRUE")
            .await
            .unwrap();
        let provisioned = verification_methods(&pool, user.id, "oidc-session", None)
            .await
            .unwrap();
        assert!(
            !provisioned.password
                && provisioned.totp
                && provisioned.email
                && !provisioned.password_change_allowed
        );
        assert_eq!(provisioned.default_method, Some("totp"));
        let setup =
            verification_methods(&pool, user.id, "oidc-session", Some(Purpose::TotpBinding))
                .await
                .unwrap();
        assert!(!setup.password && !setup.totp && setup.email);
        assert_eq!(setup.default_method, Some("email"));
        assert_eq!(
            verify_for_purpose(&pool, &user, "oidc-session", &proof, &key, &audit)
                .await
                .unwrap_err()
                .code,
            "verification_failed"
        );
        let totp = input(Purpose::TotpBinding, "123456");
        assert_eq!(
            verify_for_purpose(&pool, &user, "oidc-session", &totp, &key, &audit)
                .await
                .unwrap_err()
                .code,
            "verification_failed"
        );
        drop(client);
        cleanup(pool, &schema).await;
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn concurrent_totp_requests_share_replay_state_and_attempt_budget() {
        let (pool, schema, user, key) = database().await;
        let audit = AuditContext::cli("account-security-test");
        let raw_key = openssl::base64::decode_block(&key).unwrap();
        let secret = vec![39; 20];
        let (mut encrypted, tag, ciphertext) = identity::encrypt_data(&secret, &raw_key).unwrap();
        encrypted.extend(tag);
        encrypted.extend(ciphertext);
        let client = pool.get().await.unwrap();
        client
            .execute(
                "UPDATE users SET enable_2fa=TRUE,totp_secret=$1 WHERE id=$2",
                &[&openssl::base64::encode_block(&encrypted), &user.id],
            )
            .await
            .unwrap();
        for session in ["pending-one", "pending-two", "pending-three"] {
            make_session(&pool, user.id, session, false).await;
        }
        let totp = build_totp(&secret, None).unwrap();
        let code = totp.generate_current().to_string();
        let (first, second) = tokio::join!(
            verify_login_totp(&pool, user.id, "pending-one", &code, &key),
            verify_login_totp(&pool, user.id, "pending-two", &code, &key)
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert!(matches!(
            (first, second),
            (TotpCheck::Accepted, TotpCheck::Reused) | (TotpCheck::Reused, TotpCheck::Accepted)
        ));
        let verified = client
            .query_one(
                "SELECT token FROM session WHERE user_id=$1 AND totp_verify_successful",
                &[&user.id],
            )
            .await
            .unwrap();
        assert!(
            verification_methods(&pool, user.id, verified.get(0), None)
                .await
                .unwrap()
                .totp
        );
        verify_for_purpose(
            &pool,
            &user,
            verified.get(0),
            &input(Purpose::ProfileUpdate, ""),
            &key,
            &audit,
        )
        .await
        .unwrap();
        assert_eq!(
            verify_for_purpose(
                &pool,
                &user,
                verified.get(0),
                &input(Purpose::ProfileUpdate, &code),
                &key,
                &audit
            )
            .await
            .unwrap_err()
            .code,
            "totp_code_reused"
        );
        let wrong_code = if code == "000000" { "111111" } else { "000000" };
        for _ in 0..4 {
            assert_eq!(
                verify_login_totp(&pool, user.id, "pending-three", wrong_code, &key)
                    .await
                    .unwrap(),
                TotpCheck::Rejected
            );
        }
        assert_eq!(
            verify_login_totp(&pool, user.id, "pending-three", wrong_code, &key)
                .await
                .unwrap(),
            TotpCheck::RateLimited
        );
        client
            .batch_execute("UPDATE users SET totp_attempt_window=NOW()-INTERVAL '2 minutes'")
            .await
            .unwrap();
        assert_eq!(
            verify_login_totp(&pool, user.id, "pending-three", &code, &key)
                .await
                .unwrap(),
            TotpCheck::Reused
        );
        drop(client);
        cleanup(pool, &schema).await;
    }

    #[test]
    fn matches_the_generated_step_on_either_side_of_the_current_step() {
        let totp = build_totp(&[47; 20], None).unwrap();
        let now: i64 = 9_000;
        for offset in [-1, 0, 1] {
            let time = (now + offset * 30) as u64;
            assert_eq!(
                matching_step(&totp, &totp.generate(time).to_string(), now as u64),
                Some(time as i64 / 30)
            );
        }
        assert_eq!(matching_step(&totp, "not a code", now as u64), None);
    }

    #[test]
    fn verification_methods_resolve_local_deadlock_smtp_and_sso_reauth() {
        // Local password login without 2FA and without email/SMTP falls back to password (no deadlock).
        let local_bare =
            VerificationMethods::compute(false, false, None, false, false, false, false, false);
        assert!(local_bare.password && !local_bare.totp && !local_bare.email && !local_bare.sso);
        assert_eq!(local_bare.default_method, Some("password"));

        // Local password login with email but SMTP unconfigured hides email and falls back to password.
        let local_no_smtp =
            VerificationMethods::compute(false, false, None, false, false, true, false, false);
        assert!(local_no_smtp.password && !local_no_smtp.email);
        assert_eq!(local_no_smtp.default_method, Some("password"));

        // Local password + 2FA enforces TOTP/email step-up without password downgrade.
        let local_2fa =
            VerificationMethods::compute(false, false, None, true, true, true, true, false);
        assert!(!local_2fa.password && local_2fa.totp && local_2fa.email && !local_2fa.sso);
        assert_eq!(local_2fa.default_method, Some("totp"));

        // Local password + verified email (with SMTP) without 2FA uses email without password downgrade.
        let local_email_only =
            VerificationMethods::compute(false, false, None, false, false, true, true, false);
        assert!(
            !local_email_only.password
                && !local_email_only.totp
                && local_email_only.email
                && !local_email_only.sso
        );
        assert_eq!(local_email_only.default_method, Some("email"));

        // SSO-only account without 2FA and without email uses SSO re-authentication.
        let sso_bare = VerificationMethods::compute(
            true,
            true,
            Some(Purpose::TotpBinding),
            false,
            false,
            false,
            false,
            true,
        );
        assert!(!sso_bare.password && !sso_bare.totp && !sso_bare.email && sso_bare.sso);
        assert_eq!(sso_bare.default_method, Some("sso"));

        // SSO-only account with 2FA binding TOTP suppresses TOTP and allows SSO re-auth / email.
        let sso_bind = VerificationMethods::compute(
            true,
            true,
            Some(Purpose::TotpBinding),
            true,
            true,
            true,
            false,
            true,
        );
        assert!(!sso_bind.password && !sso_bind.totp && !sso_bind.email && sso_bind.sso);
        assert_eq!(sso_bind.default_method, Some("sso"));

        // Local account logged in via SSO keeps password default and enables SSO re-auth.
        let linked_sso =
            VerificationMethods::compute(false, true, None, true, true, true, true, true);
        assert!(linked_sso.password && linked_sso.totp && linked_sso.email && linked_sso.sso);
        assert_eq!(linked_sso.default_method, Some("password"));
    }
}
