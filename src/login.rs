use actix_web::HttpRequest;
use openssl::base64;
use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tracing::{error, info};
use uuid::Uuid;

use crate::admin::{
    UserBaseI, get_login_lockout_policy_from_database,
    get_session_keepalive_max_seconds_from_database, get_session_ttl_seconds_from_database,
};
use crate::clock::get_unix_epoch_ms;
use crate::config::{
    MAX_SESSION_KEEPALIVE_MAX_MINUTES, SESSION_KEEPALIVE_INCREMENT_SECONDS,
    SESSION_KEEPALIVE_WINDOW_SECONDS,
};
use crate::identity::{
    UserLoginInfo, active_temporary_lock_remaining_seconds, get_login_candidate_from_database,
    is_permanently_locked, next_login_failure_state, verify_password,
};
use crate::login_allowlist::{load_login_allowlist, login_ip_is_allowed};
use crate::logs::write::error_diagnostics;

const SESSION_EXPIRATION_INTERVAL: Duration = Duration::from_secs(60 * 60);
const SESSION_EXPIRATION_BATCH_SIZE: i64 = 5_000;

/// 定期把已过期的活动 Session 标记为软删除，保留记录供安全审计追溯。
pub async fn run_session_expiration(pool: deadpool_postgres::Pool) {
    let mut ticker = tokio::time::interval(SESSION_EXPIRATION_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        ticker.tick().await;
        match soft_delete_expired_sessions(&pool).await {
            Ok(expired) if expired > 0 => {
                info!(
                    event = "SessionExpiration",
                    expired_sessions = expired,
                    "已将过期会话标记为软删除"
                );
            }
            Ok(_) => {}
            Err(error_value) => {
                let diagnostics = error_diagnostics(error_value.as_ref());
                error!(
                    event = "SessionExpirationError",
                    operation = "expire_sessions",
                    error_kind = "database",
                    error_code = "session_expiration_failed",
                    error_message = %diagnostics.error_message,
                    error_chain = %diagnostics.error_chain,
                    root_cause = %diagnostics.root_cause,
                    error_truncated = diagnostics.error_truncated,
                    retryable = true,
                    outcome = "expired_sessions_retained",
                    batch_size = SESSION_EXPIRATION_BATCH_SIZE,
                    retry_after_ms = SESSION_EXPIRATION_INTERVAL.as_millis() as u64,
                    "标记过期会话失败"
                );
            }
        }
    }
}

async fn soft_delete_expired_sessions(
    pool: &deadpool_postgres::Pool,
) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    let client = pool.get().await?;
    let mut total = 0_u64;

    loop {
        let affected = client
            .execute(
                "WITH expired AS (\
                 SELECT id FROM session \
                 WHERE is_enable = TRUE AND deleted_at IS NULL \
                   AND create_time + ttl::BIGINT * 1000 <= \
                       (EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) * 1000)::BIGINT \
                 ORDER BY (create_time + ttl::BIGINT * 1000) ASC, id ASC \
                 LIMIT $1 FOR UPDATE SKIP LOCKED) \
                 UPDATE session AS s SET is_enable = FALSE, deleted_at = NOW(), \
                     deletion_reason = 'expired', deleted_by_user_id = NULL \
                 FROM expired WHERE s.id = expired.id;",
                &[&SESSION_EXPIRATION_BATCH_SIZE],
            )
            .await?;
        total += affected;
        if affected < SESSION_EXPIRATION_BATCH_SIZE as u64 {
            return Ok(total);
        }
    }
}

pub struct LoginToken {
    pub pool: deadpool_postgres::Pool,
}

pub struct LoginResult {
    pub session: String,
    pub csrf_token: String,
    pub enable_2fa: bool,
    pub session_ttl_seconds: i32,
    pub user_id: i32,
}

#[derive(Debug)]
pub struct LoginIpNotAllowlisted {
    pub user_id: i32,
}

impl fmt::Display for LoginIpNotAllowlisted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("登录来源 IP 不在白名单中")
    }
}

impl Error for LoginIpNotAllowlisted {}

#[derive(Debug)]
pub struct LoginInvalidCredentials;

impl fmt::Display for LoginInvalidCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("登录失败")
    }
}

impl Error for LoginInvalidCredentials {}

#[derive(Debug)]
pub struct LoginAccountLocked {
    pub user_id: i32,
    pub remaining_seconds: i64,
}

impl fmt::Display for LoginAccountLocked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("账号已被临时锁定")
    }
}

impl Error for LoginAccountLocked {}

pub(crate) struct SessionAuthentication {
    pub(crate) user: UserBaseI,
    pub(crate) csrf_token: String,
    pub(crate) access: crate::access::Access,
    pub(crate) totp_pending: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionTiming {
    pub(crate) server_time_ms: i64,
    pub(crate) expires_at_ms: i64,
    pub(crate) remaining_seconds: i32,
    pub(crate) keepalive_max_seconds: i32,
    pub(crate) keepalive_extended_seconds: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionKeepaliveOutcome {
    pub(crate) extended: bool,
    pub(crate) reason: &'static str,
    pub(crate) timing: SessionTiming,
    pub(crate) csrf_token: Option<String>,
}

pub(crate) fn evaluate_keepalive_reason(
    now_ms: i64,
    expires_at_ms: i64,
    totp_verified: bool,
    extended_seconds: i32,
    max_keepalive_seconds: i32,
) -> &'static str {
    let capped_max = max_keepalive_seconds.clamp(0, MAX_SESSION_KEEPALIVE_MAX_MINUTES * 60);
    if !totp_verified {
        return "totp_pending";
    }
    if expires_at_ms <= now_ms {
        return "session_expired";
    }
    if capped_max < SESSION_KEEPALIVE_INCREMENT_SECONDS {
        return "disabled";
    }
    if extended_seconds.saturating_add(SESSION_KEEPALIVE_INCREMENT_SECONDS) > capped_max {
        return "max_reached";
    }
    let window_ms = i64::from(SESSION_KEEPALIVE_WINDOW_SECONDS) * 1000;
    if expires_at_ms.saturating_sub(now_ms) > window_ms {
        return "not_due";
    }
    "eligible"
}

fn build_session_timing(
    now_ms: i64,
    create_time: i64,
    ttl_seconds: i32,
    extended_seconds: i32,
    keepalive_max_seconds: i32,
) -> SessionTiming {
    let expires_at_ms = create_time.saturating_add(i64::from(ttl_seconds).saturating_mul(1000));
    let remaining_ms = expires_at_ms.saturating_sub(now_ms).max(0);
    let remaining_seconds = (remaining_ms / 1000).min(i64::from(i32::MAX)) as i32;
    SessionTiming {
        server_time_ms: now_ms,
        expires_at_ms,
        remaining_seconds,
        keepalive_max_seconds,
        keepalive_extended_seconds: extended_seconds.max(0),
    }
}
pub(crate) enum SessionCheck {
    Valid(SessionAuthentication),
    Rejected(&'static str),
}

pub struct SessionInfo<'a> {
    pub(crate) session: String,
    pub(crate) create_time: i64,
    pub(crate) ttl: i32,
    username: &'a str,
}

pub(crate) fn create_session_material(
    ttl: i32,
    username: &str,
) -> Result<(SessionInfo<'_>, String), openssl::error::ErrorStack> {
    let session = SessionInfo {
        session: Uuid::new_v4().to_string(),
        create_time: get_unix_epoch_ms(),
        ttl,
        username,
    };
    let mut bytes = [0; 32];
    openssl::rand::rand_bytes(&mut bytes)?;
    Ok((session, base64::encode_block(&bytes)))
}

impl LoginToken {
    ///生成一个session 和 csrftoken 并保存
    pub async fn create_session<'a>(
        &self,
        ttl: i32,
        u_name: &'a str,
        enable_2fa: bool,
    ) -> Result<(SessionInfo<'a>, String), Box<dyn std::error::Error>> {
        let (session, csrf_token_base64) = match create_session_material(ttl, u_name) {
            Ok(material) => material,
            Err(e) => {
                error!(
                    event = "GenerateCSRFTokenError",
                    operation = "generate_csrf_token",
                    error_kind = "cryptography",
                    error_code = "csrf_random_generation_failed",
                    error_message = %e,
                    retryable = false,
                    outcome = "login_failed",
                    username = u_name,
                );
                return Err(e.into());
            }
        };
        match self.save(&session, &csrf_token_base64, enable_2fa).await {
            Ok(_o) => {
                info!(
                    event = "SuccessfulSaveSession",
                    message = "Successful Save Session "
                );
                Ok((session, csrf_token_base64))
            }
            Err(e) => {
                let diagnostics = error_diagnostics(e.as_ref());
                error!(
                    event = "SaveSessionFailed",
                    operation = "create_login_session",
                    error_kind = "database",
                    error_code = "login_session_create_failed",
                    error_message = %diagnostics.error_message,
                    error_chain = %diagnostics.error_chain,
                    root_cause = %diagnostics.root_cause,
                    error_truncated = diagnostics.error_truncated,
                    retryable = false,
                    outcome = "login_failed",
                    username = u_name,
                );
                Err(e)
            }
        }
    }

    ///将token设置为未启用状态
    pub async fn delete(&self, session: &str) -> Result<(), Box<dyn std::error::Error>> {
        let mut client = self.pool.get().await?;
        let transaction = client.transaction().await?;
        let stmt = transaction
            .prepare(
                "UPDATE session SET is_enable = FALSE, deleted_at = NOW(), \
                 deletion_reason = 'expired', deleted_by_user_id = NULL \
                 WHERE token = $1 AND is_enable = TRUE AND deleted_at IS NULL;",
            )
            .await?;
        transaction.execute(&stmt, &[&session]).await?;
        transaction.commit().await?;
        Ok(())
    }

    ///保存一个token,
    /// 返回result，当成功时为OK
    pub async fn save(
        &self,
        sessioninfo: &SessionInfo<'_>,
        csrftoken: &str,
        enable_2fa: bool,
    ) -> Result<(i32, i32), Box<dyn std::error::Error>> {
        let mut client = self.pool.get().await?;
        let transaction = client.transaction().await?;

        //查找用户的id
        let row = transaction
            .query_opt(
                "SELECT id FROM users WHERE username = $1;",
                &[&sessioninfo.username],
            )
            .await?;

        let row = match row {
            Some(o) => o,
            None => {
                info!(
                    event = "SearchUserIDError",
                    message = "未找到用户或其他错误",
                    data = ?row                           //将返回的row结构化的输出到日志中
                );
                return Err("用户不存在或其他错误".into());
            }
        };

        let userid: i32 = row.get("id");
        //插入一条session,其中包括了用户id token 有效时间，创建时间
        if let Some(r_rows) = transaction.query_opt(
            "INSERT INTO session (user_id, token, csrf_token, ttl, totp_verify_successful, create_time) VALUES ( $1, $2, $3, $4, $5, $6 ) RETURNING id, user_id;",
            &[
                &userid,
                &sessioninfo.session,
                &csrftoken,
                &sessioninfo.ttl,
                &!enable_2fa,
                &sessioninfo.create_time
            ]
        ).await? {
            transaction.commit().await?;
            Ok((r_rows.get::<_, i32>("id"), r_rows.get::<_, i32>("user_id")))
        }
        else {
            error!(
                event = "SaveSessionFailed",
                operation = "insert_login_session",
                error_kind = "data_integrity",
                error_code = "login_session_insert_returned_no_row",
                error_message = "session insert returned no row",
                retryable = false,
                outcome = "login_failed",
                user_id = userid,
            );
            Err("插入数据不正确".into())
        }
    }

    /// 一次只读查询完成 Session、TOTP 与用户状态验证，并返回请求鉴权所需数据。
    /// 已过期 Session 立即拒绝访问，由后台批处理标记为软删除。
    pub(crate) async fn check_token(
        &self,
        session: &str,
        require_totp: bool,
    ) -> Result<SessionCheck, Box<dyn std::error::Error>> {
        let now = get_unix_epoch_ms();
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT u.id, u.username, u.role, u.email, u.limit_login, u.limit_at, u.limit_time, \
                        u.enable_2fa, u.access_policy, u.access_version, \
                        u.disabled_at IS NOT NULL AS user_disabled, \
                        u.deleted_at IS NOT NULL AS user_deleted, \
                        s.csrf_token, s.is_enable, s.deleted_at IS NOT NULL AS session_deleted, \
                        s.create_time, s.ttl, s.totp_verify_successful \
                 FROM session s LEFT JOIN users u ON u.id = s.user_id \
                 WHERE s.token = $1 ORDER BY s.is_enable DESC, s.id DESC LIMIT 1;",
                &[&session],
            )
            .await?;

        let Some(row) = row else {
            return Ok(SessionCheck::Rejected("session_not_found"));
        };

        let reason = if !row.get::<_, bool>("is_enable") || row.get::<_, bool>("session_deleted") {
            Some("session_inactive")
        } else if row
            .get::<_, Option<i64>>("create_time")
            .zip(row.get::<_, Option<i32>>("ttl"))
            .and_then(|(created, ttl)| created.checked_add(i64::from(ttl) * 1000))
            .is_none_or(|expires| expires <= now)
        {
            Some("session_expired")
        } else if require_totp && !row.get::<_, bool>("totp_verify_successful") {
            Some("session_totp_pending")
        } else if row.get::<_, Option<i32>>("id").is_none() {
            Some("session_user_missing")
        } else if row.get::<_, bool>("user_disabled")
            || row.get::<_, bool>("user_deleted")
            || is_permanently_locked(
                row.get::<_, bool>("limit_login"),
                row.get::<_, Option<i64>>("limit_at"),
                row.get::<_, Option<i32>>("limit_time"),
            )
        {
            Some("session_user_inactive")
        } else if !matches!(row.get::<_, Option<i32>>("role"), Some(1..=4)) {
            Some("session_role_invalid")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Ok(SessionCheck::Rejected(reason));
        }

        Ok(SessionCheck::Valid(SessionAuthentication {
            user: UserBaseI {
                id: row.get("id"),
                username: row.get("username"),
                role: row.get("role"),
                email: row.get("email"),
                limit_login: row.get("limit_login"),
                enable_2fa: row.get("enable_2fa"),
            },
            csrf_token: row.get("csrf_token"),
            access: crate::access::Access::from_row(&row)?,
            totp_pending: !row.get::<_, bool>("totp_verify_successful"),
        }))
    }

    pub(crate) async fn session_timing(
        &self,
        session: &str,
    ) -> Result<Option<SessionTiming>, Box<dyn std::error::Error>> {
        let now_ms = get_unix_epoch_ms();
        let keepalive_max_seconds =
            get_session_keepalive_max_seconds_from_database(&self.pool).await?;
        let client = self.pool.get().await?;
        let Some(row) = client
            .query_opt(
                "SELECT create_time, ttl, keepalive_extended_seconds \
                 FROM session \
                 WHERE token = $1 AND is_enable = TRUE AND deleted_at IS NULL \
                 ORDER BY id DESC LIMIT 1;",
                &[&session],
            )
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(build_session_timing(
            now_ms,
            row.get("create_time"),
            row.get("ttl"),
            row.get("keepalive_extended_seconds"),
            keepalive_max_seconds,
        )))
    }

    /// 在临近过期窗口内原子延长会话有效期 10 分钟，受系统配置的保活上限约束（最多 360 分钟）。
    pub(crate) async fn extend_session_keepalive(
        &self,
        session: &str,
    ) -> Result<Option<SessionKeepaliveOutcome>, Box<dyn std::error::Error>> {
        let now_ms = get_unix_epoch_ms();
        let keepalive_max_seconds = get_session_keepalive_max_seconds_from_database(&self.pool)
            .await?
            .clamp(0, MAX_SESSION_KEEPALIVE_MAX_MINUTES * 60);
        let client = self.pool.get().await?;
        let window_ms = i64::from(SESSION_KEEPALIVE_WINDOW_SECONDS) * 1000;

        if keepalive_max_seconds >= SESSION_KEEPALIVE_INCREMENT_SECONDS
            && let Some(row) = client
                .query_opt(
                    "UPDATE session \
                     SET ttl = ttl + $2, \
                         keepalive_extended_seconds = keepalive_extended_seconds + $2 \
                     WHERE token = $1 \
                       AND is_enable = TRUE \
                       AND deleted_at IS NULL \
                       AND totp_verify_successful = TRUE \
                       AND (create_time + ttl::BIGINT * 1000) > $3 \
                       AND (create_time + ttl::BIGINT * 1000) <= $3 + $4 \
                       AND keepalive_extended_seconds + $2 <= $5 \
                     RETURNING create_time, ttl, keepalive_extended_seconds, csrf_token;",
                    &[
                        &session,
                        &SESSION_KEEPALIVE_INCREMENT_SECONDS,
                        &now_ms,
                        &window_ms,
                        &keepalive_max_seconds,
                    ],
                )
                .await?
        {
            let timing = build_session_timing(
                now_ms,
                row.get("create_time"),
                row.get("ttl"),
                row.get("keepalive_extended_seconds"),
                keepalive_max_seconds,
            );
            return Ok(Some(SessionKeepaliveOutcome {
                extended: true,
                reason: "extended",
                timing,
                csrf_token: Some(row.get("csrf_token")),
            }));
        }

        let Some(row) = client
            .query_opt(
                "SELECT create_time, ttl, keepalive_extended_seconds, totp_verify_successful \
                 FROM session \
                 WHERE token = $1 AND is_enable = TRUE AND deleted_at IS NULL \
                 ORDER BY id DESC LIMIT 1;",
                &[&session],
            )
            .await?
        else {
            return Ok(None);
        };
        let create_time: i64 = row.get("create_time");
        let ttl: i32 = row.get("ttl");
        let extended_seconds: i32 = row.get("keepalive_extended_seconds");
        let totp_verified: bool = row.get("totp_verify_successful");
        let timing = build_session_timing(
            now_ms,
            create_time,
            ttl,
            extended_seconds,
            keepalive_max_seconds,
        );
        let reason = evaluate_keepalive_reason(
            now_ms,
            timing.expires_at_ms,
            totp_verified,
            extended_seconds,
            keepalive_max_seconds,
        );
        if reason == "session_expired" {
            return Ok(None);
        }
        Ok(Some(SessionKeepaliveOutcome {
            extended: false,
            reason,
            timing,
            csrf_token: None,
        }))
    }
}

const DUMMY_PASSWORD_HASH: &str = "$argon2id$v=19$m=65536,t=2,p=2$nuz5oKNAIFXP1wPaVW3aQw$9piWt9X5WVTIbCnq2DQuNDbGDhW5s2UnTe9rVWtx3II";

async fn record_failed_password_attempt(
    pool: &deadpool_postgres::Pool,
    user_id: i32,
    now_ms: i64,
    max_retries: i32,
    lock_minutes: i32,
) -> Result<Option<i64>, Box<dyn std::error::Error>> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let Some(row) = tx
        .query_opt(
            "SELECT limit_login, limit_at, limit_time, \
                    COALESCE(login_error_count, 0) AS login_error_count, last_error_at \
             FROM users WHERE id = $1 AND disabled_at IS NULL AND deleted_at IS NULL FOR UPDATE;",
            &[&user_id],
        )
        .await?
    else {
        tx.commit().await?;
        return Ok(None);
    };
    let limit_login: bool = row.get("limit_login");
    let limit_at: Option<i64> = row.get("limit_at");
    let limit_time: Option<i32> = row.get("limit_time");
    if is_permanently_locked(limit_login, limit_at, limit_time) {
        tx.commit().await?;
        return Ok(None);
    }
    if let Some(remaining_seconds) =
        active_temporary_lock_remaining_seconds(limit_login, limit_at, limit_time, now_ms)
    {
        tx.commit().await?;
        return Ok(Some(remaining_seconds));
    }
    let (current_errors, last_error_at) = if limit_login {
        (0, None)
    } else {
        (
            row.get::<_, i32>("login_error_count"),
            row.get::<_, Option<i64>>("last_error_at"),
        )
    };
    let (next_errors, locked, lock_seconds) = next_login_failure_state(
        current_errors,
        last_error_at,
        now_ms,
        max_retries,
        lock_minutes,
    );
    if locked {
        tx.execute(
            "UPDATE users SET limit_login = TRUE, limit_at = $2, limit_time = $3, \
             login_error_count = $4, last_error_at = $2, update_at = NOW() WHERE id = $1;",
            &[&user_id, &now_ms, &lock_seconds, &next_errors],
        )
        .await?;
    } else {
        tx.execute(
            "UPDATE users SET limit_login = FALSE, limit_at = NULL, limit_time = NULL, \
             login_error_count = $2, last_error_at = $3, update_at = NOW() WHERE id = $1;",
            &[&user_id, &next_errors, &now_ms],
        )
        .await?;
    }
    tx.commit().await?;
    Ok(locked.then_some(i64::from(lock_seconds)))
}

async fn clear_login_failure_state(
    pool: &deadpool_postgres::Pool,
    user_id: i32,
) -> Result<(), Box<dyn std::error::Error>> {
    let client = pool.get().await?;
    client
        .execute(
            "UPDATE users SET limit_login = FALSE, limit_at = NULL, limit_time = NULL, \
             login_error_count = 0, last_error_at = NULL, update_at = NOW() \
             WHERE id = $1 AND (limit_login = TRUE OR COALESCE(login_error_count, 0) > 0 OR last_error_at IS NOT NULL);",
            &[&user_id],
        )
        .await?;
    Ok(())
}

/// 该函数用于处理用户登录，接受一个用户名和密码，如果密码校验成功则返回一个session，失败则传递错误
pub async fn user_login(
    username: &str,
    password: &str,
    source_ip: Option<IpAddr>,
    pool: &deadpool_postgres::Pool,
) -> Result<LoginResult, Box<dyn std::error::Error>> {
    let start = Instant::now();
    let now_ms = get_unix_epoch_ms();
    let (max_retries, lock_minutes) = get_login_lockout_policy_from_database(pool).await?;

    // 即使用户名不存在或已被锁定也校验密码，预防时序攻击
    let candidate = get_login_candidate_from_database(pool, username).await?;
    let permanent_lock = candidate
        .as_ref()
        .is_some_and(|c| is_permanently_locked(c.limit_login, c.limit_at, c.limit_time));
    let active_temp_lock = candidate.as_ref().and_then(|c| {
        active_temporary_lock_remaining_seconds(c.limit_login, c.limit_at, c.limit_time, now_ms)
            .map(|remaining_seconds| (c.id, remaining_seconds))
    });
    let can_verify_real_hash = candidate.is_some() && !permanent_lock && active_temp_lock.is_none();
    let pwd_hash = match (&candidate, can_verify_real_hash) {
        (Some(value), true) => value.password_hash.as_str(),
        _ => DUMMY_PASSWORD_HASH,
    };
    tracing::debug!(
        event = "LoginIdentityLoaded",
        duration_ms = start.elapsed().as_millis() as u64
    );

    let password_valid = verify_password(password, pwd_hash);
    if let Some((user_id, remaining_seconds)) = active_temp_lock {
        return Err(Box::new(LoginAccountLocked {
            user_id,
            remaining_seconds,
        }));
    }
    if permanent_lock {
        return Err(Box::new(LoginInvalidCredentials));
    }
    let Some(candidate) = candidate else {
        return Err(Box::new(LoginInvalidCredentials));
    };

    if password_valid {
        let user_id = candidate.id;
        let user_login_info: UserLoginInfo = candidate.info;
        let allowlist = load_login_allowlist(pool, user_id).await?;
        if !login_ip_is_allowed(&allowlist, source_ip) {
            return Err(Box::new(LoginIpNotAllowlisted { user_id }));
        }
        clear_login_failure_state(pool, user_id).await?;
        let start = Instant::now();
        let enable_2fa = user_login_info.twofa.map(|_| true).unwrap_or(false);

        let session_ttl_seconds = get_session_ttl_seconds_from_database(pool).await?;
        let login_token = LoginToken { pool: pool.clone() };
        let (session, csrf_token) = login_token
            .create_session(session_ttl_seconds, username, enable_2fa)
            .await?;
        tracing::debug!(
            event = "LoginSessionCreated",
            duration_ms = start.elapsed().as_millis() as u64
        );

        Ok(LoginResult {
            session: session.session,
            csrf_token,
            enable_2fa,
            session_ttl_seconds,
            user_id,
        })
    } else {
        if let Some(remaining_seconds) =
            record_failed_password_attempt(pool, candidate.id, now_ms, max_retries, lock_minutes)
                .await?
        {
            return Err(Box::new(LoginAccountLocked {
                user_id: candidate.id,
                remaining_seconds,
            }));
        }
        Err(Box::new(LoginInvalidCredentials))
    }
}

/// 该函数用于从 req 中获取 session
///
/// **需要注意生命周期，返回一个 Option<&str> ，其生命周期于传入的 cookie_n 一致**
///
/// 我认为该函数不需要做日志，日志就交给调用者了
pub fn get_session_from_req(req: &HttpRequest, cookie_n: &str) -> Option<String> {
    req.cookie(cookie_n)
        .map(|cookie| cookie.value().to_string())
}

#[cfg(test)]
mod tests {
    use super::evaluate_keepalive_reason;

    #[test]
    fn keepalive_reason_enforces_window_increment_and_cap() {
        let now = 1_700_000_000_000_i64;
        // Disabled (max = 0)
        assert_eq!(
            evaluate_keepalive_reason(now, now + 60_000, true, 0, 0),
            "disabled"
        );
        // Too early (> 120s remaining)
        assert_eq!(
            evaluate_keepalive_reason(now, now + 180_000, true, 0, 3600),
            "not_due"
        );
        // Inside final 120s window and below cap
        assert_eq!(
            evaluate_keepalive_reason(now, now + 120_000, true, 0, 3600),
            "eligible"
        );
        assert_eq!(
            evaluate_keepalive_reason(now, now + 60_000, true, 3000, 3600),
            "eligible"
        );
        // Cap reached (already extended 3600s of 3600s)
        assert_eq!(
            evaluate_keepalive_reason(now, now + 60_000, true, 3600, 3600),
            "max_reached"
        );
        // Hard cap 360 minutes (21600s) enforced even if input exceeds it
        assert_eq!(
            evaluate_keepalive_reason(now, now + 60_000, true, 21_600, 30_000),
            "max_reached"
        );
        // TOTP pending cannot extend
        assert_eq!(
            evaluate_keepalive_reason(now, now + 60_000, false, 0, 3600),
            "totp_pending"
        );
        // Already expired
        assert_eq!(
            evaluate_keepalive_reason(now, now, true, 0, 3600),
            "session_expired"
        );
    }
}
