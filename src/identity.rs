//! identity domain implementation, migrated from the library root.

use argon2::{Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version};
use deadpool_postgres::GenericClient;
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::rand;
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use password_hash::phc::PasswordHash;
use std::io;
use std::time::Instant;
use tokio_postgres::Row;
use tracing::{error, info};

use crate::admin::TotpInfo;
use crate::config::PasswordHashConfig;

pub fn generate_scanner_token(prefix: &str) -> Result<String, io::Error> {
    let mut token_buffer = [0u8; 36];
    rand::rand_bytes(&mut token_buffer).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(format!(
        "{}_{}",
        prefix,
        openssl::base64::encode_block(&token_buffer)
    ))
}

pub fn hash_scanner_token(token: &str, pepper: &str) -> Result<String, io::Error> {
    let key = PKey::hmac(pepper.as_bytes()).map_err(|e| io::Error::other(e.to_string()))?;
    let mut signer =
        Signer::new(MessageDigest::sha256(), &key).map_err(|e| io::Error::other(e.to_string()))?;
    signer
        .update(token.as_bytes())
        .map_err(|e| io::Error::other(e.to_string()))?;
    let digest = signer
        .sign_to_vec()
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(openssl::base64::encode_block(&digest))
}

pub struct UserLoginInfo {
    pub username: String,
    pub role: i32,
    pub email_address: Option<String>,
    pub twofa: Option<TotpInfo>,
    pub login_ip_allowlist: Vec<cidr::IpCidr>,
}

pub struct UserPasswordLoginCandidate {
    pub id: i32,
    pub password_hash: String,
    pub info: UserLoginInfo,
    pub limit_login: bool,
    pub limit_at: Option<i64>,
    pub limit_time: Option<i32>,
    pub login_error_count: i32,
    pub last_error_at: Option<i64>,
}

/// 判断用户是否处于永久登录锁定（例如系统账号，无临时锁定起止时间）。
pub fn is_permanently_locked(
    limit_login: bool,
    limit_at: Option<i64>,
    limit_time: Option<i32>,
) -> bool {
    limit_login && (limit_at.is_none() || limit_time.is_none_or(|seconds| seconds <= 0))
}

/// 若用户正处于密码错误触发的临时锁定期内，返回剩余锁定秒数（向上取整，至少 1 秒）。
pub fn active_temporary_lock_remaining_seconds(
    limit_login: bool,
    limit_at: Option<i64>,
    limit_time: Option<i32>,
    now_ms: i64,
) -> Option<i64> {
    if !limit_login {
        return None;
    }
    let (Some(at), Some(seconds)) = (limit_at, limit_time) else {
        return None;
    };
    if seconds <= 0 {
        return None;
    }
    let expires_at = at.saturating_add(i64::from(seconds).saturating_mul(1000));
    if expires_at > now_ms {
        let remaining_ms = expires_at.saturating_sub(now_ms);
        Some(remaining_ms.saturating_add(999) / 1000)
    } else {
        None
    }
}

/// 计算本次密码错误后的累计错误次数、是否触发锁定以及锁定时长（秒）。
pub fn next_login_failure_state(
    current_errors: i32,
    last_error_at: Option<i64>,
    now_ms: i64,
    max_retries: i32,
    lock_minutes: i32,
) -> (i32, bool, i32) {
    let max_retries = max_retries.max(1);
    let lock_minutes = lock_minutes.max(1);
    let window_ms = i64::from(lock_minutes).saturating_mul(60 * 1000);
    let stale = last_error_at.is_some_and(|at| now_ms.saturating_sub(at) >= window_ms);
    let next_errors = if stale || current_errors < 0 {
        1
    } else {
        current_errors.saturating_add(1)
    };
    let locked = next_errors >= max_retries;
    let lock_seconds = lock_minutes.saturating_mul(60);
    (next_errors, locked, lock_seconds)
}

/// 生成 Argon2id 哈希
///
/// 用于添加用户
pub fn generate_hash_password(
    password: &str,
    config: PasswordHashConfig,
) -> Result<String, password_hash::Error> {
    let params = Params::new(config.m * 1024, config.t, config.p, None)?; // 配置文件中默认 64 MiB, 2 次迭代, 2 并行
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    Ok(argon2.hash_password(password.as_bytes())?.to_string())
}

/// 查询可用于密码登录校验的用户记录（包含临时锁定与失败计数状态）。
pub async fn get_login_candidate_from_database(
    pool: &deadpool_postgres::Pool,
    username: &str,
) -> Result<Option<UserPasswordLoginCandidate>, Box<dyn std::error::Error>> {
    let client = pool.get().await?;
    let Some(row) = client
        .query_opt(
            "SELECT id, username, password, role, email, enable_2fa, totp_secret, \
                    login_ip_allowlist, limit_login, limit_at, limit_time, \
                    COALESCE(login_error_count, 0) AS login_error_count, last_error_at \
             FROM users \
             WHERE NOT sso_only AND disabled_at IS NULL AND deleted_at IS NULL \
               AND role IN (1, 2, 3, 4) AND username = $1;",
            &[&username],
        )
        .await?
    else {
        return Ok(None);
    };

    let twofa = if row.get::<_, bool>("enable_2fa") {
        Some(TotpInfo {
            username: row.get::<_, String>("username"),
            totp_secret: row.get::<_, String>("totp_secret"),
        })
    } else {
        None
    };

    Ok(Some(UserPasswordLoginCandidate {
        id: row.get("id"),
        password_hash: row.get("password"),
        info: UserLoginInfo {
            username: username.to_string(),
            role: row.get("role"),
            email_address: row.get("email"),
            login_ip_allowlist: row.get("login_ip_allowlist"),
            twofa,
        },
        limit_login: row.get("limit_login"),
        limit_at: row.get("limit_at"),
        limit_time: row.get("limit_time"),
        login_error_count: row.get("login_error_count"),
        last_error_at: row.get("last_error_at"),
    }))
}

/// 用于从数据库中获得用户的密码哈希值和在表中的 ID ，返回一个 Result<(i32, String), Error>
pub async fn get_password_and_id_from_database(
    pool: &deadpool_postgres::Pool,
    username: &str,
) -> Result<Option<(i32, String, UserLoginInfo)>, Box<dyn std::error::Error>> {
    let client = pool.get().await?;
    if let Some(row) = client.query_opt(
        "SELECT id, username, password, role, email, enable_2fa, totp_secret, login_ip_allowlist FROM users \
         WHERE limit_login = FALSE AND NOT sso_only AND disabled_at IS NULL AND deleted_at IS NULL AND username = $1",
        &[&username]
    ).await? {
        // TODO 需要改进，避免闭包获得所有权
        let get_twofa_info = |row: Row| -> Option<TotpInfo> {
            if row.get::<_, bool>("enable_2fa") {
                Some(TotpInfo {
                    username: row.get::<_, String>("username"),
                    // email_address: row.get::<_, String>("email"),
                    totp_secret: row.get::<_, String>("totp_secret")
                })
            } else {
                None
            }
        };

        let u_id = row.get::<_, i32>("id");
        let u_pwd = row.get::<_, String>("password");

        let userinfo = UserLoginInfo {
            username: username.to_string(),
            role: row.get::<_, i32>("role"),
            email_address: row.get::<_, Option<String>>("email"),
            login_ip_allowlist: row.get("login_ip_allowlist"),
            twofa: get_twofa_info(row),
        };

        Ok(Some((u_id, u_pwd, userinfo)))
    }
    else {
        Ok(None)
    }
}

/// 校验密码
pub fn verify_password(password: &str, hash: &str) -> bool {
    let start = Instant::now();

    match PasswordHash::new(hash) {
        Ok(parsed_hash) => {
            let argon2 = Argon2::default();
            let result = argon2
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok();
            tracing::debug!(
                event = "PasswordHashVerified",
                duration_ms = start.elapsed().as_millis() as u64
            );
            result
        }
        Err(e) => {
            error!(
                event = "ParsedHashError",
                operation = "parse_password_hash",
                error_kind = "credential_storage",
                error_code = "stored_password_hash_invalid",
                error_message = %e,
                retryable = false,
                outcome = "authentication_failed_closed",
            );
            tracing::debug!(
                event = "PasswordHashVerificationFailed",
                duration_ms = start.elapsed().as_millis() as u64
            );
            false
        }
    }
}

/// 该函数用于退出登录
///
/// 返回一个 Result<bool> ，返回 true 代表该 token 已被正常销毁，返回 false 代表 token 本身就是无效的。
pub async fn log_out(
    session: &str,
    pool: &deadpool_postgres::Pool,
    reason: &str,
    deleted_by_user_id: Option<i32>,
) -> Result<bool, Box<dyn std::error::Error>> {
    let c = pool.get().await?;
    if let Some(tmp_r) = c
        .query_opt(
            "UPDATE session SET is_enable = FALSE, deleted_at = NOW(), \
             deletion_reason = $2, deleted_by_user_id = $3 \
             WHERE token = $1 AND is_enable = TRUE AND deleted_at IS NULL RETURNING id;",
            &[&session, &reason, &deleted_by_user_id],
        )
        .await?
    {
        info!(
            event = "UserLogout",
            path = "fn log_out",
            message = "用户已退出登录"
        );
        let t_l = tmp_r.len();
        if t_l != 1 {
            error!(
                event = "LogoutSessionShapeError",
                operation = "disable_login_session",
                error_kind = "data_integrity",
                error_code = "logout_session_return_shape_invalid",
                error_message = "logout update returned an unexpected column count",
                retryable = false,
                outcome = "session_disabled_with_unexpected_response",
                deleted_by_user_id = ?deleted_by_user_id,
                deletion_reason = reason,
                returned_column_count = t_l,
            );
        }
        Ok(true)
    } else {
        info!(
            event = "TokenInvaild",
            path = "fn log_out",
            message = "Token 无效"
        );
        Ok(false)
    }
}

/// 该枚举定义了权限，其中系统权限最高，该级别的用户由初始化数据库时创建，且该权限的用户无法查看其他用户的数据，该权限主要用于系统自动创建的扫描任务
/// Administrator 为管理员权限，该权限可以查看所有的任务
/// 使用枚举时需要传入一个用户id
pub enum Permission {
    Administrator(i32),
    Users(i32),
}

pub fn encrypt_data(
    plaintext: &[u8],
    key: &[u8],
) -> Result<EncryptedData, openssl::error::ErrorStack> {
    // 32 字节密钥，且初始化为 1
    // let mut key = [1u8; 32];
    // rand::rand_bytes(&mut key)?;

    // 12 字节nonce ，初始化为 0
    let mut nonce = [0u8; 12];
    rand::rand_bytes(&mut nonce)?;

    let cipher = Cipher::aes_256_gcm();

    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(&nonce))?;

    // GCM 不需要 padding
    crypter.pad(false);

    let mut ciphertext = vec![0u8; plaintext.len() + cipher.block_size()];

    let count = crypter.update(plaintext, &mut ciphertext)?;

    let rest = crypter.finalize(&mut ciphertext[count..])?;

    ciphertext.truncate(count + rest);

    let mut tag = [0u8; 16];
    crypter.get_tag(&mut tag)?;

    Ok((nonce.to_vec(), tag.to_vec(), ciphertext))
}

/// 解密
///
pub fn decrypt_data(
    // value: &[u8],
    value: &[u8],
    // ciphertext: &[u8],
    key: &[u8],
    // nonce: &[u8],
    // tag: &[u8],
) -> Result<Vec<u8>, openssl::error::ErrorStack> {
    let nonce = &value[..12];
    let tag = &value[12..28];
    let ciphertext = &value[28..];

    let cipher = Cipher::aes_256_gcm();

    let mut crypter = Crypter::new(cipher, Mode::Decrypt, key, Some(nonce))?;

    crypter.pad(false);

    crypter.set_tag(tag)?;

    let mut plaintext = vec![0u8; ciphertext.len() + cipher.block_size()];

    let count = crypter.update(ciphertext, &mut plaintext)?;

    let rest = crypter.finalize(&mut plaintext[count..])?;

    plaintext.truncate(count + rest);

    Ok(plaintext)
}

type EncryptedData = (Vec<u8>, Vec<u8>, Vec<u8>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_existing_argon2id_hashes_and_preserves_configured_costs() {
        // Independent PHC fixture generated by libargon2 with a fixed test salt.
        let existing = "$argon2id$v=19$m=1024,t=2,p=1$MDEyMzQ1Njc4OWFiY2RlZg$XLbVjg29C0G5EH7fi7WxwDj6wtj7uTepNtIWIV8dEZ0";
        assert!(verify_password("fixture", existing));
        assert!(!verify_password("incorrect", existing));
        assert!(!verify_password("fixture", "invalid"));

        let generate =
            || generate_hash_password("fixture", PasswordHashConfig { m: 1, t: 2, p: 1 }).unwrap();
        let hash = generate();
        assert!(hash.starts_with("$argon2id$v=19$m=1024,t=2,p=1$"));
        assert_ne!(hash, generate());
        assert!(verify_password("fixture", &hash));
    }

    #[test]
    fn login_lockout_helpers_enforce_expiry_and_permanent_locks() {
        let now = 1_700_000_000_000_i64;
        assert!(is_permanently_locked(true, None, None));
        assert!(is_permanently_locked(true, Some(now), None));
        assert!(!is_permanently_locked(true, Some(now), Some(1800)));
        assert!(!is_permanently_locked(false, None, None));

        // Active temporary lock
        assert_eq!(
            active_temporary_lock_remaining_seconds(true, Some(now - 5_000), Some(60), now),
            Some(55)
        );
        // Expired temporary lock
        assert_eq!(
            active_temporary_lock_remaining_seconds(true, Some(now - 60_000), Some(60), now),
            None
        );
        // Permanent lock is not a temporary lock
        assert_eq!(
            active_temporary_lock_remaining_seconds(true, None, None, now),
            None
        );

        // Failure counting and window reset
        assert_eq!(
            next_login_failure_state(0, None, now, 3, 30),
            (1, false, 1800)
        );
        assert_eq!(
            next_login_failure_state(2, Some(now - 10_000), now, 3, 30),
            (3, true, 1800)
        );
        // Stale failure window resets counter back to 1
        assert_eq!(
            next_login_failure_state(2, Some(now - 31 * 60 * 1000), now, 3, 30),
            (1, false, 1800)
        );
        // Max retries = 1 locks on first failure
        assert_eq!(
            next_login_failure_state(0, None, now, 1, 15),
            (1, true, 900)
        );
    }
}
