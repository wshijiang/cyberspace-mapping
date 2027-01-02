use actix_web::http::StatusCode;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};

use super::*;
use crate::admin::MailRetryPolicy;
use crate::mail_template::RenderedMailTemplate;
use crate::network_proxy::GlobalProxyState;

pub(super) fn address(account: &Row) -> Option<&str> {
    account
        .get::<_, Option<&str>>("email")
        .filter(|email| email.len() <= 320 && email.parse::<lettre::Address>().is_ok())
}

const SMTP_READY_SQL: &str = "SELECT (
    EXISTS (
        SELECT 1 FROM notification_channel
        WHERE provider = 'email'
          AND deleted_at IS NULL
          AND NULLIF(btrim(settings->>'smtp_host'), '') IS NOT NULL
          AND NULLIF(btrim(settings->>'smtp_sender'), '') IS NOT NULL
          AND secret_ciphertext IS NOT NULL
    )
    OR (
        EXISTS (SELECT 1 FROM setting WHERE item_type = 'smtp' AND key = 'host' AND NULLIF(btrim(value), '') IS NOT NULL)
        AND EXISTS (SELECT 1 FROM setting WHERE item_type = 'smtp' AND key = 'sender' AND NULLIF(btrim(value), '') IS NOT NULL)
        AND EXISTS (SELECT 1 FROM setting WHERE item_type = 'smtp' AND key = 'sender_key' AND NULLIF(btrim(value), '') IS NOT NULL)
    )
) AS smtp_ready";

pub(super) async fn smtp_ready(client: &impl deadpool_postgres::GenericClient) -> Result<bool> {
    Ok(client.query_one(SMTP_READY_SQL, &[]).await?.get(0))
}

fn digest(key: &str, session: i32, purpose: &str, email: &str, code: &str) -> Result<Vec<u8>> {
    let mac = || {
        let secret = openssl::base64::decode_block(key)?;
        let key = PKey::hmac(&secret)?;
        let mut signer = Signer::new(MessageDigest::sha256(), &key)?;
        signer.update(
            format!("account-email-code\0{session}\0{purpose}\0{email}\0{code}").as_bytes(),
        )?;
        signer.sign_to_vec()
    };
    mac().map_err(|_: openssl::error::ErrorStack| ApiError::unavailable())
}

pub(super) fn purpose_key(purpose: Option<Purpose>) -> &'static str {
    purpose.map_or("console", Purpose::name)
}

fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(ch),
        }
    }
    escaped
}

pub(crate) fn build_verification_code_mail(
    code: &str,
    device: &str,
    user_agent: &str,
) -> RenderedMailTemplate {
    let device_label = if device.trim().is_empty() {
        "未知设备"
    } else {
        device.trim()
    };
    let ua_label = if user_agent.trim().is_empty() {
        "未知"
    } else {
        user_agent.trim()
    };
    let escaped_device = escape_html(device_label);
    let escaped_ua = escape_html(ua_label);
    RenderedMailTemplate {
        subject: "Cyberspace Mapping 验证码".into(),
        text_body: format!(
            "你的验证码是 {code}，5 分钟内有效。\n请求设备：{device_label}\n请求头：{ua_label}\nYour verification code is {code}. It expires in 5 minutes.\nRequest device: {device_label}\nRequest User-Agent: {ua_label}"
        ),
        html_body: format!(
            "<p>你的验证码是 <strong>{code}</strong>，5 分钟内有效。</p><p>请求设备：{escaped_device}</p><p>请求头：<code>{escaped_ua}</code></p><p>Your verification code is <strong>{code}</strong>. It expires in 5 minutes.</p><p>Request device: {escaped_device}</p><p>Request User-Agent: <code>{escaped_ua}</code></p>"
        ),
    }
}

pub(crate) async fn send_code(
    pool: &Pool,
    user: &UserBaseI,
    session_token: &str,
    purpose: Option<Purpose>,
    key: &str,
    network_proxy: &GlobalProxyState,
    device: &str,
    user_agent: &str,
) -> Result<()> {
    let code = format!("{:06}", ::rand::random_range(0..1_000_000));
    let (address, fingerprint) =
        reserve_code(pool, user.id, session_token, purpose, key, &code).await?;
    let message = build_verification_code_mail(&code, device, user_agent);
    if crate::mail_template::send_rendered_mail(
        pool,
        key,
        &address,
        message,
        MailRetryPolicy::Interactive,
        network_proxy,
    )
    .await
    .is_err()
    {
        pool.get()
            .await?
            .execute(
                "UPDATE account_email_verification SET digest=NULL WHERE user_id=$1 AND digest=$2",
                &[&user.id, &fingerprint],
            )
            .await?;
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "email_delivery_failed",
            "验证码邮件发送失败，请稍后重试",
        ));
    }
    Ok(())
}

pub(super) async fn reserve_code(
    pool: &Pool,
    user_id: i32,
    session_token: &str,
    purpose: Option<Purpose>,
    key: &str,
    code: &str,
) -> Result<(String, Vec<u8>)> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let account = lock_account(&tx, user_id).await?;
    let email = address(&account).ok_or_else(|| ApiError::bad("此账户没有可用的验证邮箱"))?;
    if !smtp_ready(&tx).await? {
        return Err(ApiError::bad("系统尚未配置发件 SMTP，无法发送邮件验证码"));
    }
    let session_id: i32 = lock_session(&tx, user_id, session_token, true)
        .await?
        .get("id");
    let purpose = purpose_key(purpose);
    let fingerprint = digest(key, session_id, purpose, email, code)?;
    if tx.query_opt(
        "INSERT INTO account_email_verification(user_id,session_id,purpose,digest)
         VALUES($1,$2,$3,$4)
         ON CONFLICT(user_id) DO UPDATE SET session_id=EXCLUDED.session_id,purpose=EXCLUDED.purpose,
           digest=EXCLUDED.digest,sent_at=NOW(),
           window_started_at=CASE WHEN account_email_verification.window_started_at<=NOW()-INTERVAL '1 hour'
                                  THEN NOW() ELSE account_email_verification.window_started_at END,
           sends=CASE WHEN account_email_verification.window_started_at<=NOW()-INTERVAL '1 hour'
                      THEN 1 ELSE account_email_verification.sends+1 END
         WHERE account_email_verification.sent_at<=NOW()-INTERVAL '1 minute'
           AND (account_email_verification.sends<5 OR account_email_verification.window_started_at<=NOW()-INTERVAL '1 hour')
         RETURNING user_id",
        &[&user_id,&session_id,&purpose,&fingerprint],
    ).await?.is_none() {
        return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "email_verification_rate_limited", "请求验证码过于频繁，请稍后重试"));
    }
    tx.commit().await?;
    Ok((email.to_owned(), fingerprint))
}

pub(super) async fn consume(
    tx: &Transaction<'_>,
    user_id: i32,
    session_id: i32,
    purpose: Option<Purpose>,
    account: &Row,
    code: &str,
    key: &str,
) -> Result<bool> {
    let Some(email) = address(account) else {
        return Ok(false);
    };
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(false);
    }
    let purpose = purpose_key(purpose);
    let Some(row) = tx
        .query_opt(
            "SELECT digest FROM account_email_verification WHERE user_id=$1 AND session_id=$2
           AND purpose=$3 AND digest IS NOT NULL AND sent_at>NOW()-INTERVAL '5 minutes' FOR UPDATE",
            &[&user_id, &session_id, &purpose],
        )
        .await?
    else {
        return Ok(false);
    };
    let expected: Vec<u8> = row.get(0);
    let actual = digest(key, session_id, purpose, email, code)?;
    if expected.len() != actual.len() || !openssl::memcmp::eq(&expected, &actual) {
        return Ok(false);
    }
    tx.execute(
        "UPDATE account_email_verification SET digest=NULL WHERE user_id=$1",
        &[&user_id],
    )
    .await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::build_verification_code_mail;

    #[test]
    fn verification_code_mail_includes_escaped_device_and_user_agent_info() {
        let mail = build_verification_code_mail(
            "123456",
            "Chrome 128.0 · Windows 10/11 (<test>)",
            "Mozilla/5.0 (<script>alert(1)</script>)",
        );
        assert!(mail.text_body.contains("123456"));
        assert!(
            mail.text_body
                .contains("请求设备：Chrome 128.0 · Windows 10/11 (<test>)")
        );
        assert!(
            mail.text_body
                .contains("请求头：Mozilla/5.0 (<script>alert(1)</script>)")
        );
        assert!(
            mail.text_body
                .contains("Request device: Chrome 128.0 · Windows 10/11 (<test>)")
        );
        assert!(
            mail.text_body
                .contains("Request User-Agent: Mozilla/5.0 (<script>alert(1)</script>)")
        );
        assert!(
            mail.html_body
                .contains("请求设备：Chrome 128.0 · Windows 10/11 (&lt;test&gt;)")
        );
        assert!(
            mail.html_body.contains(
                "请求头：<code>Mozilla/5.0 (&lt;script&gt;alert(1)&lt;/script&gt;)</code>"
            )
        );
        assert!(!mail.html_body.contains("<script>"));

        let fallback = build_verification_code_mail("654321", "  ", "");
        assert!(fallback.text_body.contains("请求设备：未知设备"));
        assert!(fallback.text_body.contains("请求头：未知"));
    }
}
