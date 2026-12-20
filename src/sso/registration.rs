use actix_web::http::StatusCode;
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde_json::{Value, json};
use uuid::Uuid;

use super::provider::Identity;
use super::provider::Provider;
use super::{Actor, lifecycle, valid_text};
use crate::access::{Policy, READ_ONLY};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::{ApiError, Result};

pub(super) struct Account {
    pub id: i32,
    pub identity_id: i64,
    pub username: String,
    pub totp: bool,
    pub sso_only: bool,
}

pub(super) async fn linked_account(
    tx: &Transaction<'_>,
    issuer: &str,
    subject: &str,
) -> Result<Option<Account>> {
    let row = tx.query_opt(
        "SELECT u.id,u.username,u.sso_only,COALESCE(u.enable_2fa,FALSE) AS enable_2fa,i.id AS identity_id
         FROM oidc_identity i JOIN users u ON u.id=i.user_id
         WHERE i.issuer=$1 AND i.subject=$2 AND i.revoked_at IS NULL
           AND u.role BETWEEN 1 AND 4 AND NOT u.limit_login AND u.disabled_at IS NULL AND u.deleted_at IS NULL
         FOR UPDATE OF u",
        &[&issuer,&subject],
    ).await?;
    Ok(row.map(|row| Account {
        id: row.get("id"),
        identity_id: row.get("identity_id"),
        username: row.get("username"),
        totp: row.get("enable_2fa"),
        sso_only: row.get("sso_only"),
    }))
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "oidc_account_conflict",
        "企业身份无法自动创建账户，请先绑定已有账户或联系管理员",
    )
}

pub(super) fn invalid_invitation() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "oidc_invitation_invalid",
        "此注册邀请无效、已过期或与登录邮箱不匹配",
    )
}

fn invitation_mail(link: &str) -> crate::mail_template::RenderedMailTemplate {
    crate::mail_template::RenderedMailTemplate {
        subject: "Cyberspace Mapping 注册邀请".into(),
        text_body: format!(
            "您已被邀请注册 Cyberspace Mapping。\n\n请在 15 分钟内点击以下链接完成注册：\n{link}\n\n此链接只能使用一次。若非您本人预期，请忽略此邮件。"
        ),
        html_body: format!(
            "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\"><style>body{{margin:0;padding:24px;background:#f3f4f6;color:#1f2937;font-family:Arial,sans-serif}}.card{{max-width:600px;margin:0 auto;padding:32px;background:#ffffff;border-radius:12px}}.title{{margin:0 0 16px;color:#111827;font-size:24px}}.detail{{margin:8px 0;color:#4b5563}}.footer{{margin-top:24px;color:#9ca3af;font-size:12px}}</style></head><body><div class=\"card\"><h1 class=\"title\">注册邀请</h1><p>您已被邀请注册 Cyberspace Mapping。</p><p class=\"detail\">请在 15 分钟内点击下方链接完成注册：</p><p><a href=\"{link}\">{link}</a></p><p class=\"footer\">此链接只能使用一次。若非您本人预期，请忽略此邮件。</p></div></body></html>"
        ),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn invite(
    pool: &Pool,
    provider: &Provider,
    email: &str,
    expected_revision: i64,
    send_email: bool,
    encryption_key: &str,
    network_proxy: &crate::network_proxy::GlobalProxyState,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    let email = email.trim();
    if !valid_text(email, 320) || email.parse::<lettre::Address>().is_err() {
        return Err(ApiError::bad("请输入有效的受邀邮箱"));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    lifecycle::config_lock(&tx).await?;
    let (actor, mut event) =
        lifecycle::actor(&tx, caller, "config.sso.registration_invite").await?;
    let actor = actor.ok_or_else(ApiError::forbidden)?;
    let active = lifecycle::active(&tx)
        .await?
        .ok_or_else(|| ApiError::bad("请先启用 SSO"))?;
    if active.candidate.revision != expected_revision {
        return Err(super::conflict());
    }
    provider.check(&active.candidate.settings)?;
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM users WHERE lower(email)=lower($1))",
            &[&email],
        )
        .await?
        .get::<_, bool>(0)
    {
        return Err(conflict());
    }
    tx.execute(
        "UPDATE oidc_registration_invitation SET expires_at=NOW()
         WHERE generation=$1 AND lower(email)=lower($2) AND completed_at IS NULL AND expires_at>NOW()",
        &[&active.generation,&email],
    ).await?;
    let id = Uuid::new_v4();
    tx.execute(
        "INSERT INTO oidc_registration_invitation(id,email,generation,created_by) VALUES($1,$2,$3,$4)",
        &[&id,&email,&active.generation,&actor],
    ).await?;
    event.metadata = json!({"revision":active.candidate.revision});
    audit::write(
        &tx,
        context,
        &event.resource("oidc_registration_invitation", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    drop(client);
    let link = format!(
        "{}/login?oidc_registration={id}",
        active.candidate.settings.web_origin
    );
    if send_email
        && let Err(error) = crate::mail_template::send_rendered_mail(
            pool,
            encryption_key,
            &email,
            invitation_mail(&link),
            crate::admin::MailRetryPolicy::Interactive,
            network_proxy,
        )
        .await
    {
        tracing::warn!(event = "SsoRegistrationInvitationEmailFailed", error = %error);
        if let Ok(client) = pool.get().await {
            let _ = client
                .execute(
                    "UPDATE oidc_registration_invitation SET expires_at=NOW() WHERE id=$1",
                    &[&id],
                )
                .await;
        }
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "email_delivery_failed",
            "邀请邮件发送失败，请确认已配置 SMTP 邮件服务后重试",
        ));
    }
    Ok(json!({
        "link": link,
        "expires_in": 900,
        "email_sent": send_email,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitation_mail_contains_link_and_single_use_notice() {
        let link = "https://console.example.com/login?oidc_registration=fixture";
        let mail = invitation_mail(link);
        assert!(mail.subject.contains("注册邀请"));
        assert!(mail.text_body.contains(link));
        assert!(mail.text_body.contains("只能使用一次"));
        assert!(mail.html_body.contains(&format!("href=\"{link}\"")));
        assert!(mail.html_body.contains("只能使用一次"));
    }
}

pub(super) async fn check_invitation(
    client: &(impl GenericClient + Sync),
    id: Uuid,
    generation: i64,
) -> Result<()> {
    client
        .query_opt(
            "SELECT id FROM oidc_registration_invitation WHERE id=$1 AND generation=$2
         AND expires_at>NOW() AND completed_at IS NULL",
            &[&id, &generation],
        )
        .await?
        .ok_or_else(invalid_invitation)?;
    Ok(())
}

pub(super) async fn redeem(
    tx: &Transaction<'_>,
    id: Uuid,
    generation: i64,
    email: &str,
) -> Result<()> {
    tx.query_opt(
        "UPDATE oidc_registration_invitation SET completed_at=NOW()
         WHERE id=$1 AND generation=$2 AND lower(email)=lower($3) AND expires_at>NOW()
           AND completed_at IS NULL RETURNING id",
        &[&id, &generation, &email],
    )
    .await?
    .ok_or_else(invalid_invitation)?;
    Ok(())
}

/// The SSO configuration lock serializes provisioning and bindings.
pub(super) async fn provision(
    tx: &Transaction<'_>,
    issuer: &str,
    identity: &Identity,
    email: &str,
    context: &AuditContext,
) -> Result<Account> {
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM oidc_identity WHERE issuer=$1 AND subject=$2)
            OR EXISTS(SELECT 1 FROM users WHERE username=$3 OR lower(email)=lower($4))",
            &[&issuer, &identity.subject, &identity.username, &email],
        )
        .await?
        .get::<_, bool>(0)
    {
        return Err(conflict());
    }
    let policy = serde_json::to_value(Policy::for_new_user(READ_ONLY))
        .map_err(|_| ApiError::unavailable())?;
    let id: i32 = tx.query_opt(
        "INSERT INTO users(username,email,password,role,sso_only,access_policy,login_error_count,oidc_email_issued_at)
         VALUES($1,$2,'1',$3,TRUE,$4,0,$5) ON CONFLICT(username) DO NOTHING RETURNING id",
        &[&identity.username,&email,&READ_ONLY,&policy,&identity.issued_at],
    ).await?.ok_or_else(conflict)?.get(0);
    let identity_id = tx
        .query_one(
            "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES($1,$2,$3) RETURNING id",
            &[&id, &issuer, &identity.subject],
        )
        .await?
        .get(0);
    let mut event = AuditEvent::anonymous("authentication", "auth.oidc_provision", "success")
        .resource("user", id.to_string());
    event.actor_type = "user".into();
    event.actor_id = Some(id.to_string());
    event.metadata = json!({"role":READ_ONLY});
    audit::write(tx, context, &event).await?;
    Ok(Account {
        id,
        identity_id,
        username: identity.username.clone(),
        totp: false,
        sso_only: true,
    })
}
