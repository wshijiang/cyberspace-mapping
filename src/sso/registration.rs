use actix_web::http::StatusCode;
use deadpool_postgres::Transaction;
use serde_json::json;

use super::provider::Identity;
use crate::access::{Policy, READ_ONLY};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::{ApiError, Result};

pub(super) struct Account {
    pub id: i32,
    pub identity_id: i64,
    pub username: String,
    pub totp: bool,
}

pub(super) async fn linked_account(
    tx: &Transaction<'_>,
    issuer: &str,
    subject: &str,
) -> Result<Option<Account>> {
    let row = tx.query_opt(
        "SELECT u.id,u.username,COALESCE(u.enable_2fa,FALSE) AS enable_2fa,i.id AS identity_id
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
    }))
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "oidc_account_conflict",
        "企业身份无法自动创建账户，请先绑定已有账户或联系管理员",
    )
}

/// The SSO configuration lock serializes provisioning and bindings.
pub(super) async fn provision(
    tx: &Transaction<'_>,
    issuer: &str,
    identity: &Identity,
    context: &AuditContext,
) -> Result<Account> {
    if tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM oidc_identity WHERE issuer=$1 AND subject=$2)
            OR EXISTS(SELECT 1 FROM users WHERE username=$3 OR lower(email)=lower($4))",
            &[
                &issuer,
                &identity.subject,
                &identity.username,
                &identity.email,
            ],
        )
        .await?
        .get::<_, bool>(0)
    {
        return Err(conflict());
    }
    let policy = serde_json::to_value(Policy::for_new_user(READ_ONLY))
        .map_err(|_| ApiError::unavailable())?;
    let id: i32 = tx.query_opt(
        "INSERT INTO users(username,email,password,role,sso_only,access_policy,login_error_count)
         VALUES($1,$2,'1',$3,TRUE,$4,0) ON CONFLICT(username) DO NOTHING RETURNING id",
        &[&identity.username,&identity.email,&READ_ONLY,&policy],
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
    })
}
