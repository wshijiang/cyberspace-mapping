use deadpool_postgres::Transaction;

use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::Result;

// Callers hold the configuration and user locks so SCIM and OIDC updates
// serialize the mailbox collision check and the write.
pub(super) async fn refresh(
    tx: &Transaction<'_>,
    context: &AuditContext,
    user_id: i32,
    email: &str,
    issued_at: i64,
) -> Result<()> {
    let changed = tx
        .query_opt(
            "WITH previous AS (
                SELECT email FROM users WHERE id=$1 AND sso_only
                    AND (oidc_email_issued_at IS NULL OR oidc_email_issued_at<$3)
             )
             UPDATE users u
             SET email=CASE WHEN EXISTS (
                     SELECT 1 FROM users other WHERE other.id<>$1 AND lower(other.email)=lower($2)
                 ) THEN u.email ELSE $2 END,
                 oidc_email_issued_at=$3
             FROM previous WHERE u.id=$1
             RETURNING u.email IS DISTINCT FROM previous.email",
            &[&user_id, &email, &issued_at],
        )
        .await?
        .is_some_and(|row| row.get(0));
    if changed {
        tx.execute(
            "UPDATE account_email_verification SET digest=NULL WHERE user_id=$1 AND digest IS NOT NULL",
            &[&user_id],
        )
        .await?;
        let mut event = AuditEvent::anonymous("user_security", "user.profile_update", "success")
            .resource("user", user_id.to_string());
        event.actor_type = "user".into();
        event.actor_id = Some(user_id.to_string());
        event.changes = Some(serde_json::json!({"email_changed":true}));
        event.metadata = serde_json::json!({"source":"oidc"});
        audit::write(tx, context, &event).await?;
    }
    Ok(())
}

pub(crate) async fn refresh_pending_login_email(
    tx: &Transaction<'_>,
    context: &AuditContext,
    user_id: i32,
    token: &str,
) -> Result<()> {
    let pending: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM session WHERE user_id=$1 AND token=$2
                 AND oidc_pending_email IS NOT NULL AND is_enable AND deleted_at IS NULL
                 AND totp_verify_successful)",
            &[&user_id, &token],
        )
        .await?
        .get(0);
    if !pending {
        return Ok(());
    }
    super::lifecycle::config_lock(tx).await?;
    tx.query_opt("SELECT id FROM users WHERE id=$1 FOR UPDATE", &[&user_id])
        .await?;
    let Some(session) = tx
        .query_opt(
            "SELECT s.id, s.oidc_pending_email, s.oidc_pending_email_issued_at
             FROM session s JOIN oidc_identity i ON s.oidc_identity_id=i.id AND i.user_id=s.user_id
             WHERE s.user_id=$1 AND s.token=$2 AND s.oidc_pending_email IS NOT NULL
               AND s.is_enable AND s.deleted_at IS NULL AND s.totp_verify_successful
               AND s.create_time+s.ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000
               AND i.revoked_at IS NULL FOR UPDATE OF s",
            &[&user_id, &token],
        )
        .await?
    else {
        return Ok(());
    };
    let session_id: i32 = session.get("id");
    let email: &str = session.get("oidc_pending_email");
    let issued_at: Option<i64> = session.get("oidc_pending_email_issued_at");
    if let Some(issued_at) = issued_at {
        refresh(tx, context, user_id, email, issued_at).await?;
    }
    tx.execute(
        "UPDATE session SET oidc_pending_email=NULL, oidc_pending_email_issued_at=NULL WHERE id=$1",
        &[&session_id],
    )
    .await?;
    Ok(())
}
