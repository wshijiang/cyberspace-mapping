use actix_web::http::StatusCode;
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde_json::{Value, json};
use uuid::Uuid;

use super::provider::Provider;
use super::{
    Actor, Draft, NAMESPACE, Revision, Settings, audit, decode, encryption_key, optional_text,
};
use crate::audit::{AuditContext, AuditEvent};
use crate::open_api::{ApiError, Result};
use crate::runtime_config::persist_in_transaction;

pub(super) const TRIAL: &str = "trial";
pub(super) const BIND: &str = "bind";

pub(super) struct Candidate {
    pub revision: i64,
    pub settings: Settings,
    pub secret_version: i64,
}

pub(super) struct Active {
    pub candidate: Candidate,
    pub generation: i64,
}

pub(super) async fn active(client: &(impl GenericClient + Sync)) -> Result<Option<Active>> {
    let row = client
        .query_opt(
            "SELECT a.active_revision,a.generation,r.document FROM sso_activation a
         JOIN runtime_configuration_revision r ON r.namespace='sso' AND r.revision=a.active_revision
         WHERE a.singleton",
            &[],
        )
        .await?;
    row.map(|row| {
        Ok(Active {
            candidate: complete(row.get("active_revision"), decode(row.get("document"))?)?,
            generation: row.get("generation"),
        })
    })
    .transpose()
}

pub(super) async fn candidate(
    client: &(impl GenericClient + Sync),
    revision: i64,
) -> Result<Candidate> {
    let row = client.query_opt(
        "SELECT document FROM runtime_configuration_revision WHERE namespace='sso' AND revision=$1",
        &[&revision],
    ).await?.ok_or_else(ApiError::missing)?;
    complete(revision, decode(row.get("document"))?)
}

fn complete(revision: i64, draft: Draft) -> Result<Candidate> {
    Ok(Candidate {
        revision,
        settings: draft
            .document
            .ok_or_else(|| ApiError::bad("请先保存 SSO 草稿"))?,
        secret_version: draft
            .secret_version
            .ok_or_else(|| ApiError::bad("请先配置客户端密钥"))?,
    })
}

pub(super) async fn secret(
    client: &(impl GenericClient + Sync),
    version: i64,
    key: &str,
) -> Result<String> {
    let row = client
        .query_opt(
            "SELECT ciphertext FROM sso_client_secret WHERE version=$1",
            &[&version],
        )
        .await?
        .ok_or_else(|| ApiError::bad("此修订的客户端密钥不可用"))?;
    let ciphertext: Vec<u8> = row.get(0);
    if !(29..=28 + super::SECRET_LIMIT).contains(&ciphertext.len()) {
        return Err(ApiError::unavailable());
    }
    let plain = crate::identity::decrypt_data(&ciphertext, &encryption_key(key)?)
        .map_err(|_| ApiError::unavailable())?;
    String::from_utf8(plain).map_err(|_| ApiError::unavailable())
}

/// Acquire the SSO configuration lock before locking users or sessions in the same transaction.
pub(super) async fn config_lock(tx: &Transaction<'_>) -> Result<(i64, Value)> {
    let row = tx
        .query_one(
            "SELECT revision, document FROM runtime_configuration WHERE namespace='sso' FOR UPDATE",
            &[],
        )
        .await?;
    Ok((row.get(0), row.get(1)))
}

pub(super) async fn actor(
    tx: &Transaction<'_>,
    actor: Actor<'_>,
    action: &str,
) -> Result<(Option<i32>, AuditEvent)> {
    match actor {
        Actor::Cli => Ok((None, AuditEvent::system("configuration", action, "success"))),
        Actor::Admin(user, session) => {
            crate::account_security::require_sso_admin(tx, user.id, &session.session).await?;
            Ok((
                Some(user.id),
                AuditEvent::user("configuration", action, "success", user),
            ))
        }
    }
}

pub(super) enum Activation {
    Enable(i64),
    Rollback(i64),
    Disable,
}

pub(super) async fn change_activation(
    pool: &Pool,
    provider: &Provider,
    key: &str,
    revision: Revision,
    operation: Activation,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if revision.expected_revision < 1 || !optional_text(&revision.change_reason, 500) {
        return Err(ApiError::bad(
            "请提供有效的草稿修订号，变更原因最多 500 字节",
        ));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let event_name = match operation {
        Activation::Enable(_) => "config.sso.activate",
        Activation::Rollback(_) => "config.sso.rollback",
        Activation::Disable => "config.sso.disable",
    };
    let (current, document) = config_lock(&tx).await?;
    let (user_id, mut event) = actor(&tx, caller, event_name).await?;
    if current != revision.expected_revision {
        return Err(super::conflict());
    }
    let previous = active(&tx).await?;
    let next = match operation {
        Activation::Enable(target) | Activation::Rollback(target) => {
            if matches!(operation, Activation::Enable(_)) && target != current {
                return Err(super::conflict());
            }
            let settings = candidate(&tx, target).await?;
            provider.check(&settings.settings)?;
            secret(&tx, settings.secret_version, key).await?;
            let tested: bool = tx.query_one(
                "SELECT EXISTS (SELECT 1 FROM oidc_invitation i
                 JOIN oidc_identity b ON b.id=i.trial_identity_id AND b.revoked_at IS NULL
                 JOIN users u ON u.id=b.user_id AND u.disabled_at IS NULL
                      AND u.deleted_at IS NULL AND NOT u.limit_login AND u.role BETWEEN 1 AND 4
                 WHERE i.purpose='trial' AND i.revision=$1 AND i.secret_version=$2 AND i.completed_at IS NOT NULL)",
                &[&target, &settings.secret_version],
            ).await?.get(0);
            if !tested {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "oidc_trial_required",
                    "请先绑定试点账户，并用已绑定的企业身份完成试登",
                ));
            }
            let recovery: bool = tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM users WHERE role=1 AND NOT sso_only AND NOT limit_login AND disabled_at IS NULL
                 AND deleted_at IS NULL AND enable_2fa AND password IS NOT NULL AND password<>''
                 AND totp_secret IS NOT NULL AND totp_secret<>'')",
                &[],
            ).await?.get(0);
            if !recovery {
                return Err(ApiError::bad("至少保留一个已启用双因素验证的本地管理员"));
            }
            Some(settings)
        }
        Activation::Disable => None,
    };
    let new_revision = persist_in_transaction(
        &tx,
        NAMESPACE,
        current,
        &document,
        &revision.change_reason,
        user_id,
    )
    .await
    .map_err(|_| ApiError::unavailable())?;
    let active_revision = next.as_ref().map(|value| value.revision);
    tx.execute(
        "UPDATE sso_activation SET active_revision=$1, generation=generation+1 WHERE singleton",
        &[&active_revision],
    )
    .await?;
    if let (Some(previous), Some(next)) = (&previous, &next)
        && (previous.candidate.settings.issuer != next.settings.issuer
            || previous.candidate.settings.client_id != next.settings.client_id
            || previous.candidate.settings.redirect_uri != next.settings.redirect_uri
            || previous.candidate.settings.web_origin != next.settings.web_origin)
    {
        revoke_sessions(&tx, &previous.candidate.settings.issuer, None).await?;
    }
    event.metadata = json!({"revision": new_revision, "active_revision": active_revision, "change_reason": revision.change_reason});
    audit::write(&tx, context, &event.resource("configuration", NAMESPACE)).await?;
    tx.commit().await?;
    drop(client);
    super::read(pool).await
}

pub(super) async fn revoke_sessions(
    tx: &Transaction<'_>,
    issuer: &str,
    user: Option<i32>,
) -> Result<u64> {
    Ok(tx
        .execute(
            "UPDATE session s SET is_enable=FALSE,deleted_at=NOW() FROM oidc_identity i
         WHERE s.oidc_identity_id=i.id AND i.issuer=$1 AND ($2::INT IS NULL OR i.user_id=$2)
           AND s.is_enable AND s.deleted_at IS NULL",
            &[&issuer, &user],
        )
        .await?)
}

pub(super) async fn invitation(
    pool: &Pool,
    trusted: &Provider,
    user_id: i32,
    revision: i64,
    purpose: &str,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let action = if purpose == TRIAL {
        "config.sso.trial_start"
    } else {
        "config.sso.invite"
    };
    config_lock(&tx).await?;
    let (_, mut event) = actor(&tx, caller, action).await?;
    let row = tx.query_opt("SELECT id FROM users WHERE id=$1 AND role BETWEEN 1 AND 4 AND NOT limit_login AND deleted_at IS NULL AND disabled_at IS NULL", &[&user_id]).await?;
    if row.is_none() {
        return Err(ApiError::missing());
    }
    let candidate = candidate(&tx, revision).await?;
    trusted.check(&candidate.settings)?;
    if purpose == TRIAL
        && bound_identity(&tx, user_id, &candidate.settings.issuer)
            .await?
            .is_none()
    {
        return Err(pilot_binding_required());
    }
    let id = create_local_invitation(&tx, &candidate, user_id, purpose, false).await?;
    event.metadata = json!({"revision":revision,"user_id":user_id});
    audit::write(&tx, context, &event.resource("user", user_id.to_string())).await?;
    tx.commit().await?;
    Ok(
        json!({"id":id,"link":format!("{}/user/security?oidc_invitation={id}",candidate.settings.web_origin),"expires_in":900}),
    )
}

pub(super) fn pilot_binding_required() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "oidc_pilot_binding_required",
        "请先绑定试点企业身份",
    )
}

pub(super) async fn create_local_invitation(
    tx: &Transaction<'_>,
    candidate: &Candidate,
    user_id: i32,
    purpose: &str,
    started: bool,
) -> Result<Uuid> {
    let id = Uuid::new_v4();
    tx.execute(
        "DELETE FROM oidc_login_transaction WHERE invitation_id IN
         (SELECT id FROM oidc_invitation WHERE user_id=$1 AND purpose=$2 AND revision=$3
           AND active_generation IS NULL AND completed_at IS NULL)",
        &[&user_id, &purpose, &candidate.revision],
    )
    .await?;
    tx.execute(
        "DELETE FROM oidc_invitation WHERE user_id=$1 AND purpose=$2 AND revision=$3
           AND active_generation IS NULL AND completed_at IS NULL",
        &[&user_id, &purpose, &candidate.revision],
    )
    .await?;
    tx.execute(
        "INSERT INTO oidc_invitation(id,purpose,user_id,revision,secret_version,started_at)
         VALUES($1,$2,$3,$4,$5,CASE WHEN $6 THEN NOW() END)",
        &[
            &id,
            &purpose,
            &user_id,
            &candidate.revision,
            &candidate.secret_version,
            &started,
        ],
    )
    .await?;
    Ok(id)
}

pub(super) async fn trial_status(pool: &Pool, id: Uuid) -> Result<Value> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT revision, started_at IS NOT NULL, completed_at IS NOT NULL, expires_at<=NOW(),
                    trial_identity_id IS NOT NULL
         FROM oidc_invitation WHERE id=$1 AND purpose='trial'",
            &[&id],
        )
        .await?
        .ok_or_else(ApiError::missing)?;
    let state = if row.get::<_, bool>(2) {
        if row.get::<_, bool>(4) {
            "passed"
        } else {
            "invalidated"
        }
    } else if row.get::<_, bool>(3) {
        "expired"
    } else if row.get::<_, bool>(1) {
        "started"
    } else {
        "pending"
    };
    Ok(json!({"id":id,"revision":row.get::<_,i64>(0),"status":state}))
}

pub(super) async fn identity_status(pool: &Pool, user_id: i32) -> Result<Value> {
    let client = pool.get().await?;
    let rows = client.query(
        "SELECT issuer, created_at FROM oidc_identity WHERE user_id=$1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 10", &[&user_id],
    ).await?;
    Ok(json!({"bindings":rows.into_iter().map(|row| json!({
        "issuer":row.get::<_,String>(0), "bound_at":row.get::<_,chrono::DateTime<chrono::Utc>>(1)
    })).collect::<Vec<_>>() }))
}

pub(super) async fn bound_identity(
    client: &(impl GenericClient + Sync),
    user_id: i32,
    issuer: &str,
) -> Result<Option<i64>> {
    Ok(client
        .query_opt(
            "SELECT id FROM oidc_identity WHERE user_id=$1 AND issuer=$2 AND revoked_at IS NULL",
            &[&user_id, &issuer],
        )
        .await?
        .map(|row| row.get(0)))
}

pub(super) async fn unbind(
    pool: &Pool,
    user_id: i32,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    config_lock(&tx).await?;
    let (_, mut event) = actor(&tx, caller, "config.sso.unbind").await?;
    tx.query_opt(
        "SELECT id FROM users WHERE id=$1 AND role BETWEEN 1 AND 4 FOR UPDATE",
        &[&user_id],
    )
    .await?
    .ok_or_else(ApiError::missing)?;
    tx.execute(
        "UPDATE oidc_invitation SET expires_at=NOW() WHERE user_id=$1 AND purpose='bind' AND completed_at IS NULL",
        &[&user_id],
    ).await?;
    let bindings = tx
        .execute(
            "UPDATE oidc_identity SET revoked_at=NOW() WHERE user_id=$1 AND revoked_at IS NULL",
            &[&user_id],
        )
        .await?;
    tx.execute(
        "UPDATE oidc_invitation t SET trial_identity_id=NULL FROM oidc_identity i
         WHERE t.trial_identity_id=i.id AND i.user_id=$1",
        &[&user_id],
    )
    .await?;
    let revoked = tx
        .execute(
            "UPDATE session s SET is_enable=FALSE,deleted_at=NOW() FROM oidc_identity i
         WHERE i.user_id=$1 AND s.oidc_identity_id=i.id AND s.is_enable AND s.deleted_at IS NULL",
            &[&user_id],
        )
        .await?;
    event.metadata = json!({"bindings":bindings,"revoked_sessions":revoked});
    audit::write(&tx, context, &event.resource("user", user_id.to_string())).await?;
    tx.commit().await?;
    Ok(json!({"revoked_sessions":revoked}))
}

pub(super) async fn retire_secret(
    pool: &Pool,
    version: i64,
    edit: Revision,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if !optional_text(&edit.change_reason, 500) {
        return Err(ApiError::bad("变更原因最多 500 字节"));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let (revision, document) = config_lock(&tx).await?;
    let (id, mut event) = actor(&tx, caller, "config.sso.secret_retire").await?;
    if revision != edit.expected_revision {
        return Err(super::conflict());
    }
    let draft = decode(document.clone())?;
    if draft.secret_version == Some(version)
        || active(&tx)
            .await?
            .is_some_and(|value| value.candidate.secret_version == version)
    {
        return Err(ApiError::bad("草稿或生效修订仍在使用此密钥"));
    }
    if tx
        .execute(
            "DELETE FROM sso_client_secret WHERE version=$1",
            &[&version],
        )
        .await?
        == 0
    {
        return Err(ApiError::missing());
    }
    let next = persist_in_transaction(&tx, NAMESPACE, revision, &document, &edit.change_reason, id)
        .await
        .map_err(|_| ApiError::unavailable())?;
    event.metadata =
        json!({"revision":next,"secret_version":version,"change_reason":edit.change_reason});
    audit::write(&tx, context, &event.resource("configuration", NAMESPACE)).await?;
    tx.commit().await?;
    drop(client);
    super::read(pool).await
}

pub(super) async fn revoke_issuer(
    pool: &Pool,
    issuer: &str,
    reason: &str,
    caller: Actor<'_>,
    context: &AuditContext,
) -> Result<Value> {
    if super::https_url(issuer).is_none() || !optional_text(reason, 500) {
        return Err(ApiError::bad(
            "请填写有效的签发者地址，变更原因最多 500 字节",
        ));
    }
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    config_lock(&tx).await?;
    let (_, mut event) = actor(&tx, caller, "config.sso.sessions_revoke").await?;
    if active(&tx)
        .await?
        .is_some_and(|value| value.candidate.settings.issuer == issuer)
    {
        tx.execute(
            "UPDATE sso_activation SET generation=generation+1 WHERE singleton",
            &[],
        )
        .await?;
    }
    let revoked = revoke_sessions(&tx, issuer, None).await?;
    event.metadata = json!({"revoked_sessions":revoked,"change_reason":reason});
    audit::write(&tx, context, &event.resource("configuration", NAMESPACE)).await?;
    tx.commit().await?;
    Ok(json!({"revoked_sessions":revoked}))
}
