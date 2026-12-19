use actix_web::{
    HttpRequest, HttpResponse,
    http::{Method, header},
    web,
};
use deadpool_postgres::{Pool, Transaction};
use serde::Deserialize;
use serde_json::json;

use super::provider::{
    Identity, Provider,
    logout::{LogoutClaims, invalid},
};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::open_api::Result;

pub(crate) const PATH: &str = "/api/auth/oidc/backchannel-logout";

pub(crate) fn is_request(method: &Method, path: &str) -> bool {
    *method == Method::POST && path == PATH
}

pub(super) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource(PATH)
            .app_data(web::FormConfig::default().limit(20 * 1024))
            .route(web::post().to(revoke)),
    );
}

#[derive(Deserialize)]
struct LogoutRequest {
    logout_token: String,
}

async fn revoke(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    form: web::Form<LogoutRequest>,
) -> HttpResponse {
    let result = async {
        let claims = provider.logout_token(&form.logout_token).await?;
        apply(&pool, &claims, &AuditContext::from_request(&req)).await
    }
    .await;
    match result {
        Ok(_) => HttpResponse::Ok()
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .finish(),
        Err(error) => {
            crate::request_log::set_reason(&req, error.code);
            HttpResponse::build(error.status)
                .insert_header((header::CACHE_CONTROL, "no-store"))
                .finish()
        }
    }
}

// The lock serializes a login callback with logout notifications from the same issuer.
async fn lock_issuer(tx: &Transaction<'_>, issuer: &str) -> Result<()> {
    tx.query_one(
        "SELECT pg_advisory_xact_lock(hashtextextended($1, 1371952461))",
        &[&issuer],
    )
    .await?;
    Ok(())
}

pub(super) async fn check_login(
    tx: &Transaction<'_>,
    issuer: &str,
    client_id: &str,
    identity: &Identity,
) -> Result<()> {
    lock_issuer(tx, issuer).await?;
    let closed: bool = tx
        .query_one(
            "SELECT EXISTS (
            SELECT 1 FROM oidc_logout_event
             WHERE issuer=$1 AND issued_at >= $2 AND $3=ANY(audiences) AND expires_at>NOW()
               AND ((sid IS NOT NULL AND sid=$4 AND (subject IS NULL OR subject=$5))
                    OR (sid IS NULL AND subject=$5))
        )",
            &[
                &issuer,
                &identity.issued_at,
                &client_id,
                &identity.sid,
                &identity.subject,
            ],
        )
        .await?
        .get(0);
    if closed {
        return Err(invalid());
    }
    Ok(())
}

pub(super) async fn apply(
    pool: &Pool,
    claims: &LogoutClaims,
    context: &AuditContext,
) -> Result<u64> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let LogoutClaims {
        issuer,
        audiences,
        issued_at,
        jwt_id,
        sid,
        subject,
    } = claims;
    let known_client: bool = tx
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM runtime_configuration_revision
         WHERE namespace='sso' AND document->'document'->>'issuer'=$1
           AND document->'document'->>'client_id'=ANY($2))",
            &[issuer, audiences],
        )
        .await?
        .get(0);
    if !known_client {
        return Err(invalid());
    }
    lock_issuer(&tx, issuer).await?;
    let fresh = tx
        .execute(
            "INSERT INTO oidc_logout_event(issuer,jwt_id,audiences,issued_at,sid,subject)
         VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(issuer,jwt_id) DO NOTHING",
            &[issuer, jwt_id, audiences, issued_at, sid, subject],
        )
        .await?;
    if fresh == 0 {
        return Ok(0);
    }
    let count = tx.execute(
        "UPDATE session s SET is_enable=FALSE,deleted_at=NOW(),deletion_reason='oidc_backchannel_logout'
         FROM oidc_identity i WHERE s.oidc_identity_id=i.id AND i.issuer=$1
           AND s.is_enable AND s.deleted_at IS NULL AND s.oidc_client_id=ANY($2)
           AND ($3::TEXT IS NULL OR s.oidc_sid=$3) AND ($4::TEXT IS NULL OR i.subject=$4)",
        &[issuer,audiences,sid,subject],
    ).await?;
    if count > 0 {
        let mut event =
            AuditEvent::system("authentication", "auth.oidc_backchannel_logout", "success");
        event.metadata = json!({"revoked_sessions":count,"target":if sid.is_some() {"session"} else {"subject"}});
        audit::write(&tx, context, &event).await?;
    }
    tx.commit().await?;
    Ok(count)
}
