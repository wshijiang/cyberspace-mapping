use actix_web::{HttpRequest, HttpResponse, web};
use deadpool_postgres::Pool;
use serde::Deserialize;

use super::{Actor, Change, Revision, Settings, history, read, save, validate};
use super::{
    lifecycle::{self, Activation, BIND, TRIAL},
    provider::Provider,
};
use crate::admin::{UserBaseI, UserSession};
use crate::audit::AuditContext;
use crate::config::ServerConfig;
use crate::open_api::{ApiError, Result};
use serde_json::{Value, json};

pub(super) fn response(req: &HttpRequest, result: Result<Value>) -> HttpResponse {
    match result {
        Ok(data) => crate::open_api::response(req, Ok(data)),
        Err(error) => {
            crate::request_log::set_reason(req, error.code);
            HttpResponse::build(error.status)
                .insert_header(("Cache-Control", "no-store"))
                .json(json!({"code": error.code, "message": error.message}))
        }
    }
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/api/config/sso")
            .app_data(
                web::JsonConfig::default()
                    .limit(16 * 1024)
                    .error_handler(|error, _| {
                        let status = actix_web::ResponseError::status_code(&error);
                        actix_web::error::InternalError::from_response(
                            "Invalid SSO request body",
                            HttpResponse::build(status).finish(),
                        )
                        .into()
                    }),
            )
            .route("", web::get().to(show))
            .route("", web::put().to(update))
            .route("/secret", web::put().to(set_secret))
            .route("/revisions", web::get().to(revisions))
            .route("/secret/{version}/retire", web::post().to(retire_secret))
            .route("/revoke-sessions", web::post().to(revoke_sessions))
            .route("/validate", web::post().to(validate_revision))
            .route("/test", web::post().to(trial))
            .route("/test/{id}", web::get().to(trial_status))
            .route("/pilot", web::get().to(pilot_status))
            .route("/pilot", web::post().to(super::browser::pilot_start))
            .route(
                "/registration-invitations",
                web::post().to(registration_invite),
            )
            .route("/scim", web::get().to(scim_show))
            .route("/scim", web::put().to(scim_update))
            .route("/scim/token", web::post().to(scim_rotate_token))
            .route("/scim/token", web::delete().to(scim_revoke_token))
            .route(
                "/{operation:activate|rollback|disable}",
                web::post().to(change_activation),
            ),
    );
    cfg.configure(super::scim::configure);
    cfg.service(
        web::resource("/api/admin/users/{user_id}/oidc-binding")
            .route(web::get().to(binding_status))
            .route(web::post().to(binding_invite))
            .route(web::delete().to(unbind)),
    );
}

async fn show(req: HttpRequest, pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            read(&pool).await
        } else {
            Err(ApiError::forbidden())
        },
    )
}

async fn revisions(req: HttpRequest, pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            history(&pool).await
        } else {
            Err(ApiError::forbidden())
        },
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateInput {
    revision: Option<i64>,
    #[serde(default)]
    probe: bool,
}

async fn validate_revision(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    config: web::Data<ServerConfig>,
    provider: Option<web::Data<Provider>>,
    input: web::Json<ValidateInput>,
) -> HttpResponse {
    let result = async {
        if user.role != 1 {
            return Err(ApiError::forbidden());
        }
        let mut outcome = validate(&pool, input.revision, &config.encrypt_key).await?;
        if input.probe {
            let client = pool.get().await?;
            let candidate = lifecycle::candidate(
                &client,
                outcome["revision"]
                    .as_i64()
                    .ok_or_else(ApiError::unavailable)?,
            )
            .await?;
            drop(client);
            provider
                .ok_or_else(ApiError::unavailable)?
                .metadata(&candidate.settings, false)
                .await?;
            outcome["validation"] = json!("discovery");
        }
        Ok(outcome)
    }
    .await;
    response(&req, result)
}

#[derive(Deserialize)]
struct DraftInput {
    #[serde(flatten)]
    revision: Revision,
    document: Settings,
}

async fn update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    config: web::Data<ServerConfig>,
    input: web::Json<DraftInput>,
) -> HttpResponse {
    let input = input.into_inner();
    response(
        &req,
        save(
            &pool,
            input.revision,
            Change::Settings(input.document),
            &config.encrypt_key,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct SecretInput {
    #[serde(flatten)]
    revision: Revision,
    secret: String,
}

async fn set_secret(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    config: web::Data<ServerConfig>,
    input: web::Json<SecretInput>,
) -> HttpResponse {
    let input = input.into_inner();
    response(
        &req,
        save(
            &pool,
            input.revision,
            Change::Secret(input.secret),
            &config.encrypt_key,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct TrialInput {
    revision: i64,
    user_id: Option<i32>,
}

async fn trial(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<TrialInput>,
) -> HttpResponse {
    response(
        &req,
        lifecycle::invitation(
            &pool,
            &provider,
            input.user_id.unwrap_or(user.id),
            input.revision,
            TRIAL,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn trial_status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<uuid::Uuid>,
) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            lifecycle::trial_status(&pool, *id).await
        } else {
            Err(ApiError::forbidden())
        },
    )
}

#[derive(Deserialize)]
struct PilotStatusQuery {
    revision: i64,
}

async fn pilot_status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Query<PilotStatusQuery>,
) -> HttpResponse {
    let result = async {
        if user.role != 1 {
            return Err(ApiError::forbidden());
        }
        let client = pool.get().await?;
        let candidate = lifecycle::candidate(&client, input.revision).await?;
        let bound = lifecycle::bound_identity(&client, user.id, &candidate.settings.issuer)
            .await?
            .is_some();
        Ok(json!({"bound":bound}))
    }
    .await;
    response(&req, result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationInvitationInput {
    email: String,
    active_revision: i64,
    #[serde(default)]
    send_email: bool,
}

async fn registration_invite(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    user: UserBaseI,
    session: UserSession,
    config: web::Data<ServerConfig>,
    network_proxy: web::Data<crate::network_proxy::GlobalProxyState>,
    input: web::Json<RegistrationInvitationInput>,
) -> HttpResponse {
    response(
        &req,
        super::registration::invite(
            &pool,
            &provider,
            &input.email,
            input.active_revision,
            input.send_email,
            &config.encrypt_key,
            &network_proxy,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct TransitionInput {
    #[serde(flatten)]
    edit: Revision,
    revision: Option<i64>,
}

async fn change_activation(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    user: UserBaseI,
    session: UserSession,
    operation: web::Path<String>,
    input: web::Json<TransitionInput>,
) -> HttpResponse {
    let result = async {
        let input = input.into_inner();
        let requested = match operation.as_str() {
            "activate" => {
                Activation::Enable(input.revision.ok_or_else(|| ApiError::bad("请选择修订"))?)
            }
            "rollback" => {
                Activation::Rollback(input.revision.ok_or_else(|| ApiError::bad("请选择修订"))?)
            }
            "disable" => Activation::Disable,
            _ => return Err(ApiError::missing()),
        };
        lifecycle::change_activation(
            &pool,
            &provider,
            &config.encrypt_key,
            input.edit,
            requested,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await
    }
    .await;
    response(&req, result)
}

async fn binding_status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<i32>,
) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            lifecycle::identity_status(&pool, *id).await
        } else {
            Err(ApiError::forbidden())
        },
    )
}

#[derive(Deserialize)]
struct BindingInput {
    revision: i64,
}

async fn binding_invite(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    user: UserBaseI,
    session: UserSession,
    id: web::Path<i32>,
    input: web::Json<BindingInput>,
) -> HttpResponse {
    response(
        &req,
        lifecycle::invitation(
            &pool,
            &provider,
            *id,
            input.revision,
            BIND,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn unbind(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    id: web::Path<i32>,
) -> HttpResponse {
    response(
        &req,
        lifecycle::unbind(
            &pool,
            *id,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn retire_secret(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    version: web::Path<i64>,
    edit: web::Json<Revision>,
) -> HttpResponse {
    response(
        &req,
        lifecycle::retire_secret(
            &pool,
            *version,
            edit.into_inner(),
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

#[derive(Deserialize)]
struct SessionRevocation {
    issuer: String,
    #[serde(default)]
    change_reason: String,
}

async fn revoke_sessions(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<SessionRevocation>,
) -> HttpResponse {
    response(
        &req,
        lifecycle::revoke_issuer(
            &pool,
            &input.issuer,
            &input.change_reason,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn scim_show(req: HttpRequest, pool: web::Data<Pool>, user: UserBaseI) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            super::scim::config::read(&pool).await
        } else {
            Err(ApiError::forbidden())
        },
    )
}

async fn scim_update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<super::scim::config::UpdateInput>,
) -> HttpResponse {
    response(
        &req,
        super::scim::config::update(
            &pool,
            input.into_inner(),
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn scim_rotate_token(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<super::scim::config::ReasonInput>,
) -> HttpResponse {
    response(
        &req,
        super::scim::config::rotate_token(
            &pool,
            &input.change_reason,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}

async fn scim_revoke_token(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    session: UserSession,
    input: Option<web::Json<super::scim::config::ReasonInput>>,
) -> HttpResponse {
    let reason = input
        .map(|body| body.into_inner().change_reason)
        .unwrap_or_default();
    response(
        &req,
        super::scim::config::revoke_token(
            &pool,
            &reason,
            Actor::Admin(&user, &session),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
