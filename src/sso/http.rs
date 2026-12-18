use actix_web::{HttpRequest, HttpResponse, web};
use deadpool_postgres::Pool;
use serde::Deserialize;

use super::{Actor, Change, Revision, Settings, history, read, save, validate};
use crate::admin::{UserBaseI, UserSession};
use crate::audit::AuditContext;
use crate::config::ServerConfig;
use crate::open_api::{ApiError, Result};
use serde_json::{Value, json};

fn response(req: &HttpRequest, result: Result<Value>) -> HttpResponse {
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
            .route("/validate", web::post().to(validate_revision)),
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
}

async fn validate_revision(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    config: web::Data<ServerConfig>,
    input: web::Json<ValidateInput>,
) -> HttpResponse {
    response(
        &req,
        if user.role == 1 {
            validate(&pool, input.revision, &config.encrypt_key).await
        } else {
            Err(ApiError::forbidden())
        },
    )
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
