//! Frontend topology, persisted configuration, and browser API policy.
use actix_web::{
    Error, HttpMessage, HttpRequest, HttpResponse,
    body::{EitherBody, MessageBody},
    dev::{ServiceRequest, ServiceResponse},
    http::{Method, header},
    middleware::Next,
    web,
};
use clap::{Args, Subcommand, ValueEnum};
use deadpool_postgres::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    admin::UserBaseI,
    audit::{AuditContext, AuditEvent, write_standalone},
    middlewares::ExpectedCsrfToken,
    runtime_config::{PersistError, Versioned, load_namespace, persist_with_actor},
};

const NAMESPACE: &str = "frontend_deployment";
pub(crate) const MANIFEST_PATH: &str = "/api/frontend-config";
pub(crate) const SESSION_PATH: &str = "/api/auth/session";
pub(crate) const CSRF_HEADER: &str = "X-CSRF-Token";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    #[default]
    Bundled,
    External,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Settings {
    mode: Mode,
    api_origin: String,
    web_origin: String,
    allowed_origins: Vec<String>,
}

impl Settings {
    pub(crate) fn bundled(&self) -> bool {
        self.mode == Mode::Bundled
    }

    fn direct(&self) -> bool {
        !self.bundled() && !self.api_origin.is_empty()
    }

    fn allows(&self, origin: &str) -> bool {
        self.direct()
            && (self.web_origin == origin || self.allowed_origins.iter().any(|item| item == origin))
    }

    fn validate(&self) -> Result<(), String> {
        if self.allowed_origins.len() > 16 {
            return Err("allowed_origins 最多允许 16 个来源".into());
        }
        for origin in &self.allowed_origins {
            validate_origin(origin)?;
        }
        for origin in [&self.api_origin, &self.web_origin] {
            if !origin.is_empty() {
                validate_origin(origin)?;
            }
        }
        if self.direct() && self.web_origin.is_empty() {
            return Err("浏览器直连模式需要 web_origin".into());
        }
        if self.direct()
            && (self.api_origin == self.web_origin
                || self.allowed_origins.contains(&self.api_origin))
        {
            return Err("浏览器直连的后端来源必须与前端来源不同".into());
        }
        if !self.bundled() && self.api_origin.is_empty() && !self.allowed_origins.is_empty() {
            return Err("只有浏览器直连模式需要 allowed_origins".into());
        }
        Ok(())
    }

    fn manifest(&self) -> serde_json::Value {
        json!({"api_origin": if self.direct() { self.api_origin.as_str() } else { "" }})
    }
}

pub(crate) fn validate_origin(value: &str) -> Result<(), String> {
    if value.len() <= 512
        && reqwest::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some_and(|host| !host.contains('*'))
                && url.origin().ascii_serialization() == value
        })
    {
        Ok(())
    } else {
        Err("来源必须为规范化 HTTPS origin，例如 https://ui.example.com，不含路径或斜杠".into())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct Overrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_origins: Option<Vec<String>>,
}

impl Overrides {
    fn apply(&self, settings: &Settings) -> Settings {
        Settings {
            mode: self.mode.unwrap_or(settings.mode),
            api_origin: self
                .api_origin
                .clone()
                .unwrap_or_else(|| settings.api_origin.clone()),
            web_origin: self
                .web_origin
                .clone()
                .unwrap_or_else(|| settings.web_origin.clone()),
            allowed_origins: self
                .allowed_origins
                .clone()
                .unwrap_or_else(|| settings.allowed_origins.clone()),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        // Partial overrides can depend on the database document at startup.
        Self {
            mode: Some(Mode::Bundled),
            ..self.clone()
        }
        .apply(&Settings::default())
        .validate()
    }
}

pub(crate) struct Deployment {
    pub active: Settings,
    overrides: Overrides,
    source: &'static str,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

async fn current(pool: &Pool) -> Result<Versioned<Settings>, BoxError> {
    Ok(load_namespace(
        pool,
        NAMESPACE,
        Settings::default(),
        Settings::default(),
        Settings::validate,
    )
    .await?
    .get()
    .await)
}

async fn read(pool: &Pool) -> Result<Versioned<Settings>, BoxError> {
    let client = pool.get().await?;
    let row = client
        .query_one(
            "SELECT document, revision FROM runtime_configuration WHERE namespace = $1",
            &[&NAMESPACE],
        )
        .await?;
    let value = serde_json::from_value::<Settings>(row.get("document"))
        .ok()
        .filter(|value| value.validate().is_ok())
        .unwrap_or_default();
    Ok(Versioned {
        value,
        revision: row.get("revision"),
    })
}

impl Deployment {
    pub(crate) async fn load(
        pool: &Pool,
        overrides: &Overrides,
        source: &'static str,
    ) -> Result<Self, BoxError> {
        let current = current(pool).await?;
        let active = overrides.apply(&current.value);
        active.validate().map_err(std::io::Error::other)?;
        Ok(Self {
            active,
            overrides: overrides.clone(),
            source,
        })
    }

    fn status(&self, current: &Versioned<Settings>) -> serde_json::Value {
        let next = self.overrides.apply(&current.value);
        json!({
            "revision": current.revision,
            "document": current.value,
            "active": self.active,
            "next": next,
            "overrides": self.overrides,
            "override_source": self.source,
            "restart_required": next != self.active,
            "active_manifest": self.active.manifest(),
            "next_manifest": next.manifest(),
        })
    }
}

#[derive(Debug, Args)]
pub struct Options {
    #[arg(long)]
    mode: Option<Mode>,
    #[arg(long)]
    api_origin: Option<String>,
    #[arg(long)]
    web_origin: Option<String>,
    /// JSON array of additional exact HTTPS origins. Use [] to clear.
    #[arg(long)]
    allowed_origins: Option<String>,
}

impl Options {
    fn patch(&self) -> Result<Overrides, BoxError> {
        Ok(Overrides {
            mode: self.mode,
            api_origin: self.api_origin.clone(),
            web_origin: self.web_origin.clone(),
            allowed_origins: self
                .allowed_origins
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?,
        })
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Display the stored revision and the settings resolved for the next startup.
    Show,
    /// Validate a partial change against the stored revision and startup overrides.
    Validate {
        #[command(flatten)]
        options: Options,
    },
    /// Save a new revision. Restart the server to apply it.
    Set {
        #[command(flatten)]
        options: Options,
        #[arg(long, default_value = "")]
        change_reason: String,
    },
    /// Publish an older revision. Restart the server to apply it.
    Rollback {
        revision: i64,
        #[arg(long, default_value = "frontend rollback")]
        change_reason: String,
    },
}

pub(crate) async fn execute(
    pool: &Pool,
    command: &Command,
    overrides: &Overrides,
    source: &'static str,
) -> Result<(), BoxError> {
    let current = current(pool).await?;
    let (value, reason, operation) = match command {
        Command::Show => (current.value, None, ""),
        Command::Validate { options } => (options.patch()?.apply(&current.value), None, ""),
        Command::Set {
            options,
            change_reason,
        } => (
            options.patch()?.apply(&current.value),
            Some(change_reason),
            "frontend set",
        ),
        Command::Rollback {
            revision,
            change_reason,
        } => {
            let client = pool.get().await?;
            let row = client.query_opt(
                "SELECT document FROM runtime_configuration_revision WHERE namespace = $1 AND revision = $2",
                &[&NAMESPACE, revision],
            ).await?.ok_or("找不到该前端部署配置修订")?;
            (
                serde_json::from_value(row.get("document"))?,
                Some(change_reason),
                "frontend rollback",
            )
        }
    };
    let next = overrides.apply(&value);
    if !matches!(command, Command::Show) {
        value.validate().map_err(std::io::Error::other)?;
        next.validate().map_err(std::io::Error::other)?;
    }
    let revision = if let Some(reason) = reason {
        validate_reason(reason).map_err(std::io::Error::other)?;
        let revision =
            persist_with_actor(pool, NAMESPACE, current.revision, &value, reason, None).await?;
        audit(pool, &AuditContext::cli(operation), None, revision, reason).await;
        revision
    } else {
        current.revision
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "revision": revision, "document": value, "next": next, "overrides": overrides,
            "override_source": source, "next_manifest": next.manifest(), "validation_error": next.validate().err(),
        }))?
    );
    Ok(())
}

fn validate_reason(reason: &str) -> Result<(), String> {
    if reason.len() > 500 || reason.chars().any(char::is_control) {
        return Err("变更原因最多 500 字节，且不能包含控制字符".into());
    }
    Ok(())
}

async fn audit(
    pool: &Pool,
    context: &AuditContext,
    user: Option<&UserBaseI>,
    revision: i64,
    reason: &str,
) {
    let mut event = match user {
        Some(user) => AuditEvent::user("configuration", "runtime_config_update", "success", user),
        None => AuditEvent::system("configuration", "runtime_config_update", "success"),
    }
    .resource("setting", NAMESPACE);
    event.metadata = json!({"namespace": NAMESPACE, "revision": revision, "change_reason": reason});
    write_standalone(pool, context, &event).await;
}

const ADMIN_PATH: &str = "/api/config/frontend-deployment";
pub(crate) const SESSION_KEEPALIVE_PATH: &str = "/api/auth/session/keepalive";

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.route(MANIFEST_PATH, web::get().to(manifest))
        .route(SESSION_PATH, web::get().to(session))
        .route(SESSION_KEEPALIVE_PATH, web::post().to(keepalive))
        .service(
            web::resource(ADMIN_PATH)
                .route(web::get().to(show))
                .route(web::put().to(save)),
        );
}

pub(crate) async fn manifest(deployment: web::Data<Deployment>) -> HttpResponse {
    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .json(deployment.active.manifest())
}

pub(crate) struct TotpPending(pub(crate) bool);

async fn session(req: HttpRequest) -> HttpResponse {
    let (token, user, session, pending) = {
        let extensions = req.extensions();
        (
            extensions
                .get::<ExpectedCsrfToken>()
                .map(|token| token.as_str().to_owned()),
            extensions.get::<UserBaseI>().cloned(),
            extensions.get::<crate::admin::UserSession>().cloned(),
            extensions.get::<TotpPending>().is_some_and(|flag| flag.0),
        )
    };
    let Some(token) = token else {
        return HttpResponse::Unauthorized().finish();
    };
    let mut return_path: Option<String> = None;
    let pool = req.app_data::<web::Data<Pool>>();
    if req
        .app_data::<web::Data<crate::sso::provider::Provider>>()
        .is_some()
        && let (Some(pool), Some(session_ref)) = (pool, session.as_ref())
    {
        let result = async {
            let client = pool.get().await.ok()?;
            client.query_opt("SELECT oidc_return_path FROM session WHERE token=$1 AND is_enable AND deleted_at IS NULL", &[&session_ref.session])
                .await.ok()?.map(|row|row.get(0))
        }.await;
        let Some(path) = result else {
            return HttpResponse::ServiceUnavailable().finish();
        };
        return_path = path;
    }
    if pending && return_path.is_none() {
        return HttpResponse::Unauthorized().finish();
    }
    let timing = if let (Some(pool), Some(session_ref)) = (pool, session.as_ref()) {
        crate::login::LoginToken {
            pool: pool.get_ref().clone(),
        }
        .session_timing(&session_ref.session)
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    let mut payload = json!({
        "success": true,
        "totp_pending": pending,
        "username": user.map(|user| user.username),
        "redirect": return_path,
    });
    if let Some(timing) = timing
        && let Some(map) = payload.as_object_mut()
    {
        map.insert("server_time_ms".into(), json!(timing.server_time_ms));
        map.insert("expires_at_ms".into(), json!(timing.expires_at_ms));
        map.insert("remaining_seconds".into(), json!(timing.remaining_seconds));
        map.insert(
            "keepalive_max_minutes".into(),
            json!(timing.keepalive_max_seconds / 60),
        );
        map.insert(
            "keepalive_extended_minutes".into(),
            json!(timing.keepalive_extended_seconds / 60),
        );
        map.insert(
            "keepalive_increment_minutes".into(),
            json!(crate::config::SESSION_KEEPALIVE_STEP_MINUTES),
        );
        map.insert(
            "keepalive_window_seconds".into(),
            json!(crate::config::SESSION_KEEPALIVE_WINDOW_SECONDS),
        );
    }
    HttpResponse::Ok()
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((CSRF_HEADER, token))
        .json(payload)
}

async fn keepalive(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user_session: crate::admin::UserSession,
) -> HttpResponse {
    let login_token = crate::login::LoginToken {
        pool: pool.get_ref().clone(),
    };
    match login_token
        .extend_session_keepalive(&user_session.session)
        .await
    {
        Ok(Some(outcome)) => {
            let mut builder = HttpResponse::Ok();
            builder.insert_header((header::CACHE_CONTROL, "no-store"));
            if outcome.extended
                && let Some(csrf_token) = outcome.csrf_token.as_deref()
            {
                let ttl_seconds = outcome.timing.remaining_seconds.max(1);
                let (session_cookie, csrf_cookie) = crate::handlers::user::session_cookies(
                    &req,
                    &user_session.session,
                    csrf_token,
                    ttl_seconds,
                );
                builder.cookie(session_cookie).cookie(csrf_cookie);
            }
            builder.json(json!({
                "success": true,
                "extended": outcome.extended,
                "reason": outcome.reason,
                "server_time_ms": outcome.timing.server_time_ms,
                "expires_at_ms": outcome.timing.expires_at_ms,
                "remaining_seconds": outcome.timing.remaining_seconds,
                "keepalive_max_minutes": outcome.timing.keepalive_max_seconds / 60,
                "keepalive_extended_minutes": outcome.timing.keepalive_extended_seconds / 60,
                "keepalive_increment_minutes": crate::config::SESSION_KEEPALIVE_STEP_MINUTES,
                "keepalive_window_seconds": crate::config::SESSION_KEEPALIVE_WINDOW_SECONDS,
            }))
        }
        Ok(None) => HttpResponse::Unauthorized().json(json!({
            "success": false,
            "code": "authentication_required",
            "message": "身份验证失败或登录已过期"
        })),
        Err(error) => {
            tracing::error!(%error, "会话保活失败");
            HttpResponse::InternalServerError().json(json!({
                "success": false,
                "message": "会话保活暂时不可用"
            }))
        }
    }
}

async fn show(
    pool: web::Data<Pool>,
    deployment: web::Data<Deployment>,
    user: UserBaseI,
) -> HttpResponse {
    if user.role != 1 {
        return HttpResponse::Forbidden().finish();
    }
    match read(&pool).await {
        Ok(current) => HttpResponse::Ok()
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .json(deployment.status(&current)),
        Err(error) => database_error(error.as_ref()),
    }
}

#[derive(Deserialize)]
struct Update {
    revision: i64,
    document: Settings,
    #[serde(default)]
    change_reason: String,
}

async fn save(
    req: HttpRequest,
    pool: web::Data<Pool>,
    deployment: web::Data<Deployment>,
    user: UserBaseI,
    update: web::Json<Update>,
) -> HttpResponse {
    if user.role != 1 {
        return HttpResponse::Forbidden().finish();
    }
    let Update {
        revision,
        document,
        change_reason,
    } = update.into_inner();
    if let Err(message) = document
        .validate()
        .and_then(|_| deployment.overrides.apply(&document).validate())
        .and_then(|_| validate_reason(&change_reason))
    {
        return HttpResponse::BadRequest().json(json!({"message": message}));
    }
    match persist_with_actor(
        &pool,
        NAMESPACE,
        revision,
        &document,
        &change_reason,
        Some(user.id),
    )
    .await
    {
        Ok(revision) => {
            audit(
                &pool,
                &AuditContext::from_request(&req),
                Some(&user),
                revision,
                &change_reason,
            )
            .await;
            HttpResponse::Ok().json(deployment.status(&Versioned {
                value: document,
                revision,
            }))
        }
        Err(PersistError::Conflict) => {
            HttpResponse::Conflict().json(json!({"message": "配置已更新，请重新加载"}))
        }
        Err(error) => database_error(&error),
    }
}

fn database_error(error: &dyn std::error::Error) -> HttpResponse {
    tracing::error!(%error, "前端部署配置数据库操作失败");
    HttpResponse::InternalServerError().json(json!({"message": "无法读取或保存前端部署配置"}))
}

pub(crate) async fn cors(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<EitherBody<impl MessageBody>>, Error> {
    let path = req.path();
    let requested_method = req
        .headers()
        .get(header::ACCESS_CONTROL_REQUEST_METHOD)
        .and_then(|value| Method::from_bytes(value.as_bytes()).ok());
    let preflight = req.method() == Method::OPTIONS && requested_method.is_some();
    let method = requested_method
        .as_ref()
        .filter(|_| preflight)
        .unwrap_or(req.method());
    let browser_path = (path == "/api" || path.starts_with("/api/") || path == "/logout")
        && !crate::middlewares::is_scanner_api_request(method, path);
    if !browser_path {
        return Ok(next.call(req).await?.map_into_left_body());
    }
    let Some(deployment) = req
        .app_data::<web::Data<Deployment>>()
        .filter(|value| value.active.direct())
    else {
        return Ok(next.call(req).await?.map_into_left_body());
    };
    let mut origins = req.headers().get_all(header::ORIGIN);
    let origin = origins.next().cloned();
    if origins.next().is_some() {
        return Ok(req
            .into_response(HttpResponse::Forbidden().finish())
            .map_into_right_body());
    }
    let Some(origin) = origin else {
        let mut response = next.call(req).await?;
        response
            .headers_mut()
            .append(header::VARY, header::HeaderValue::from_static("Origin"));
        return Ok(response.map_into_left_body());
    };
    let https = crate::tls::request_uses_https(req.request());
    let authority = req
        .uri()
        .authority()
        .map(|authority| authority.as_str())
        .or_else(|| {
            req.headers()
                .get(header::HOST)
                .and_then(|host| host.to_str().ok())
        });
    let scheme = if https { "https" } else { "http" };
    let request_origin = authority.map(|host| format!("{scheme}://{host}"));
    let matches_host = request_origin
        .as_deref()
        .is_some_and(|value| origin == value);
    let allowed = request_origin.as_deref() == Some(deployment.active.api_origin.as_str())
        && crate::tls::docker_http_request_allowed(req.request())
        && req
            .headers()
            .get("sec-fetch-site")
            .is_none_or(|value| value != "cross-site")
        && origin
            .to_str()
            .is_ok_and(|origin| deployment.active.allows(origin));
    if !allowed && !matches_host {
        return Ok(req
            .into_response(
                HttpResponse::Forbidden()
                    .insert_header((header::VARY, "Origin"))
                    .finish(),
            )
            .map_into_right_body());
    }
    if allowed && preflight {
        if !matches!(
            *method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
        ) || !preflight_headers_allowed(&req)
        {
            return Ok(req
                .into_response(
                    HttpResponse::Forbidden()
                        .insert_header((
                            header::VARY,
                            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
                        ))
                        .finish(),
                )
                .map_into_right_body());
        }
        let mut response = HttpResponse::NoContent();
        response
            .insert_header((header::ACCESS_CONTROL_ALLOW_METHODS, method.as_str()))
            .insert_header((
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, X-CSRF-Token, Idempotency-Key",
            ))
            .append_header((
                header::VARY,
                "Access-Control-Request-Method, Access-Control-Request-Headers",
            ));
        let mut response = req.into_response(response.finish());
        cors_headers(response.headers_mut(), origin);
        return Ok(response.map_into_right_body());
    }
    let mut response = next.call(req).await?;
    if allowed {
        cors_headers(response.headers_mut(), origin);
    } else {
        response
            .headers_mut()
            .append(header::VARY, header::HeaderValue::from_static("Origin"));
    }
    Ok(response.map_into_left_body())
}

fn preflight_headers_allowed(req: &ServiceRequest) -> bool {
    req.headers()
        .get_all(header::ACCESS_CONTROL_REQUEST_HEADERS)
        .all(|value| {
            value.to_str().is_ok_and(|value| {
                value.split(',').all(|name| {
                    let name = name.trim();
                    name.eq_ignore_ascii_case("content-type")
                        || name.eq_ignore_ascii_case(CSRF_HEADER)
                        || name.eq_ignore_ascii_case("idempotency-key")
                })
            })
        })
}

fn cors_headers(headers: &mut header::HeaderMap, origin: header::HeaderValue) {
    headers.append(header::VARY, header::HeaderValue::from_static("Origin"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        header::HeaderValue::from_static("true"),
    );
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        header::HeaderValue::from_static(
            "X-CSRF-Token, Content-Disposition, X-Request-ID, X-Audit-Next",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, http::StatusCode, middleware, test as http_test};

    fn deployment() -> Deployment {
        Deployment {
            active: Settings {
                mode: Mode::External,
                web_origin: "https://ui.example.com".into(),
                api_origin: "https://api.example.com".into(),
                ..Settings::default()
            },
            overrides: Overrides::default(),
            source: "file",
        }
    }

    #[test]
    fn default_and_explicit_startup_overrides_keep_their_meaning() {
        let current = deployment().active;
        assert!(Settings::default().bundled());
        assert_eq!(Settings::default().manifest(), json!({"api_origin": ""}));
        assert!(current.validate().is_ok());
        let config: crate::config::FrontendConfig = toml::from_str(
            r#"
            mode = "external"
            api_origin = ""
            allowed_origins = []
            "#,
        )
        .unwrap();
        let proxy = config.deployment.apply(&current);
        assert!(!proxy.bundled());
        assert!(!proxy.direct());
        assert_eq!(proxy.manifest(), json!({"api_origin": ""}));
        assert_eq!(proxy.web_origin, current.web_origin);
        assert!(proxy.validate().is_ok());

        for invalid in [
            "https://example.com/",
            "https://user@example.com",
            "http://example.com",
            "https://*.example.com",
            "https://example.com?x",
            "null",
        ] {
            assert!(validate_origin(invalid).is_err(), "{invalid}");
        }
        assert!(validate_origin("https://api.example.com:8443").is_ok());
    }

    #[actix_web::test]
    async fn preflight_and_actual_requests_only_allow_the_configured_pair() {
        let app = http_test::init_service(
            App::new()
                .app_data(web::Data::new(deployment()))
                .wrap(middleware::from_fn(cors))
                .default_service(web::to(|| async { HttpResponse::Unauthorized().finish() })),
        )
        .await;

        let preflight = |origin, host, path, method, headers| {
            http_test::TestRequest::default()
                .method(Method::OPTIONS)
                .uri(path)
                .insert_header((header::HOST, host))
                .insert_header((header::ORIGIN, origin))
                .insert_header((header::ACCESS_CONTROL_REQUEST_METHOD, method))
                .insert_header((header::ACCESS_CONTROL_REQUEST_HEADERS, headers))
                .to_request()
        };

        let allowed = "https://ui.example.com";
        let host = "api.example.com";
        let response = http_test::call_service(
            &app,
            preflight(allowed, host, "/api/auth/session", "GET", "X-CSRF-Token"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            allowed
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS)
                .unwrap(),
            "true"
        );
        assert!(response.headers().contains_key(header::VARY));

        for request in [
            preflight(
                "https://other.example.com",
                host,
                "/api/auth/session",
                "GET",
                "X-CSRF-Token",
            ),
            preflight(
                allowed,
                "shadow.example.com",
                "/api/auth/session",
                "GET",
                "X-CSRF-Token",
            ),
            preflight(allowed, host, "/api/login", "POST", "Authorization"),
            preflight("null", host, "/api/login", "POST", "content-type"),
        ] {
            let response = http_test::call_service(&app, request).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
        }
        for path in ["/api/scanner/register", "/open-api/v1/tasks"] {
            let response = http_test::call_service(
                &app,
                preflight(allowed, host, path, "POST", "Content-Type"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
        }

        let response = http_test::call_service(
            &app,
            http_test::TestRequest::get()
                .uri(SESSION_PATH)
                .insert_header((header::HOST, host))
                .insert_header((header::ORIGIN, allowed))
                .insert_header(("sec-fetch-site", "same-site"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            response
                .headers()
                .contains_key(header::ACCESS_CONTROL_EXPOSE_HEADERS)
        );
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            allowed
        );

        let response = http_test::call_service(
            &app,
            http_test::TestRequest::get()
                .uri("https://api.example.com/api/auth/session")
                .insert_header((header::ORIGIN, allowed))
                .to_request(),
        )
        .await;
        assert_eq!(
            response
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            allowed
        );

        let response = http_test::call_service(
            &app,
            http_test::TestRequest::post()
                .uri("/api/login")
                .insert_header((header::HOST, host))
                .insert_header((header::ORIGIN, allowed))
                .insert_header(("sec-fetch-site", "cross-site"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !response
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
    }
}
