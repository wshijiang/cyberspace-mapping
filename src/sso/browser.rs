use actix_web::{
    HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite, time::Duration},
    http::{Method, StatusCode, header},
    web,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use deadpool_postgres::{Pool, Transaction};
use openssl::{rand::rand_bytes, sha::sha256};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    CALLBACK_PATH, encryption_key,
    lifecycle::{self, BIND, Candidate, TRIAL},
    provider::{Identity, Provider},
    registration,
};
use crate::account_security::{self, Purpose};
use crate::admin::{UserBaseI, UserSession};
use crate::audit::{self, AuditContext, AuditEvent};
use crate::config::ServerConfig;
use crate::open_api::{ApiError, Result};

const STATUS: &str = "/api/auth/oidc/status";
const START: &str = "/api/auth/oidc/start";
pub(crate) const INVITATION_START: &str = "/api/user/security/oidc";
pub(crate) const REAUTH_START: &str = "/api/user/security/oidc-reauth";
pub(crate) const LOGOUT: &str = "/api/auth/logout";
const COOKIE_PREFIX: &str = "oidc_tx_";
const REAUTH_COMPLETE_PATH: &str = "/oidc/reauth-complete";
const REAUTH_AUTH_TIME_SKEW_SECONDS: i64 = 30;

pub(crate) fn public_request(method: &Method, path: &str) -> bool {
    (*method == Method::GET && matches!(path, STATUS | START | CALLBACK_PATH))
        || super::logout::is_request(method, path)
}

pub(crate) fn configure(cfg: &mut web::ServiceConfig) {
    cfg.configure(super::logout::configure);
    cfg.route(STATUS, web::get().to(status))
        .route(START, web::get().to(start))
        .route(CALLBACK_PATH, web::get().to(callback))
        .route(INVITATION_START, web::get().to(binding_status))
        .route(INVITATION_START, web::post().to(invited_start))
        .route(REAUTH_START, web::post().to(reauth_start))
        .route(LOGOUT, web::post().to(crate::handlers::user::oidc_logout));
}

fn denied() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "oidc_verification_failed",
        "企业身份验证未完成",
    )
}

fn random() -> Result<String> {
    let mut bytes = [0; 32];
    rand_bytes(&mut bytes).map_err(|_| ApiError::unavailable())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn digest(value: &str) -> Vec<u8> {
    sha256(value.as_bytes()).into()
}

fn valid_token(token: &str) -> bool {
    token.len() == 43
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

const REAUTH_CTX_COOKIE: &str = "oidc_reauth_ctx";

fn cookie_name(state: &str) -> String {
    format!("{COOKIE_PREFIX}{}", &state[..16])
}

fn transaction_cookie(state: &str, proof: String, age: i64) -> Cookie<'static> {
    Cookie::build(cookie_name(state), proof)
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .path(CALLBACK_PATH)
        .max_age(Duration::seconds(age))
        .finish()
}

fn reauth_ctx_cookie(reauth_id: String, age: i64) -> Cookie<'static> {
    Cookie::build(REAUTH_CTX_COOKIE, reauth_id)
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .path(CALLBACK_PATH)
        .max_age(Duration::seconds(age))
        .finish()
}

fn safe_return(path: Option<&str>) -> &str {
    let Some(path) = path.filter(|path| path.len() <= 2048) else {
        return "/";
    };
    let decoded = percent_encoding::percent_decode_str(path).decode_utf8();
    if decoded.is_ok_and(|value| {
        value.starts_with('/')
            && !value.starts_with("//")
            && !value.contains('\\')
            && !value.chars().any(char::is_control)
            && !value.starts_with("/login")
            && !value.starts_with("/api/")
            && !value.starts_with("/logout")
    }) {
        path
    } else {
        "/"
    }
}

async fn limited(pool: &Pool, req: &HttpRequest) -> Result<()> {
    let ip = crate::client_ip::request_ip(req);
    let ip = ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    let client = pool.get().await?;
    let allowed = client.query_opt(
        "INSERT INTO oidc_request_limit(ip,bucket,attempts) VALUES($1,date_trunc('minute',NOW()),1)
         ON CONFLICT(ip,bucket) DO UPDATE SET attempts=oidc_request_limit.attempts+1
         WHERE oidc_request_limit.attempts<40 RETURNING attempts",
        &[&ip],
    ).await?.is_some();
    if !allowed {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "oidc_rate_limited",
            "请稍后再试",
        ));
    }
    Ok(())
}

async fn status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
) -> HttpResponse {
    let result = async {
        let client = pool.get().await?;
        let active = lifecycle::active(&client).await?;
        let active = active.filter(|active| provider.check(&active.candidate.settings).is_ok());
        Ok(json!({
            "enabled":active.is_some(),
            "display_name":active.map(|active| active.candidate.settings.display_name),
        }))
    }
    .await;
    crate::open_api::response(&req, result)
}

#[derive(Deserialize)]
struct Start {
    redirect: Option<String>,
    invitation: Option<Uuid>,
}

async fn start(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    query: web::Query<Start>,
) -> HttpResponse {
    let result = async {
        limited(&pool, &req).await?;
        let client = pool.get().await?;
        let active = lifecycle::active(&client)
            .await?
            .ok_or_else(ApiError::missing)?;
        if let Some(invitation) = query.invitation {
            registration::check_invitation(&client, invitation, active.generation).await?;
        }
        drop(client);
        let tx = StartTransaction {
            candidate: &active.candidate,
            generation: Some(active.generation),
            return_path: safe_return(query.redirect.as_deref()),
            invitation: None,
            local_session: None,
            registration_invitation: query.invitation,
            reauth_purpose: None,
            reauth_nonce: None,
            login_hint: None,
        };
        begin(&pool, &provider, &config.encrypt_key, tx).await
    }
    .await;
    match result {
        Ok((url, cookie)) => redirect(&url, Some(cookie)),
        Err(_) if query.invitation.is_some() => redirect(
            &provider.completion_url("/login?oidc=invitation_invalid"),
            None,
        ),
        Err(error) => crate::open_api::response(&req, Err(error)),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationStart {
    id: Option<Uuid>,
}

async fn binding_status(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    user: UserBaseI,
) -> HttpResponse {
    let result = async {
        let client = pool.get().await?;
        let active = lifecycle::active(&client).await?
            .filter(|active| provider.check(&active.candidate.settings).is_ok());
        let Some(active) = active else { return Ok(json!({"available":false})); };
        let bound = lifecycle::bound_identity(&client, user.id, &active.candidate.settings.issuer).await?.is_some();
        Ok(json!({"available":true,"bound":bound,"display_name":active.candidate.settings.display_name}))
    }.await;
    super::http::response(&req, result)
}

async fn invited_start(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<InvitationStart>,
) -> HttpResponse {
    let result = async {
        limited(&pool, &req).await?;
        let mut connection = pool.get().await?;
        let local_tx = connection.transaction().await?;
        if input.id.is_none() {
            lifecycle::config_lock(&local_tx).await?;
        }
        let local_session = account_security::lock_oidc_verification(
            &local_tx,
            user.id,
            &session.session,
            Purpose::OidcLink,
            false,
        )
        .await?;
        let (id, candidate, trial) = if let Some(id) = input.id {
            let row = local_tx.query_opt(
                "UPDATE oidc_invitation SET started_at=NOW() WHERE id=$1 AND user_id=$2
                 AND started_at IS NULL AND expires_at>NOW() RETURNING revision,purpose",
                &[&id, &user.id],
            ).await?.ok_or_else(denied)?;
            (id, lifecycle::candidate(&local_tx, row.get(0)).await?, row.get::<_, &str>(1) == TRIAL)
        } else {
            let active = lifecycle::active(&local_tx).await?.ok_or_else(ApiError::missing)?;
            provider.check(&active.candidate.settings)?;
            if lifecycle::bound_identity(&local_tx, user.id, &active.candidate.settings.issuer).await?.is_some() {
                return Err(ApiError::new(StatusCode::CONFLICT,"oidc_already_bound","此账户已绑定企业身份"));
            }
            let id = Uuid::new_v4();
            local_tx.execute(
                "INSERT INTO oidc_invitation(id,purpose,user_id,revision,secret_version,active_generation,started_at)
                 VALUES($1,'bind',$2,$3,$4,$5,NOW())",
                &[&id,&user.id,&active.candidate.revision,&active.candidate.secret_version,&active.generation],
            ).await?;
            (id,active.candidate,false)
        };
        local_tx.commit().await?;
        drop(connection);
        begin(
            &pool,
            &provider,
            &config.encrypt_key,
            StartTransaction {
                candidate: &candidate,
                generation: None,
                return_path: if trial && user.role == crate::access::ADMIN {
                    "/setting/sso"
                } else {
                    "/user/security"
                },
                invitation: Some(id),
                local_session: Some(local_session),
                registration_invitation: None,
                reauth_purpose: None,
                reauth_nonce: None,
                login_hint: None,
            },
        )
        .await
    }
    .await;
    local_start_response(&req, result)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum PilotAction {
    Bind,
    Trial,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PilotInput {
    revision: i64,
    action: PilotAction,
}

pub(super) async fn pilot_start(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<PilotInput>,
) -> HttpResponse {
    let result = async {
        limited(&pool, &req).await?;
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let (revision, _) = lifecycle::config_lock(&tx).await?;
        let local_session = account_security::lock_oidc_verification(
            &tx,
            user.id,
            &session.session,
            Purpose::SsoConfiguration,
            true,
        )
        .await?;
        if matches!(input.action, PilotAction::Bind) && input.revision != revision {
            return Err(super::conflict());
        }
        let candidate = lifecycle::candidate(&tx, input.revision).await?;
        provider.check(&candidate.settings)?;
        let bound = lifecycle::bound_identity(&tx, user.id, &candidate.settings.issuer)
            .await?
            .is_some();
        let purpose = match input.action {
            PilotAction::Bind if !bound => BIND,
            PilotAction::Bind => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "oidc_already_bound",
                    "此账户已绑定企业身份",
                ));
            }
            PilotAction::Trial if bound => TRIAL,
            PilotAction::Trial => return Err(lifecycle::pilot_binding_required()),
        };
        let id =
            lifecycle::create_local_invitation(&tx, &candidate, user.id, purpose, true).await?;
        tx.commit().await?;
        drop(client);
        begin(
            &pool,
            &provider,
            &config.encrypt_key,
            StartTransaction {
                candidate: &candidate,
                generation: None,
                return_path: "/setting/sso",
                invitation: Some(id),
                local_session: Some(local_session),
                registration_invitation: None,
                reauth_purpose: None,
                reauth_nonce: None,
                login_hint: None,
            },
        )
        .await
    }
    .await;
    local_start_response(&req, result)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReauthStart {
    purpose: Option<Purpose>,
}

pub(crate) async fn reauth_available(
    client: &impl deadpool_postgres::GenericClient,
    provider: &Provider,
    user_id: i32,
    identity_id: Option<i64>,
) -> Result<bool> {
    let Some(identity_id) = identity_id else {
        return Ok(false);
    };
    let Some(active) = lifecycle::active(client)
        .await?
        .filter(|active| provider.check(&active.candidate.settings).is_ok())
    else {
        return Ok(false);
    };
    let matched: bool = client
        .query_one(
            "SELECT EXISTS(
                SELECT 1 FROM oidc_identity
                WHERE id=$1 AND user_id=$2 AND issuer=$3 AND revoked_at IS NULL
            )",
            &[&identity_id, &user_id, &active.candidate.settings.issuer],
        )
        .await?
        .get(0);
    Ok(matched)
}

async fn reauth_start(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    user: UserBaseI,
    session: UserSession,
    input: web::Json<ReauthStart>,
) -> HttpResponse {
    let result = async {
        limited(&pool, &req).await?;
        let client = pool.get().await?;
        let active = lifecycle::active(&client)
            .await?
            .filter(|active| provider.check(&active.candidate.settings).is_ok())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::CONFLICT,
                    "oidc_reauth_unavailable",
                    "企业单点登录当前未启用或不可用",
                )
            })?;
        let row = client
            .query_opt(
                "SELECT s.id, u.email
                 FROM session s
                 JOIN users u ON u.id=s.user_id
                 JOIN oidc_identity i ON i.id=s.oidc_identity_id AND i.user_id=s.user_id
                 WHERE s.user_id=$1 AND s.token=$2 AND s.is_enable AND s.deleted_at IS NULL
                   AND s.totp_verify_successful
                   AND s.create_time+s.ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000
                   AND u.disabled_at IS NULL AND u.deleted_at IS NULL AND NOT u.limit_login
                   AND i.revoked_at IS NULL AND i.issuer=$3",
                &[
                    &user.id,
                    &session.session,
                    &active.candidate.settings.issuer,
                ],
            )
            .await?
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::FORBIDDEN,
                    "oidc_reauth_unavailable",
                    "当前会话无法使用企业单点登录重新验证",
                )
            })?;
        let session_id: i32 = row.get("id");
        let email: Option<String> = row
            .get::<_, Option<String>>("email")
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        drop(client);
        let purpose_key = input.purpose.map_or("console", Purpose::name);
        let reauth_nonce = random()?;
        let (url, cookie) = begin(
            &pool,
            &provider,
            &config.encrypt_key,
            StartTransaction {
                candidate: &active.candidate,
                generation: Some(active.generation),
                return_path: REAUTH_COMPLETE_PATH,
                invitation: None,
                local_session: Some(session_id),
                registration_invitation: None,
                reauth_purpose: Some(purpose_key),
                reauth_nonce: Some(&reauth_nonce),
                login_hint: email.as_deref(),
            },
        )
        .await?;
        Ok::<_, ApiError>((url, reauth_nonce, cookie))
    }
    .await;
    match result {
        Ok((url, reauth_id, cookie)) => HttpResponse::Ok()
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .cookie(cookie)
            .cookie(reauth_ctx_cookie(reauth_id.clone(), 300))
            .json(json!({"data":{"url":url,"reauth_id":reauth_id}})),
        Err(error) => crate::open_api::response(&req, Err(error)),
    }
}

fn local_start_response(
    req: &HttpRequest,
    result: Result<(String, Cookie<'static>)>,
) -> HttpResponse {
    match result {
        Ok((url, cookie)) => HttpResponse::Ok()
            .insert_header((header::CACHE_CONTROL, "no-store"))
            .cookie(cookie)
            .json(json!({"data":{"url":url}})),
        Err(error) => super::http::response(req, Err(error)),
    }
}

struct StartTransaction<'a> {
    candidate: &'a Candidate,
    generation: Option<i64>,
    return_path: &'a str,
    invitation: Option<Uuid>,
    local_session: Option<i32>,
    registration_invitation: Option<Uuid>,
    reauth_purpose: Option<&'a str>,
    reauth_nonce: Option<&'a str>,
    login_hint: Option<&'a str>,
}

async fn begin(
    pool: &Pool,
    provider: &Provider,
    key: &str,
    transaction: StartTransaction<'_>,
) -> Result<(String, Cookie<'static>)> {
    let settings = &transaction.candidate.settings;
    let metadata = provider.metadata(settings, false).await?;
    let state = random()?;
    let browser = random()?;
    let nonce = random()?;
    let verifier = random()?;
    let (iv, tag, data) = crate::identity::encrypt_data(verifier.as_bytes(), &encryption_key(key)?)
        .map_err(|_| ApiError::unavailable())?;
    let encrypted_verifier = [iv, tag, data].concat();
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    let client = pool.get().await?;
    client.execute(
        "INSERT INTO oidc_login_transaction(state_hash,browser_hash,revision,generation,nonce,encrypted_verifier,return_path,invitation_id,local_session_id,registration_invitation_id,reauth_purpose,reauth_nonce)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)",
        &[&digest(&state),&digest(&browser),&transaction.candidate.revision,&transaction.generation,
          &nonce,&encrypted_verifier,&transaction.return_path,&transaction.invitation,&transaction.local_session,&transaction.registration_invitation,&transaction.reauth_purpose,&transaction.reauth_nonce],
    ).await?;
    let mut url = metadata.authorization.clone();
    url.query_pairs_mut().extend_pairs([
        ("client_id", settings.client_id.as_str()),
        ("redirect_uri", settings.redirect_uri.as_str()),
        ("response_type", "code"),
        ("response_mode", "query"),
        ("scope", "openid profile email"),
        ("state", &state),
        ("nonce", &nonce),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
    ]);
    if transaction.local_session.is_some() {
        url.query_pairs_mut().append_pair("prompt", "login");
    }
    if transaction.reauth_purpose.is_some() {
        url.query_pairs_mut().append_pair("max_age", "0");
        if let Some(hint) = transaction.login_hint {
            url.query_pairs_mut().append_pair("login_hint", hint);
        }
    }
    Ok((url.into(), transaction_cookie(&state, browser, 300)))
}

#[derive(Deserialize)]
struct Callback {
    state: Option<String>,
    code: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

pub(super) struct Pending {
    candidate: Candidate,
    generation: Option<i64>,
    nonce: String,
    verifier: String,
    return_path: String,
    invitation: Option<Uuid>,
    local_session: Option<i32>,
    registration_invitation: Option<Uuid>,
    reauth_purpose: Option<String>,
    reauth_nonce: Option<String>,
    created_at_epoch: i64,
}

pub(super) async fn consume(pool: &Pool, key: &str, state: &str, proof: &str) -> Result<Pending> {
    let client = pool.get().await?;
    let row = client.query_opt(
        "DELETE FROM oidc_login_transaction WHERE state_hash=$1 AND browser_hash=$2 AND expires_at>NOW()
         RETURNING revision,generation,nonce,encrypted_verifier,return_path,invitation_id,local_session_id,
                   registration_invitation_id,reauth_purpose,reauth_nonce,
                   floor(EXTRACT(EPOCH FROM created_at))::BIGINT AS created_at_epoch",
        &[&digest(state), &digest(proof)],
    ).await?.ok_or_else(denied)?;
    let revision = row.get("revision");
    let candidate = lifecycle::candidate(&client, revision).await?;
    let encrypted: Vec<u8> = row.get("encrypted_verifier");
    if encrypted.len() != 71 {
        return Err(denied());
    }
    let verifier =
        crate::identity::decrypt_data(&encrypted, &encryption_key(key)?).map_err(|_| denied())?;
    Ok(Pending {
        candidate,
        generation: row.get("generation"),
        nonce: row.get("nonce"),
        verifier: String::from_utf8(verifier).map_err(|_| denied())?,
        return_path: row.get("return_path"),
        invitation: row.get("invitation_id"),
        local_session: row.get("local_session_id"),
        registration_invitation: row.get("registration_invitation_id"),
        reauth_purpose: row.get("reauth_purpose"),
        reauth_nonce: row.get("reauth_nonce"),
        created_at_epoch: row.get("created_at_epoch"),
    })
}

async fn callback(
    req: HttpRequest,
    pool: web::Data<Pool>,
    provider: web::Data<Provider>,
    config: web::Data<ServerConfig>,
    query: web::Query<Callback>,
) -> HttpResponse {
    let state = query.state.as_deref().filter(|value| valid_token(value));
    let expired = state.map(|state| transaction_cookie(state, String::new(), 0));
    let reauth_ctx = req
        .cookie(REAUTH_CTX_COOKIE)
        .map(|cookie| cookie.value().to_owned());
    let expired_reauth_ctx = reauth_ctx
        .as_ref()
        .map(|_| reauth_ctx_cookie(String::new(), 0));
    let context = AuditContext::from_request(&req);
    let mut local_return = None;
    let mut reauth_error_prefix: Option<(String, String)> = None;
    let result = async {
        limited(&pool, &req).await?;
        let state = state.ok_or_else(denied)?;
        let cookie = req
            .cookie(&cookie_name(state))
            .filter(|value| valid_token(value.value()))
            .ok_or_else(denied)?;
        let pending = consume(&pool, &config.encrypt_key, state, cookie.value()).await?;
        if let Some(ref nonce) = pending.reauth_nonce
            && pending.reauth_purpose.is_some()
        {
            reauth_error_prefix =
                Some((pending.candidate.settings.web_origin.clone(), nonce.clone()));
        } else if pending.local_session.is_some() {
            local_return = Some(if pending.return_path == "/setting/sso" {
                "/setting/sso?oidc=local_failed"
            } else {
                "/user/security?oidc=local_failed"
            });
        }
        if query.error.is_some()
            || query
                .iss
                .as_ref()
                .is_some_and(|value| value != &pending.candidate.settings.issuer)
        {
            return Err(denied());
        }
        let code = query
            .code
            .as_deref()
            .filter(|value| !value.is_empty() && value.len() <= 2048)
            .ok_or_else(denied)?;
        let secret = {
            let client = pool.get().await?;
            lifecycle::secret(
                &client,
                pending.candidate.secret_version,
                &config.encrypt_key,
            )
            .await?
        };
        let identity = provider
            .exchange(
                &pending.candidate.settings,
                &secret,
                code,
                &pending.verifier,
                &pending.nonce,
            )
            .await?;
        let web_origin = &pending.candidate.settings.web_origin;
        if let Some(ref purpose_key) = pending.reauth_purpose {
            complete_reauth(&pool, &pending, purpose_key, identity, &context).await?;
            let id = pending.reauth_nonce.as_deref().unwrap_or("");
            Ok((
                format!("{web_origin}{REAUTH_COMPLETE_PATH}?status=ok&id={id}"),
                None,
            ))
        } else if let Some(invitation) = pending.invitation {
            let purpose =
                complete_invitation(&pool, &pending, invitation, identity, &context).await?;
            let next = match (purpose.as_str(), pending.return_path.as_str()) {
                (TRIAL, "/setting/sso") => "/setting/sso?oidc=trial_passed",
                (TRIAL, _) => "/user/security?oidc=trial_passed",
                (BIND, "/setting/sso") => "/setting/sso?oidc=pilot_bound",
                _ => "/user/security?oidc=bound",
            };
            Ok((format!("{web_origin}{next}"), None))
        } else {
            let login = make_session(&pool, &pending, identity, &req, &context).await?;
            if !login.totp {
                crate::handlers::user::queue_login_notification(
                    pool.get_ref().clone(),
                    config.encrypt_key.clone(),
                    login.user_id,
                    login.username.clone(),
                    crate::client_ip::display_ip(crate::client_ip::request_ip(&req))
                        .unwrap_or_default(),
                    crate::client_device::parse_from_request(&req).summary,
                    crate::client_device::request_user_agent(&req),
                );
            }
            Ok((format!("{web_origin}/login?oidc=complete"), Some(login)))
        }
    }
    .await;
    match result {
        Ok((url, session)) => {
            let mut response = redirect_builder(&url);
            if let Some(cookie) = expired {
                response.cookie(cookie);
            }
            if let Some(cookie) = expired_reauth_ctx {
                response.cookie(cookie);
            }
            if let Some(session) = session {
                let (session, csrf) = crate::handlers::user::session_cookies(
                    &req,
                    &session.session,
                    &session.csrf,
                    session.ttl,
                );
                response.cookie(session).cookie(csrf);
            }
            response.finish()
        }
        Err(error) => {
            let mut event = AuditEvent::anonymous("authentication", "auth.oidc", "denied");
            event.reason_code = Some(error.code.to_owned());
            audit::write_standalone(&pool, &context, &event).await;
            let finish_redirect = |location: &str| {
                let mut response = redirect_builder(location);
                if let Some(cookie) = expired {
                    response.cookie(cookie);
                }
                if let Some(cookie) = expired_reauth_ctx {
                    response.cookie(cookie);
                }
                response.finish()
            };
            if let Some((origin, id)) = reauth_error_prefix {
                return finish_redirect(&format!(
                    "{origin}{REAUTH_COMPLETE_PATH}?status=error&code={}&id={id}",
                    error.code
                ));
            }
            if let Some(ctx_id) = reauth_ctx {
                let id_param = if valid_token(&ctx_id) {
                    format!("&id={ctx_id}")
                } else {
                    String::new()
                };
                return finish_redirect(&provider.completion_url(&format!(
                    "{REAUTH_COMPLETE_PATH}?status=error&code={}{id_param}",
                    error.code
                )));
            }
            let path = local_return.unwrap_or(match error.code {
                "oidc_invitation_invalid" => "/login?oidc=invitation_invalid",
                "oidc_profile_required" => "/login?oidc=profile_required",
                "oidc_email_required" => "/login?oidc=email_required",
                "oidc_account_conflict" => "/login?oidc=account_conflict",
                _ => "/login?oidc=failed",
            });
            finish_redirect(&provider.completion_url(path))
        }
    }
}

pub(super) async fn complete_reauth(
    pool: &Pool,
    pending: &Pending,
    purpose_key: &str,
    identity: Identity,
    context: &AuditContext,
) -> Result<()> {
    let Some(local_session_id) = pending.local_session else {
        return Err(denied());
    };
    let Some(generation) = pending.generation else {
        return Err(denied());
    };
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let active_ok = tx
        .query_opt(
            "SELECT 1 FROM sso_activation WHERE singleton AND active_revision=$1 AND generation=$2",
            &[&pending.candidate.revision, &generation],
        )
        .await?
        .is_some();
    if !active_ok {
        return Err(denied());
    }
    let row = tx
        .query_opt(
            "SELECT s.id, s.token, s.oidc_auth_time,
                    u.id AS user_id, u.username, u.role, u.email, u.limit_login, COALESCE(u.enable_2fa, FALSE) AS enable_2fa,
                    i.issuer, i.subject
             FROM session s
             JOIN users u ON u.id=s.user_id
             JOIN oidc_identity i ON i.id=s.oidc_identity_id AND i.user_id=s.user_id
             WHERE s.id=$1 AND s.is_enable AND s.deleted_at IS NULL AND s.totp_verify_successful
               AND s.create_time+s.ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000
               AND u.disabled_at IS NULL AND u.deleted_at IS NULL AND NOT u.limit_login
               AND u.role BETWEEN 1 AND 4 AND i.revoked_at IS NULL
             FOR UPDATE OF s",
            &[&local_session_id],
        )
        .await?
        .ok_or_else(denied)?;
    let expected_issuer: &str = row.get("issuer");
    let expected_subject: &str = row.get("subject");
    if expected_issuer != pending.candidate.settings.issuer || expected_subject != identity.subject
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "oidc_identity_mismatch",
            "企业单点登录账号与当前登录会话不一致",
        ));
    }
    let auth_time = validate_reauth_auth_time(
        identity.auth_time,
        pending.created_at_epoch,
        row.get("oidc_auth_time"),
    )?;
    let user_id: i32 = row.get("user_id");
    let session_token: &str = row.get("token");
    if purpose_key == "console" {
        let session_hash = crate::open_api::fingerprint(session_token.as_bytes());
        tx.execute(
            "INSERT INTO api_console_verification(session_hash,user_id,expires_at)
             VALUES($1,$2,clock_timestamp()+INTERVAL '5 minutes')
             ON CONFLICT(session_hash) DO UPDATE SET expires_at=EXCLUDED.expires_at",
            &[&session_hash, &user_id],
        )
        .await?;
        tx.execute(
            "UPDATE session SET oidc_auth_time=GREATEST(COALESCE(oidc_auth_time,0),$2) WHERE id=$1",
            &[&local_session_id, &auth_time],
        )
        .await?;
    } else if let Some(purpose) = Purpose::from_name(purpose_key) {
        tx.execute(
            &format!(
                "UPDATE session SET {}=clock_timestamp()+INTERVAL '5 minutes',
                    oidc_auth_time=GREATEST(COALESCE(oidc_auth_time,0),$2)
                 WHERE id=$1",
                purpose.column()
            ),
            &[&local_session_id, &auth_time],
        )
        .await?;
    } else {
        return Err(denied());
    }
    let user = UserBaseI {
        id: user_id,
        username: row.get("username"),
        role: row.get("role"),
        email: row.get("email"),
        limit_login: row.get("limit_login"),
        enable_2fa: row.get("enable_2fa"),
    };
    let mut event = AuditEvent::user(
        "user_security",
        "user.account_verification",
        "success",
        &user,
    );
    event.response_status = Some(200);
    event.metadata = json!({"purpose": purpose_key, "method": "oidc_reauth"});
    audit::write(&tx, context, &event)
        .await
        .map_err(|_| ApiError::unavailable())?;
    tx.commit().await?;
    Ok(())
}

fn validate_reauth_auth_time(
    auth_time: Option<i64>,
    tx_created_at_epoch: i64,
    previous_auth_time: Option<i64>,
) -> Result<i64> {
    let auth_time = auth_time.ok_or_else(|| {
        ApiError::new(
            StatusCode::FORBIDDEN,
            "oidc_auth_time_missing",
            "身份提供方未返回认证时间（auth_time），无法用于敏感操作重新验证",
        )
    })?;
    if auth_time < tx_created_at_epoch - REAUTH_AUTH_TIME_SKEW_SECONDS
        || previous_auth_time.is_some_and(|prev| {
            tx_created_at_epoch > prev + REAUTH_AUTH_TIME_SKEW_SECONDS && auth_time <= prev
        })
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "oidc_auth_time_stale",
            "身份提供方未执行新的身份认证，请重试",
        ));
    }
    Ok(auth_time)
}

pub(super) async fn complete_invitation(
    pool: &Pool,
    pending: &Pending,
    invitation: Uuid,
    identity: Identity,
    context: &AuditContext,
) -> Result<String> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    lifecycle::config_lock(&tx).await?;
    let row = tx
        .query_opt(
            "SELECT i.user_id FROM oidc_invitation i JOIN users u ON u.id=i.user_id
         WHERE i.id=$1 AND u.role BETWEEN 1 AND 4 AND NOT u.limit_login AND u.disabled_at IS NULL
           AND u.deleted_at IS NULL AND NULLIF(btrim(u.username),'') IS NOT NULL FOR UPDATE OF u",
            &[&invitation],
        )
        .await?
        .ok_or_else(denied)?;
    let user_id: i32 = row.get(0);
    if tx.query_opt(
        "SELECT id FROM session WHERE id=$1 AND user_id=$2 AND is_enable AND deleted_at IS NULL
         AND totp_verify_successful AND create_time+ttl::BIGINT*1000>EXTRACT(EPOCH FROM clock_timestamp())*1000 FOR UPDATE",
        &[&pending.local_session,&user_id],
    ).await?.is_none() { return Err(denied()); }
    let row = tx
        .query_opt(
            "UPDATE oidc_invitation SET completed_at=NOW()
         WHERE id=$1 AND revision=$2 AND secret_version=$3 AND expires_at>NOW()
           AND started_at IS NOT NULL AND completed_at IS NULL
           AND (active_generation IS NULL OR active_generation=(
               SELECT generation FROM sso_activation WHERE singleton AND active_revision=$2
           )) RETURNING purpose",
            &[
                &invitation,
                &pending.candidate.revision,
                &pending.candidate.secret_version,
            ],
        )
        .await?
        .ok_or_else(denied)?;
    let purpose: String = row.get(0);
    let action = if purpose == BIND {
        let email = identity
            .email
            .as_deref()
            .ok_or_else(super::provider::email_required)?;
        let row = tx.query_opt(
            "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES($1,$2,$3)
             ON CONFLICT(issuer,subject) DO UPDATE SET revoked_at=NULL WHERE oidc_identity.user_id=EXCLUDED.user_id
             RETURNING id",
            &[&user_id,&pending.candidate.settings.issuer,&identity.subject],
        ).await.map_err(|error| {
            if error.code() == Some(&tokio_postgres::error::SqlState::UNIQUE_VIOLATION) { denied() } else { error.into() }
        })?;
        if row.is_none() {
            return Err(denied());
        }
        tx.execute(
            "UPDATE users SET email=$2,update_at=NOW() WHERE id=$1 AND NULLIF(btrim(email),'') IS NULL",
            &[&user_id,&email],
        ).await?;
        "auth.oidc_bind"
    } else {
        let identity_id: i64 = tx.query_opt(
            "SELECT id FROM oidc_identity WHERE user_id=$1 AND issuer=$2 AND subject=$3 AND revoked_at IS NULL",
            &[&user_id,&pending.candidate.settings.issuer,&identity.subject],
        ).await?.ok_or_else(lifecycle::pilot_binding_required)?.get(0);
        tx.execute(
            "UPDATE oidc_invitation SET trial_identity_id=$2 WHERE id=$1",
            &[&invitation, &identity_id],
        )
        .await?;
        "auth.oidc_trial"
    };
    let mut event = AuditEvent::anonymous("authentication", action, "success")
        .resource("user", user_id.to_string());
    event.actor_type = "user".into();
    event.actor_id = Some(user_id.to_string());
    event.metadata = json!({"revision":pending.candidate.revision});
    audit::write(&tx, context, &event).await?;
    tx.commit().await?;
    Ok(purpose)
}

pub(super) struct LocalLogin {
    pub(super) session: String,
    pub(super) csrf: String,
    ttl: i32,
    totp: bool,
    user_id: i32,
    username: String,
}

pub(super) async fn make_session(
    pool: &Pool,
    pending: &Pending,
    identity: Identity,
    req: &HttpRequest,
    context: &AuditContext,
) -> Result<LocalLogin> {
    let mut client = pool.get().await?;
    let tx = client.transaction().await?;
    let issuer = &pending.candidate.settings.issuer;
    let client_id = &pending.candidate.settings.client_id;
    super::logout::check_login(&tx, issuer, client_id, &identity).await?;
    lifecycle::config_lock(&tx).await?;
    let active = lifecycle::active(&tx).await?.ok_or_else(denied)?;
    if Some(active.generation) != pending.generation
        || active.candidate.revision != pending.candidate.revision
    {
        return Err(denied());
    }
    let account = registration::linked_account(&tx, issuer, &identity.subject).await?;
    let account = if let Some(invitation) = pending.registration_invitation {
        if account.is_some() {
            return Err(registration::invalid_invitation());
        }
        let email = identity
            .email
            .as_deref()
            .ok_or_else(super::provider::email_required)?;
        registration::redeem(&tx, invitation, active.generation, email).await?;
        registration::provision(&tx, issuer, &identity, email, context).await?
    } else if let Some(account) = account {
        if tx
            .query_opt(
                "SELECT id FROM oidc_identity WHERE id=$1 AND revoked_at IS NULL",
                &[&account.identity_id],
            )
            .await?
            .is_none()
        {
            return Err(denied());
        }
        account
    } else if let Some(account) =
        super::scim::claim_unlinked_account(&tx, issuer, &identity, context).await?
    {
        account
    } else if active.candidate.settings.registration_mode == super::RegistrationMode::Automatic {
        let email = identity
            .email
            .as_deref()
            .ok_or_else(super::provider::email_required)?;
        registration::provision(&tx, issuer, &identity, email, context).await?
    } else {
        return Err(denied());
    };
    let user_id = account.id;
    let identity_id = account.identity_id;
    let policy = crate::login_allowlist::read_policy(&tx, user_id, false)
        .await
        .map_err(|_| denied())?
        .ok_or_else(denied)?;
    let allow = policy.effective().map_err(|_| denied())?;
    if !crate::login_allowlist::login_ip_is_allowed(&allow, crate::client_ip::request_ip(req)) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "login_ip_not_allowlisted",
            "当前 IP 不在该账号的登录白名单中",
        ));
    }
    let ttl = crate::admin::session_ttl_seconds(&tx)
        .await
        .map_err(|_| ApiError::unavailable())?
        .min(pending.candidate.settings.session_ttl_seconds as i32);
    let username = account.username;
    let totp = account.totp;
    let verified_email = identity.email.as_deref().filter(|_| account.sso_only);
    let pending_email = verified_email.filter(|_| totp);
    let (session, csrf) = crate::login::create_session_material(ttl, &username)
        .map_err(|_| ApiError::unavailable())?;
    insert_session(
        &tx,
        &session,
        &csrf,
        user_id,
        identity_id,
        &identity,
        client_id,
        totp,
        &pending.return_path,
        pending_email,
    )
    .await?;
    let mut event = AuditEvent::anonymous("authentication", "auth.oidc", "success")
        .resource("user", user_id.to_string());
    event.actor_type = "user".into();
    event.actor_id = Some(user_id.to_string());
    event.metadata = json!({"revision":pending.candidate.revision,"totp_required":totp});
    audit::write(&tx, context, &event).await?;
    if !totp {
        if let Some(email) = verified_email {
            super::email::refresh(&tx, context, user_id, email, identity.issued_at).await?;
        }
        let request_device = crate::client_device::parse_from_request(req);
        crate::handlers::login_record::record_completed_login_in_transaction(
            &tx,
            context,
            user_id,
            &username,
            "oidc",
            Some(&request_device),
        )
        .await
        .map_err(|_| ApiError::unavailable())?;
    }
    tx.commit().await?;
    Ok(LocalLogin {
        session: session.session,
        csrf,
        ttl,
        totp,
        user_id,
        username,
    })
}

#[allow(clippy::too_many_arguments)]
async fn insert_session(
    tx: &Transaction<'_>,
    session: &crate::login::SessionInfo<'_>,
    csrf: &str,
    user_id: i32,
    identity_id: i64,
    identity: &Identity,
    client_id: &str,
    totp: bool,
    return_path: &str,
    pending_email: Option<&str>,
) -> Result<()> {
    let pending_email_issued_at = pending_email.map(|_| identity.issued_at);
    tx.execute(
        "INSERT INTO session(user_id,token,csrf_token,ttl,totp_verify_successful,create_time,oidc_identity_id,oidc_sid,oidc_auth_time,oidc_return_path,oidc_client_id,oidc_pending_email,oidc_pending_email_issued_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
        &[&user_id,&session.session,&csrf,&session.ttl,&!totp,&session.create_time,&identity_id,&identity.sid,&identity.auth_time,&return_path,&client_id,&pending_email,&pending_email_issued_at],
    ).await?;
    Ok(())
}

fn redirect_builder(location: &str) -> actix_web::HttpResponseBuilder {
    let mut response = HttpResponse::SeeOther();
    response
        .insert_header((header::LOCATION, location))
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((header::REFERRER_POLICY, "no-referrer"));
    response
}

fn redirect(location: &str, cookie: Option<Cookie<'static>>) -> HttpResponse {
    let mut response = redirect_builder(location);
    if let Some(cookie) = cookie {
        response.cookie(cookie);
    }
    response.finish()
}

pub(crate) async fn prune(pool: &Pool) -> Result<()> {
    let client = pool.get().await?;
    client.batch_execute(
        "DELETE FROM oidc_login_transaction WHERE state_hash IN
             (SELECT state_hash FROM oidc_login_transaction WHERE expires_at<=NOW() ORDER BY expires_at LIMIT 1000);
         DELETE FROM oidc_request_limit WHERE (ip,bucket) IN
             (SELECT ip,bucket FROM oidc_request_limit WHERE bucket<NOW()-INTERVAL '5 minutes' ORDER BY bucket LIMIT 1000);
         DELETE FROM oidc_registration_invitation WHERE id IN
             (SELECT id FROM oidc_registration_invitation WHERE expires_at<NOW()-INTERVAL '30 days' ORDER BY expires_at LIMIT 1000);
         DELETE FROM oidc_logout_event WHERE (issuer,jwt_id) IN
             (SELECT issuer,jwt_id FROM oidc_logout_event WHERE expires_at<=NOW() ORDER BY expires_at LIMIT 1000);
         DELETE FROM oidc_invitation WHERE id IN (SELECT i.id FROM oidc_invitation i
             WHERE i.expires_at<NOW()-INTERVAL '1 day' AND i.completed_at IS NULL
               AND NOT EXISTS (SELECT 1 FROM oidc_login_transaction t WHERE t.invitation_id=i.id)
             ORDER BY i.expires_at LIMIT 1000);",
    ).await?;
    Ok(())
}

#[cfg(test)]
mod reauth_tests {
    use super::validate_reauth_auth_time;

    #[test]
    fn reauth_auth_time_requires_present_and_fresh_authentication() {
        assert_eq!(
            validate_reauth_auth_time(None, 1_000, None)
                .unwrap_err()
                .code,
            "oidc_auth_time_missing"
        );
        assert_eq!(
            validate_reauth_auth_time(Some(900), 1_000, Some(900))
                .unwrap_err()
                .code,
            "oidc_auth_time_stale"
        );
        assert_eq!(
            validate_reauth_auth_time(Some(980), 1_000, Some(980)).unwrap(),
            980
        );
        assert_eq!(
            validate_reauth_auth_time(Some(1_005), 1_000, Some(900)).unwrap(),
            1_005
        );
    }
}
