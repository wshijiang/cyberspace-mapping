use actix_web::{HttpRequest, http::StatusCode, web};
use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::{GenericClient, Pool, Transaction};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{ApiError, Policy, Principal, Result, auth, catalog::Endpoint, console, request_id};
use crate::admin::UserBaseI;
use crate::sso::provider::Provider;

pub(super) fn operation(endpoint: Endpoint) -> bool {
    endpoint.scope == "metadata:read"
        || matches!(
            (endpoint.method, endpoint.path),
            (
                "POST",
                "/assets/search" | "/assets/search/validate" | "/assets/lookup"
            ) | (
                "GET",
                "/assets/{ip}"
                    | "/assets/{ip}/ports"
                    | "/assets/{ip}/services"
                    | "/assets/{ip}/tls"
            )
        )
}

pub(super) fn insufficient_scope() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "insufficient_scope",
        "OAuth 令牌缺少所需权限",
    )
}

pub(super) async fn authenticate(
    req: &HttpRequest,
    pool: &Pool,
    token: &str,
) -> Result<(Principal, Vec<String>)> {
    let provider = req
        .app_data::<web::Data<Provider>>()
        .ok_or_else(auth::unauthorized)?;
    let configuration = provider.oauth_config().ok_or_else(auth::unauthorized)?;
    let claims = provider.machine_claims(token).await?;
    let connection = pool.get().await?;
    let row = connection
        .query_opt(
            "SELECT credential_id FROM api_oauth_binding WHERE issuer=$1 AND audience=$2
         AND external_client_id=$3 AND machine_subject=$4 AND status='active' AND expires_at>NOW()",
            &[
                &configuration.issuer,
                &configuration.audience,
                &claims.client_id,
                &claims.subject,
            ],
        )
        .await?
        .ok_or_else(auth::unauthorized)?;
    let id: Uuid = row.get(0);
    drop(connection);
    let (mut principal, _, ranges) = auth::load(pool, id).await?;
    if !principal.oauth || principal.environment != "sandbox" {
        return Err(auth::unauthorized());
    }
    principal
        .scopes
        .retain(|scope| claims.scope.iter().any(|allowed| allowed == scope));
    if principal.scopes.is_empty() {
        return Err(insufficient_scope());
    }
    Ok((principal, ranges))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestBinding {
    external_client_id: String,
    machine_subject: String,
    scopes: Vec<String>,
    #[serde(default)]
    ip_allowlist: Vec<String>,
    expires_days: i64,
    expected_revision: i64,
}

fn record(row: &tokio_postgres::Row) -> Value {
    json!({
        "id":row.get::<_,Uuid>("id"),
        "credential_id":row.get::<_,Option<Uuid>>("credential_id"),
        "issuer":row.get::<_,String>("issuer"),
        "audience":row.get::<_,String>("audience"),
        "external_client_id":row.get::<_,String>("external_client_id"),
        "machine_subject":row.get::<_,String>("machine_subject"),
        "status":row.get::<_,String>("status"),
        "revision":row.get::<_,i64>("revision"),
        "scopes":row.get::<_,Vec<String>>("scopes"),
        "ip_allowlist":row.get::<_,Vec<String>>("ip_allowlist"),
        "expires_at":row.get::<_,DateTime<Utc>>("expires_at"),
    })
}

pub(super) async fn list(client: &(impl GenericClient + Sync), application: i32) -> Result<Value> {
    let rows = client
        .query(
            "SELECT * FROM api_oauth_binding WHERE client_id=$1 ORDER BY created_at DESC LIMIT 100",
            &[&application],
        )
        .await?;
    Ok(json!({"items":rows.iter().map(record).collect::<Vec<_>>() }))
}

pub(super) async fn submit(
    req: &HttpRequest,
    tx: &Transaction<'_>,
    application: &tokio_postgres::Row,
    user: &UserBaseI,
    input: &Value,
) -> Result<Value> {
    let config = req
        .app_data::<web::Data<Provider>>()
        .and_then(|provider| provider.oauth_config())
        .ok_or_else(|| ApiError::bad("此部署尚未配置开放 API OAuth"))?;
    let mut input: RequestBinding =
        serde_json::from_value(input.clone()).map_err(|_| ApiError::bad("OAuth 绑定字段无效"))?;
    if application.get::<_, String>("environment") != "sandbox"
        || application.get::<_, String>("status") != "active"
    {
        return Err(ApiError::bad("OAuth 试点需要已审批且启用的沙箱应用"));
    }
    if input.expected_revision != application.get::<_, i64>("version") {
        return Err(conflict());
    }
    if !valid_identity(&input.external_client_id)
        || !valid_identity(&input.machine_subject)
        || !(1..=365).contains(&input.expires_days)
        || input.ip_allowlist.len() > 64
        || input
            .ip_allowlist
            .iter()
            .any(|ip| ip.parse::<ipnet::IpNet>().is_err())
    {
        return Err(ApiError::bad("机器身份、有效期或来源范围无效"));
    }
    let policy: Policy =
        serde_json::from_value(application.get("policy")).map_err(|_| ApiError::unavailable())?;
    input.scopes.sort();
    input.scopes.dedup();
    if input.scopes.is_empty()
        || input.scopes.iter().any(|scope| {
            !policy.scopes.contains(scope)
                || !super::catalog::ENDPOINTS
                    .iter()
                    .any(|endpoint| operation(*endpoint) && endpoint.scope == scope)
        })
    {
        return Err(ApiError::forbidden());
    }
    let pk: i32 = application.get("id");
    let active: i64 = tx.query_one("SELECT COUNT(*) FROM api_oauth_binding WHERE client_id=$1 AND status<>'revoked' AND expires_at>NOW()", &[&pk]).await?.get(0);
    if active >= 20 {
        return Err(ApiError::bad("每个应用最多 20 个未撤销的 OAuth 绑定"));
    }
    let id = Uuid::now_v7();
    let expires = Utc::now() + Duration::days(input.expires_days);
    let row = tx.query_opt(
        "INSERT INTO api_oauth_binding(id,client_id,issuer,audience,external_client_id,machine_subject,scopes,ip_allowlist,expires_at,requested_by,requested_policy_revision)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING RETURNING *",
        &[&id,&pk,&config.issuer,&config.audience,&input.external_client_id,&input.machine_subject,&input.scopes,&input.ip_allowlist,&expires,&user.id,&application.get::<_,i64>("revision")],
    ).await?.ok_or_else(conflict)?;
    auth::audit(
        tx,
        Some(pk),
        "user",
        &user.id.to_string(),
        "oauth.binding_request",
        Some(&id.to_string()),
        Some(request_id(req)),
        &json!({"scopes":input.scopes}),
    )
    .await?;
    Ok(record(&row))
}

pub(super) async fn change(
    req: &HttpRequest,
    tx: &Transaction<'_>,
    application: &tokio_postgres::Row,
    user: &UserBaseI,
    id: Uuid,
    approve: bool,
    input: &Value,
) -> Result<Value> {
    console::allowed_keys(input, &["expected_revision"])?;
    let pk: i32 = application.get("id");
    let binding = tx
        .query_opt(
            "SELECT * FROM api_oauth_binding WHERE id=$1 AND client_id=$2 FOR UPDATE",
            &[&id, &pk],
        )
        .await?
        .ok_or_else(ApiError::missing)?;
    let revision: i64 = binding.get("revision");
    if input["expected_revision"].as_i64() != Some(revision) {
        return Err(conflict());
    }
    let status: String = binding.get("status");
    let mut credential: Option<Uuid> = binding.get("credential_id");
    if approve {
        if status != "pending"
            || application.get::<_, String>("status") != "active"
            || application.get::<_, i64>("revision")
                != binding.get::<_, i64>("requested_policy_revision")
            || binding.get::<_, DateTime<Utc>>("expires_at") <= Utc::now()
        {
            return Err(conflict());
        }
        let config = req
            .app_data::<web::Data<Provider>>()
            .and_then(|provider| provider.oauth_config())
            .ok_or_else(ApiError::unavailable)?;
        if config.issuer != binding.get::<_, String>("issuer")
            || config.audience != binding.get::<_, String>("audience")
        {
            return Err(conflict());
        }
        let id = Uuid::now_v7();
        tx.execute(
            "INSERT INTO api_credential(id,client_id,name,auth_kind,scopes,ip_allowlist,expires_at) VALUES($1,$2,$3,'oauth',$4,$5,$6)",
            &[&id,&pk,&binding.get::<_,String>("external_client_id"),&binding.get::<_,Vec<String>>("scopes"),&binding.get::<_,Vec<String>>("ip_allowlist"),&binding.get::<_,DateTime<Utc>>("expires_at")],
        ).await?;
        credential = Some(id);
    } else if let Some(credential) = credential {
        tx.execute("UPDATE api_credential SET revoked_at=COALESCE(revoked_at,NOW()) WHERE id=$1 AND auth_kind='oauth'",&[&credential]).await?;
    }
    let next = tx.query_one(
        "UPDATE api_oauth_binding SET credential_id=$2,status=$3,approved_by=CASE WHEN $3='active' THEN $4 ELSE approved_by END,revision=revision+1,updated_at=NOW() WHERE id=$1 RETURNING *",
        &[&id,&credential,&if approve {"active"}else{"revoked"},&user.id],
    ).await?;
    let action = if approve {
        "oauth.binding_approve"
    } else {
        "oauth.binding_revoke"
    };
    auth::audit(
        tx,
        Some(pk),
        "user",
        &user.id.to_string(),
        action,
        Some(&id.to_string()),
        Some(request_id(req)),
        &json!({"revision":revision+1}),
    )
    .await?;
    Ok(record(&next))
}

fn valid_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.trim() == value
        && !value.chars().any(char::is_control)
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "revision_conflict",
        "应用或 OAuth 绑定已变更，请重新加载",
    )
}
