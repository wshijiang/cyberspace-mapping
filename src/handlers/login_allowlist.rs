use actix_web::{HttpRequest, HttpResponse, Responder, get, put, web};
use cidr::IpCidr;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::admin::UserBaseI;
use crate::audit::{AuditContext, AuditEvent, write as write_audit};
use crate::client_ip::request_ip;
use crate::login_allowlist::{
    LoginIpPolicy, MAX_LOGIN_IP_GROUPS, display_login_allowlist, groups_for_save,
    normalize_login_allowlist, read_policy,
};
use crate::logs::write::error_logs_error;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateLoginAllowlistRequest {
    entries: Vec<String>,
    // Older clients preserve references rather than silently disabling them.
    group_ids: Option<Vec<Uuid>>,
}

fn bad(message: impl ToString) -> HttpResponse {
    HttpResponse::BadRequest().json(json!({"success":false,"message":message.to_string()}))
}
fn failed(
    req: &HttpRequest,
    operation: &str,
    error: &(dyn std::error::Error + 'static),
) -> HttpResponse {
    error_logs_error(req, "LoginIpAllowlistError", operation, error);
    HttpResponse::InternalServerError()
        .json(json!({"success":false,"message":"登录白名单处理失败，请稍后重试"}))
}
async fn read(
    req: &HttpRequest,
    pool: &deadpool_postgres::Pool,
    user_id: i32,
    managed: bool,
) -> HttpResponse {
    let client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return failed(req, "load_login_ip_allowlist", &error),
    };
    match read_policy(&client, user_id, managed).await {
        Ok(Some(policy)) => HttpResponse::Ok().json(policy.response(request_ip(req))),
        Ok(None) => HttpResponse::NotFound().json(json!({"success":false,"message":"用户不存在"})),
        Err(error) => failed(req, "load_login_ip_allowlist", error.as_ref()),
    }
}
async fn save(
    req: &HttpRequest,
    pool: &deadpool_postgres::Pool,
    actor: &UserBaseI,
    user_id: i32,
    body: &UpdateLoginAllowlistRequest,
    managed: bool,
) -> HttpResponse {
    let entries = match normalize_login_allowlist(&body.entries) {
        Ok(entries) => entries,
        Err(error) => return bad(error),
    };
    if body
        .group_ids
        .as_ref()
        .is_some_and(|ids| ids.len() > MAX_LOGIN_IP_GROUPS)
    {
        return bad("登录白名单最多允许 50 个 IP 组");
    }
    let mut client = match pool.get().await {
        Ok(client) => client,
        Err(error) => return failed(req, "save_login_ip_allowlist", &error),
    };
    let tx = match client.transaction().await {
        Ok(tx) => tx,
        Err(error) => return failed(req, "save_login_ip_allowlist", &error),
    };
    let old=match tx.query_opt("SELECT username,login_ip_allowlist,login_ip_group_ids FROM users WHERE id=$1 AND deleted_at IS NULL AND ($2 OR disabled_at IS NULL) FOR UPDATE", &[&user_id,&managed]).await {
        Ok(Some(row))=>row,
        Ok(None)=>return HttpResponse::NotFound().json(json!({"success":false,"message":"用户不存在"})),
        Err(error)=>return failed(req,"read_login_ip_allowlist_for_update",&error),
    };
    let old_entries: Vec<IpCidr> = old.get("login_ip_allowlist");
    let old_ids: Vec<Uuid> = old.get("login_ip_group_ids");
    let group_ids = body
        .group_ids
        .clone()
        .unwrap_or_else(|| old_ids.clone())
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let groups = match groups_for_save(&tx, user_id, &group_ids).await {
        Ok(groups) => groups,
        Err(error) => return failed(req, "resolve_login_ip_groups", error.as_ref()),
    };
    let policy = LoginIpPolicy {
        entries,
        group_ids,
        groups,
    };
    if let Err(error) = policy.effective() {
        return bad(error);
    }
    if let Err(error)=tx.execute("UPDATE users SET login_ip_allowlist=$2,login_ip_group_ids=$3,update_at=NOW() WHERE id=$1", &[&user_id,&policy.entries,&policy.group_ids]).await {return failed(req,"save_login_ip_allowlist",&error)}
    let mut event = AuditEvent::user(
        "user_security",
        if managed {
            "admin.user_login_ip_allowlist_update"
        } else {
            "user.login_ip_allowlist_update"
        },
        "success",
        actor,
    )
    .resource("user", user_id.to_string());
    event.response_status = Some(200);
    event.changes = Some(
        json!({"username":old.get::<_,String>("username"),"login_ip_allowlist":{"old":display_login_allowlist(&old_entries),"new":display_login_allowlist(&policy.entries)},"login_ip_group_ids":{"old":old_ids,"new":policy.group_ids}}),
    );
    if let Err(error) = write_audit(&tx, &AuditContext::from_request(req), &event).await {
        return failed(req, "audit_login_ip_allowlist_update", &error);
    }
    if let Err(error) = tx.commit().await {
        return failed(req, "commit_login_ip_allowlist_update", &error);
    }
    HttpResponse::Ok().json(policy.response(request_ip(req)))
}
#[get("/api/user/security/login-ip-allowlist")]
pub(crate) async fn get_login_ip_allowlist(
    req: HttpRequest,
    pool: web::Data<deadpool_postgres::Pool>,
    user: UserBaseI,
) -> impl Responder {
    read(&req, &pool, user.id, false).await
}
#[put("/api/user/security/login-ip-allowlist")]
pub(crate) async fn update_login_ip_allowlist(
    req: HttpRequest,
    pool: web::Data<deadpool_postgres::Pool>,
    user: UserBaseI,
    body: web::Json<UpdateLoginAllowlistRequest>,
) -> impl Responder {
    save(&req, &pool, &user, user.id, &body, false).await
}
#[get("/api/admin/users/{user_id}/login-ip-allowlist")]
pub(crate) async fn get_managed_login_ip_allowlist(
    req: HttpRequest,
    pool: web::Data<deadpool_postgres::Pool>,
    actor: UserBaseI,
    user_id: web::Path<i32>,
) -> impl Responder {
    if actor.role != 1 {
        return HttpResponse::Forbidden()
            .json(json!({"success":false,"message":"仅管理员可以管理用户"}));
    }
    read(&req, &pool, user_id.into_inner(), true).await
}
#[put("/api/admin/users/{user_id}/login-ip-allowlist")]
pub(crate) async fn update_managed_login_ip_allowlist(
    req: HttpRequest,
    pool: web::Data<deadpool_postgres::Pool>,
    actor: UserBaseI,
    user_id: web::Path<i32>,
    body: web::Json<UpdateLoginAllowlistRequest>,
) -> impl Responder {
    if actor.role != 1 {
        return HttpResponse::Forbidden()
            .json(json!({"success":false,"message":"仅管理员可以管理用户"}));
    }
    save(&req, &pool, &actor, user_id.into_inner(), &body, true).await
}
