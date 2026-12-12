use super::{Input, Kind, Result, store};
use crate::{admin::UserBaseI, audit::AuditContext};
use actix_web::{HttpRequest, HttpResponse, web};
use deadpool_postgres::Pool;
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

fn respond<T: serde::Serialize>(result: Result<T>) -> HttpResponse {
    match result {
        Ok(data) => HttpResponse::Ok().json(json!({"success":true,"data":data})),
        Err(error) => HttpResponse::build(error.status)
            .json(json!({"success":false,"code":error.code,"message":error.message})),
    }
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Query {
    kind: Option<Kind>,
    search: String,
    limit: Option<i64>,
    offset: i64,
    preview_limit: Option<i32>,
}
impl Query {
    fn bounds(&self) -> Result<(i64, i64)> {
        let limit = self.limit.unwrap_or(20);
        if !(1..=100).contains(&limit)
            || !(0..=1000000).contains(&self.offset)
            || self.search.chars().count() > 80
            || !(1..=50).contains(&self.preview_limit.unwrap_or(3))
        {
            return Err(super::Error::bad("分页或搜索参数超出限制"));
        }
        Ok((limit, self.offset))
    }
}
async fn list(pool: web::Data<Pool>, user: UserBaseI, query: web::Query<Query>) -> HttpResponse {
    respond(
        async {
            let (limit, offset) = query.bounds()?;
            store::list(
                &pool,
                &user,
                query.kind,
                query.search.trim(),
                limit,
                offset,
                query.preview_limit.unwrap_or(3),
            )
            .await
        }
        .await,
    )
}
async fn detail(pool: web::Data<Pool>, user: UserBaseI, id: web::Path<Uuid>) -> HttpResponse {
    respond(store::detail(&pool, &user, *id).await)
}
async fn create(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<Input>,
) -> HttpResponse {
    respond(
        store::save(
            &pool,
            &user,
            None,
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
async fn update(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<Input>,
) -> HttpResponse {
    respond(
        store::save(
            &pool,
            &user,
            Some(*id),
            input.into_inner(),
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    expected_revision: i64,
}
async fn delete(
    req: HttpRequest,
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    input: web::Json<Revision>,
) -> HttpResponse {
    respond(
        store::delete(
            &pool,
            &user,
            *id,
            input.expected_revision,
            &AuditContext::from_request(&req),
        )
        .await,
    )
}
async fn users(pool: web::Data<Pool>, user: UserBaseI, query: web::Query<Query>) -> HttpResponse {
    respond(
        async {
            let (limit, offset) = query.bounds()?;
            store::users(&pool, &user, None, query.search.trim(), limit, offset).await
        }
        .await,
    )
}
async fn asns(
    req: HttpRequest,
    data: web::Data<crate::task_generation::GenerationData>,
    user: UserBaseI,
    query: web::Query<Query>,
) -> HttpResponse {
    respond(
        async {
            let (limit, offset) = query.bounds()?;
            super::asn::search(
                &req,
                data,
                &user,
                query.search.trim(),
                limit as usize,
                offset as usize,
            )
            .await
        }
        .await,
    )
}
async fn members(
    pool: web::Data<Pool>,
    user: UserBaseI,
    id: web::Path<Uuid>,
    query: web::Query<Query>,
) -> HttpResponse {
    respond(
        async {
            let (limit, offset) = query.bounds()?;
            store::users(&pool, &user, Some(*id), query.search.trim(), limit, offset).await
        }
        .await,
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    kind: Kind,
    ids: Vec<Uuid>,
}
async fn resolve(
    pool: web::Data<Pool>,
    user: UserBaseI,
    input: web::Json<Selection>,
) -> HttpResponse {
    respond(store::resolve(&pool, &user, input.kind, &input.ids).await)
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(web::scope("/api/config-groups")
        .app_data(web::JsonConfig::default().limit(2 * 1024 * 1024).error_handler(|_,_| {
            actix_web::error::InternalError::from_response("invalid_group_payload",HttpResponse::BadRequest().json(json!({"success":false,"code":"invalid_group_payload","message":"组请求格式无效或超过 2 MiB"}))).into()
        }))
        .route("",web::get().to(list)).route("",web::post().to(create))
        .route("/user-options",web::get().to(users)).route("/asn-options",web::get().to(asns)).route("/resolve",web::post().to(resolve))
        .route("/{id}",web::get().to(detail)).route("/{id}",web::put().to(update)).route("/{id}",web::delete().to(delete))
        .route("/{id}/users",web::get().to(members)));
}
