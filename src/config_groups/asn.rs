use super::{Error, Kind, Result, authorize};
use crate::{admin::UserBaseI, maxmind::AsnPage, task_generation::GenerationData};
use actix_web::{HttpRequest, web};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

// Cold decoding and warm matching both stay off HTTP workers. The permit is
// owned by the blocking closure, so cancellation cannot release active capacity.
static SEARCH_GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(super) async fn search(
    req: &HttpRequest,
    data: web::Data<GenerationData>,
    user: &UserBaseI,
    query: &str,
    limit: usize,
    offset: usize,
) -> Result<AsnPage> {
    authorize(user, Kind::Asn)?;
    let started = std::time::Instant::now();
    let permit = SEARCH_GATE
        .get_or_init(|| Arc::new(Semaphore::new(2)))
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| unavailable("ASN 搜索暂不可用，仍可直接输入 ASN 号码"))?;
    let admission_ms = started.elapsed().as_secs_f64() * 1000.0;
    // Acquire the latest snapshot after waiting, rather than retaining old ones in the queue.
    let snapshot = data.get().await;
    let query = query.to_owned();
    let enqueued = std::time::Instant::now();
    let (result, blocking_queue_ms, computation_ms) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let blocking_queue_ms = enqueued.elapsed().as_secs_f64() * 1000.0;
        let computation = std::time::Instant::now();
        let result = snapshot.search_asns(&query, limit, offset);
        (
            result,
            blocking_queue_ms,
            computation.elapsed().as_secs_f64() * 1000.0,
        )
    })
    .await
    .map_err(|_| unavailable("ASN 搜索暂不可用，仍可直接输入 ASN 号码"))?;
    tracing::debug!(event="AsnOptionsSearchCompleted",request_id=%crate::logs::write::request_id(req),admission_ms,blocking_queue_ms,computation_ms,elapsed_ms=started.elapsed().as_secs_f64()*1000.0,success=result.is_ok());
    result.map_err(|message| unavailable(&message))
}
fn unavailable(message: &str) -> Error {
    Error {
        status: actix_web::http::StatusCode::SERVICE_UNAVAILABLE,
        code: "asn_search_unavailable",
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maxmind::MaxMindState;
    use actix_web::{App, HttpMessage, dev::Service, test};

    #[actix_web::test]
    async fn http_bounds_roles_and_missing_mmdb_are_explicit() {
        let directory = tempfile::tempdir().unwrap();
        let data = web::Data::new(GenerationData::new(
            directory.path(),
            web::Data::new(MaxMindState::from_directory(directory.path())),
        ));
        let app = test::init_service(
            App::new()
                .app_data(data)
                .wrap_fn(|req, service| {
                    let role = if req.headers().contains_key("x-test-system") {
                        0
                    } else {
                        2
                    };
                    req.extensions_mut().insert(UserBaseI {
                        id: 2,
                        role,
                        username: "asn-picker-test".into(),
                        email: None,
                        limit_login: false,
                        enable_2fa: false,
                    });
                    service.call(req)
                })
                .configure(crate::config_groups::configure),
        )
        .await;
        let empty = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options")
                .to_request(),
        )
        .await;
        assert_eq!(empty.status(), 503);
        let body: serde_json::Value = test::read_body_json(empty).await;
        assert_eq!(body["code"], "asn_search_unavailable");
        let missing = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options?search=cloudflare")
                .to_request(),
        )
        .await;
        assert_eq!(missing.status(), 503);
        let body: serde_json::Value = test::read_body_json(missing).await;
        assert_eq!(body["code"], "asn_search_unavailable");
        let invalid = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options?search=13335&limit=101")
                .to_request(),
        )
        .await;
        assert_eq!(invalid.status(), 400);
        let denied = test::call_service(
            &app,
            test::TestRequest::get()
                .uri("/api/config-groups/asn-options?search=13335")
                .insert_header(("x-test-system", "1"))
                .to_request(),
        )
        .await;
        assert_eq!(denied.status(), 403);
    }
}
