//! Backend-configurable frontend web analytics (Umami, Rybbit, or custom external script).
pub mod config;
pub mod routes;
pub mod settings;

use actix_web::{
    HttpRequest, HttpResponse,
    http::{Method, header},
    web,
};

use config::{CspOrigins, WebAnalyticsConfig};
use settings::{ManagedWebAnalytics, WebAnalyticsState};

pub const PUBLIC_CONFIG_PATH: &str = "/api/web-analytics/public";

pub fn is_public_request(method: &Method, path: &str) -> bool {
    path == PUBLIC_CONFIG_PATH && matches!(*method, Method::GET | Method::HEAD)
}

pub fn request_csp_origins(req: &HttpRequest) -> CspOrigins {
    if let Some(managed) = req.app_data::<web::Data<ManagedWebAnalytics>>() {
        return managed.cached().csp.clone();
    }
    if let Some(state) = req.app_data::<web::Data<WebAnalyticsState>>() {
        return state.csp.clone();
    }
    CspOrigins::default()
}

async fn public_config(req: HttpRequest) -> HttpResponse {
    let public = if let Some(managed) = req.app_data::<web::Data<ManagedWebAnalytics>>() {
        match managed.fresh().await {
            Ok(state) => state.public.clone(),
            Err(_) => managed.cached().public.clone(),
        }
    } else if let Some(state) = req.app_data::<web::Data<WebAnalyticsState>>() {
        state.public.clone()
    } else {
        WebAnalyticsConfig::default().public_config()
    };

    let mut response = HttpResponse::Ok();
    response.insert_header((header::CACHE_CONTROL, "no-store"));
    if req.method() == Method::HEAD {
        response.finish()
    } else {
        response.json(public)
    }
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.configure(routes::configure);
    cfg.service(
        web::resource(PUBLIC_CONFIG_PATH)
            .route(web::get().to(public_config))
            .route(web::head().to(public_config)),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, http::StatusCode, test as actix_test};
    use config::{ProviderKind, UmamiConfig};

    #[actix_web::test]
    async fn public_endpoint_returns_disabled_by_default() {
        let app = actix_test::init_service(App::new().configure(configure)).await;
        let req = actix_test::TestRequest::get()
            .uri(PUBLIC_CONFIG_PATH)
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body: serde_json::Value = actix_test::read_body_json(resp).await;
        assert_eq!(body["provider"], "none");
        assert!(body["script"].is_null());
    }

    #[actix_web::test]
    async fn public_endpoint_returns_configured_umami_script() {
        let mut cfg = WebAnalyticsConfig {
            provider: ProviderKind::Umami,
            track_login_page: true,
            umami: UmamiConfig {
                script_url: "https://umami.example.com/script.js".into(),
                website_id: "site-abc".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        cfg.normalize_and_validate().unwrap();
        let state = web::Data::new(WebAnalyticsState::from_config(cfg));

        let app = actix_test::init_service(App::new().app_data(state).configure(configure)).await;
        let req = actix_test::TestRequest::get()
            .uri(PUBLIC_CONFIG_PATH)
            .to_request();
        let resp = actix_test::call_service(&app, req).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = actix_test::read_body_json(resp).await;
        assert_eq!(body["provider"], "umami");
        assert_eq!(body["track_login_page"], true);
        assert_eq!(body["script"]["src"], "https://umami.example.com/script.js");
    }
}
