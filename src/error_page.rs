//! Unified server-rendered HTML error pages for non-API browser requests.

use std::collections::HashMap;
use std::future::{Ready, ready};
use std::sync::{Arc, Mutex, OnceLock};

use actix_web::{
    Error, HttpRequest, HttpResponse,
    body::{BoxBody, MessageBody},
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::{Method, StatusCode, header},
    web,
};
use futures_util::future::LocalBoxFuture;
use tera::{Context, Tera};
use tracing::{error, warn};

use crate::api_response::is_api_path;
use crate::frontend::accepts_html;
use crate::logs::write::request_id;
use crate::middlewares::hmiddleware::{CONTENT_SECURITY_POLICY, content_security_policy};
use crate::web_support::{APPLICATION_JAVASCRIPT_UTF_8, TEXT_HTML_UTF_8, TemplatesInit};

pub const SCRIPT_PATH: &str = "/_error/error-page.js";
const LOCALE_COOKIE: &str = "network_mapping_locale";
const EMBEDDED_ERROR_TEMPLATE: &str = include_str!("../templates/error.html");
const EMBEDDED_ERROR_SCRIPT: &str = include_str!("../templates/error-page.js");
const RENDERED_MARKER_HEADER: &str = "x-nm-error-page-rendered";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorLocale {
    ZhCn,
    En,
}

impl ErrorLocale {
    pub fn code(self) -> &'static str {
        match self {
            Self::ZhCn => "zh-CN",
            Self::En => "en",
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct StatusCopy {
    zh_title: &'static str,
    zh_message: &'static str,
    en_title: &'static str,
    en_message: &'static str,
    retry_primary: bool,
}

fn status_copy(status_code: u16) -> StatusCopy {
    match status_code {
        400 => StatusCopy {
            zh_title: "请求无效",
            zh_message: "请求格式不正确或缺少必要参数，请检查后重试。",
            en_title: "Bad Request",
            en_message: "The request could not be understood due to invalid syntax or parameters.",
            retry_primary: false,
        },
        403 => StatusCopy {
            zh_title: "禁止访问",
            zh_message: "您没有权限访问当前页面或资源。",
            en_title: "Forbidden",
            en_message: "You do not have permission to access this page or resource.",
            retry_primary: false,
        },
        404 => StatusCopy {
            zh_title: "页面未找到",
            zh_message: "您访问的页面不存在，或已被移动和移除。",
            en_title: "Page Not Found",
            en_message: "The page you are looking for does not exist or has been moved.",
            retry_primary: false,
        },
        405 => StatusCopy {
            zh_title: "请求方法不被允许",
            zh_message: "当前页面不支持该请求方式。",
            en_title: "Method Not Allowed",
            en_message: "This page does not support the requested HTTP method.",
            retry_primary: false,
        },
        429 => StatusCopy {
            zh_title: "请求过于频繁",
            zh_message: "您的访问频率超出限制，请稍后再试。",
            en_title: "Too Many Requests",
            en_message: "You have sent too many requests in a short period. Please try again later.",
            retry_primary: true,
        },
        500 => StatusCopy {
            zh_title: "服务器内部错误",
            zh_message: "服务器处理请求时发生意外错误，请稍后重试。",
            en_title: "Internal Server Error",
            en_message: "The server encountered an unexpected error while processing your request. Please try again later.",
            retry_primary: true,
        },
        502 => StatusCopy {
            zh_title: "网关错误",
            zh_message: "上游服务返回了无效响应，请稍后重试。",
            en_title: "Bad Gateway",
            en_message: "The server received an invalid response from an upstream service. Please try again later.",
            retry_primary: true,
        },
        503 => StatusCopy {
            zh_title: "服务暂不可用",
            zh_message: "服务正在维护或暂时过载，请稍后重试。",
            en_title: "Service Unavailable",
            en_message: "The service is temporarily unavailable due to maintenance or high load. Please try again later.",
            retry_primary: true,
        },
        504 => StatusCopy {
            zh_title: "网关超时",
            zh_message: "上游服务响应超时，请稍后重试。",
            en_title: "Gateway Timeout",
            en_message: "The upstream service did not respond in time. Please try again later.",
            retry_primary: true,
        },
        _ => StatusCopy {
            zh_title: "访问出错",
            zh_message: "处理您的请求时遇到错误，请稍后重试。",
            en_title: "Request Error",
            en_message: "An error occurred while processing your request. Please try again later.",
            retry_primary: status_code >= 500,
        },
    }
}

pub fn detect_locale(req: &HttpRequest) -> ErrorLocale {
    if let Some(cookie) = req.cookie(LOCALE_COOKIE) {
        let value = percent_encoding::percent_decode_str(cookie.value())
            .decode_utf8_lossy()
            .into_owned();
        if value == "en" {
            return ErrorLocale::En;
        }
        if value == "zh-CN" {
            return ErrorLocale::ZhCn;
        }
    }

    if let Some(raw) = req
        .headers()
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok())
    {
        let mut best: Option<(f32, &str)> = None;
        for item in raw.split(',') {
            let mut parts = item.trim().split(';');
            let Some(tag) = parts.next().map(str::trim).filter(|tag| !tag.is_empty()) else {
                continue;
            };
            let mut q = 1.0_f32;
            for param in parts {
                if let Some(weight) = param.trim().strip_prefix("q=")
                    && let Ok(parsed) = weight.trim().parse::<f32>()
                {
                    q = parsed;
                }
            }
            if !q.is_finite() || q <= 0.0 || q > 1.0 {
                continue;
            }
            if best.is_none_or(|(best_q, _)| q > best_q) {
                best = Some((q, tag));
            }
        }
        if let Some((_, tag)) = best {
            let lower = tag.to_ascii_lowercase();
            if lower == "zh" || lower.starts_with("zh-") {
                return ErrorLocale::ZhCn;
            }
            if lower != "*" {
                return ErrorLocale::En;
            }
        }
    }

    ErrorLocale::ZhCn
}

fn embedded_tera() -> &'static Tera {
    static ENGINE: OnceLock<Tera> = OnceLock::new();
    ENGINE.get_or_init(|| {
        let mut tera = nm_report_renderer::template_engine();
        tera.add_raw_template("error.html", EMBEDDED_ERROR_TEMPLATE)
            .expect("embedded error.html template must be valid");
        tera
    })
}

type TemplateCacheMap = HashMap<(String, String), Option<Arc<Tera>>>;

fn cached_disk_tera(templates: &TemplatesInit) -> Option<Arc<Tera>> {
    static CACHE: OnceLock<Mutex<TemplateCacheMap>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (
        templates.templates_directory.clone(),
        templates.templates_name.clone(),
    );

    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return cached.clone();
    }

    let mut tera = nm_report_renderer::template_engine();
    let loaded = match tera.load_from_glob(&templates.templates_directory) {
        Ok(()) => Some(Arc::new(tera)),
        Err(error_value) => {
            error!(
                event = "FrontendTemplateInitializationError",
                operation = "initialize_frontend_templates",
                error_kind = "template",
                error_code = "frontend_template_initialization_failed",
                error_message = %error_value,
                retryable = false,
                outcome = "fallback_embedded_template_used",
            );
            None
        }
    };

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= 16 {
            guard.clear();
        }
        guard.insert(key, loaded.clone());
    }

    loaded
}

pub(crate) fn render_html(
    status_code: u16,
    locale: ErrorLocale,
    custom_title: Option<&str>,
    custom_message: Option<&str>,
    request_id_str: &str,
    templates: Option<&TemplatesInit>,
) -> String {
    let copy = status_copy(status_code);
    let custom_copy = custom_title.is_some() || custom_message.is_some();
    let title = custom_title.unwrap_or(match locale {
        ErrorLocale::ZhCn => copy.zh_title,
        ErrorLocale::En => copy.en_title,
    });
    let message = custom_message.unwrap_or(match locale {
        ErrorLocale::ZhCn => copy.zh_message,
        ErrorLocale::En => copy.en_message,
    });

    let mut context = Context::new();
    context.insert("status_code", &status_code);
    context.insert("lang", locale.code());
    context.insert("custom_copy", if custom_copy { "true" } else { "false" });
    context.insert("error_title", title);
    context.insert("error_message", message);
    context.insert("request_id", request_id_str);
    context.insert("retry_primary", &copy.retry_primary);

    match locale {
        ErrorLocale::ZhCn => {
            context.insert("experimental_label", "实验性");
            context.insert("language_label", "语言");
            context.insert("theme_label", "外观主题");
            context.insert("request_id_label", "请求 ID：");
            context.insert("home_label", "返回首页");
            context.insert("back_label", "返回上一页");
            context.insert("reload_label", "重新加载");
        }
        ErrorLocale::En => {
            context.insert("experimental_label", "Experimental");
            context.insert("language_label", "Language");
            context.insert("theme_label", "Appearance theme");
            context.insert("request_id_label", "Request ID:");
            context.insert("home_label", "Back to Home");
            context.insert("back_label", "Go Back");
            context.insert("reload_label", "Reload");
        }
    }

    if let Some(templates) = templates
        && let Some(disk_tera) = cached_disk_tera(templates)
    {
        match disk_tera.render(&templates.templates_name, &context) {
            Ok(rendered) => return rendered,
            Err(error_value) => {
                warn!(
                    event = "FrontendErrorTemplateRenderFallback",
                    template = %templates.templates_name,
                    error = %error_value,
                    "configured error template render failed; falling back to embedded template"
                );
            }
        }
    }

    match embedded_tera().render("error.html", &context) {
        Ok(rendered) => rendered,
        Err(error_value) => {
            error!(
                event = "FrontendErrorPageRenderError",
                operation = "render_frontend_error_page",
                error_kind = "template",
                error_code = "frontend_error_page_render_failed",
                error_message = %error_value,
                retryable = false,
                outcome = "fallback_error_page_returned",
                http_status = status_code,
            );
            format!(
                "<!DOCTYPE html><html lang=\"{}\"><head><meta charset=\"UTF-8\"><title>{status_code}</title></head><body><h1>{status_code}</h1></body></html>",
                locale.code()
            )
        }
    }
}

pub fn render_response(
    req: &HttpRequest,
    status: StatusCode,
    custom_title: Option<&str>,
    custom_message: Option<&str>,
    templates: Option<&TemplatesInit>,
) -> HttpResponse {
    let locale = detect_locale(req);
    let req_id = request_id(req).to_string();
    let templates = templates.or_else(|| {
        req.app_data::<web::Data<TemplatesInit>>()
            .map(web::Data::get_ref)
    });

    let mut builder = HttpResponse::build(status);
    builder
        .content_type(TEXT_HTML_UTF_8)
        .insert_header((header::CACHE_CONTROL, "no-store"))
        .insert_header((RENDERED_MARKER_HEADER, "1"));

    if req.method() == Method::HEAD {
        builder.finish()
    } else {
        let body = render_html(
            status.as_u16(),
            locale,
            custom_title,
            custom_message,
            &req_id,
            templates,
        );
        builder.body(body)
    }
}

pub fn is_non_page_path(path: &str) -> bool {
    is_api_path(path)
        || path == "/healthz"
        || path == "/mail/report-images"
        || path.starts_with(crate::reports::assets::IMAGE_PREFIX)
        || path == "/assets"
        || path.starts_with("/assets/")
        || path == "/maps"
        || path.starts_with("/maps/")
        || path == "/favicon.ico"
        || path == "/runtime-config.json"
        || path == "/_error"
        || path.starts_with("/_error/")
}

pub fn should_render_html_error(req: &HttpRequest, status: StatusCode) -> bool {
    if !(status.is_client_error() || status.is_server_error())
        || status == StatusCode::NOT_ACCEPTABLE
    {
        return false;
    }
    if is_non_page_path(req.path()) || !accepts_html(req) {
        return false;
    }
    req.app_data::<web::Data<crate::frontend_deployment::Deployment>>()
        .is_none_or(|deployment| deployment.active.bundled())
}

pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::resource(SCRIPT_PATH)
            .route(web::get().to(error_page_script))
            .route(web::head().to(error_page_script)),
    );
}

async fn error_page_script(req: HttpRequest) -> HttpResponse {
    let mut builder = HttpResponse::Ok();
    builder
        .content_type(APPLICATION_JAVASCRIPT_UTF_8)
        .insert_header((header::CACHE_CONTROL, "public, max-age=3600"));
    if req.method() == Method::HEAD {
        builder.finish()
    } else {
        builder.body(EMBEDDED_ERROR_SCRIPT)
    }
}

fn ensure_security_headers(req: &HttpRequest, headers: &mut header::HeaderMap) {
    if !headers.contains_key(header::CONTENT_SECURITY_POLICY) {
        let csp = content_security_policy(req);
        let value = match csp {
            std::borrow::Cow::Borrowed(static_policy) => {
                header::HeaderValue::from_static(static_policy)
            }
            std::borrow::Cow::Owned(dynamic_policy) => {
                header::HeaderValue::from_str(&dynamic_policy)
                    .unwrap_or_else(|_| header::HeaderValue::from_static(CONTENT_SECURITY_POLICY))
            }
        };
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    if !headers.contains_key(header::X_FRAME_OPTIONS) {
        headers.insert(
            header::X_FRAME_OPTIONS,
            header::HeaderValue::from_static("DENY"),
        );
    }
    if !headers.contains_key(header::X_CONTENT_TYPE_OPTIONS) {
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            header::HeaderValue::from_static("nosniff"),
        );
    }
    if crate::tls::request_uses_https(req)
        && !headers.contains_key(header::STRICT_TRANSPORT_SECURITY)
    {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            header::HeaderValue::from_static("max-age=315360000;"),
        );
    }
}

/// Converts non-API HTML error responses (403, 404, 500, 503, etc.) into the unified error page
/// while leaving all API, health, and non-HTML responses untouched.
pub struct PageErrorMiddleware;

impl<S, B> Transform<S, ServiceRequest> for PageErrorMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<BoxBody>;
    type Error = Error;
    type InitError = ();
    type Transform = PageErrorMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(PageErrorMiddlewareService { service }))
    }
}

pub struct PageErrorMiddlewareService<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for PageErrorMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<BoxBody>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let future = self.service.call(req);
        Box::pin(async move {
            let response = future.await?.map_into_boxed_body();

            let already_rendered = response.headers().contains_key(RENDERED_MARKER_HEADER);
            if already_rendered {
                let (request, mut res) = response.into_parts();
                res.headers_mut().remove(RENDERED_MARKER_HEADER);
                ensure_security_headers(&request, res.headers_mut());
                return Ok(ServiceResponse::new(request, res));
            }

            let status = response.status();
            if !should_render_html_error(response.request(), status) {
                return Ok(response);
            }

            let retry_after = response.headers().get(header::RETRY_AFTER).cloned();
            let allow = response.headers().get(header::ALLOW).cloned();
            let www_authenticate = response.headers().get(header::WWW_AUTHENTICATE).cloned();
            let set_cookies: Vec<header::HeaderValue> = response
                .headers()
                .get_all(header::SET_COOKIE)
                .cloned()
                .collect();
            let (request, _) = response.into_parts();
            let mut rendered = render_response(&request, status, None, None, None);
            rendered.headers_mut().remove(RENDERED_MARKER_HEADER);
            if let Some(retry_after) = retry_after {
                rendered
                    .headers_mut()
                    .insert(header::RETRY_AFTER, retry_after);
            }
            if let Some(allow) = allow {
                rendered.headers_mut().insert(header::ALLOW, allow);
            }
            if let Some(www_authenticate) = www_authenticate {
                rendered
                    .headers_mut()
                    .insert(header::WWW_AUTHENTICATE, www_authenticate);
            }
            for cookie in set_cookies {
                rendered.headers_mut().append(header::SET_COOKIE, cookie);
            }
            ensure_security_headers(&request, rendered.headers_mut());
            Ok(ServiceResponse::new(request, rendered))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, error::ErrorForbidden, test as actix_test};

    #[test]
    fn locale_detection_prefers_cookie_then_accept_language() {
        let cookie_en = actix_test::TestRequest::get()
            .insert_header((header::COOKIE, "network_mapping_locale=en"))
            .insert_header((header::ACCEPT_LANGUAGE, "zh-CN,zh;q=0.9"))
            .to_http_request();
        assert_eq!(detect_locale(&cookie_en), ErrorLocale::En);

        let cookie_zh = actix_test::TestRequest::get()
            .insert_header((header::COOKIE, "network_mapping_locale=zh-CN"))
            .insert_header((header::ACCEPT_LANGUAGE, "en-US,en;q=0.9"))
            .to_http_request();
        assert_eq!(detect_locale(&cookie_zh), ErrorLocale::ZhCn);

        let header_en = actix_test::TestRequest::get()
            .insert_header((header::ACCEPT_LANGUAGE, "en-US,en;q=0.9,zh-CN;q=0.5"))
            .to_http_request();
        assert_eq!(detect_locale(&header_en), ErrorLocale::En);

        let header_zh = actix_test::TestRequest::get()
            .insert_header((header::ACCEPT_LANGUAGE, "zh-TW,zh;q=0.9,en;q=0.8"))
            .to_http_request();
        assert_eq!(detect_locale(&header_zh), ErrorLocale::ZhCn);

        let default_req = actix_test::TestRequest::get().to_http_request();
        assert_eq!(detect_locale(&default_req), ErrorLocale::ZhCn);
    }

    #[test]
    fn non_page_paths_exclude_api_health_and_static_assets() {
        for path in [
            "/api",
            "/api/tasks",
            "/open-api/v1/search",
            "/logout",
            "/healthz",
            "/mail/report-images/token/trend.png",
            "/assets/app.js",
            "/maps/world.geojson",
            "/favicon.ico",
            "/runtime-config.json",
            "/_error/error-page.js",
        ] {
            assert!(is_non_page_path(path), "expected non-page path: {path}");
        }
        for path in ["/", "/unknown", "/login", "/audit", "/task/bad"] {
            assert!(!is_non_page_path(path), "expected page path: {path}");
        }
    }

    #[actix_web::test]
    async fn page_error_middleware_renders_unified_html_for_browser_errors() {
        let app = actix_test::init_service(
            App::new()
                .wrap(PageErrorMiddleware)
                .configure(configure)
                .route(
                    "/forbidden",
                    web::get().to(|| async { Err::<HttpResponse, _>(ErrorForbidden("blocked")) }),
                )
                .service(
                    web::resource("/missing")
                        .route(web::get().to(|| async { HttpResponse::NotFound().finish() }))
                        .route(web::head().to(|| async { HttpResponse::NotFound().finish() })),
                )
                .route(
                    "/boom",
                    web::get().to(|| async { HttpResponse::InternalServerError().finish() }),
                )
                .route(
                    "/unavailable",
                    web::get().to(|| async {
                        HttpResponse::ServiceUnavailable()
                            .insert_header((header::RETRY_AFTER, "5"))
                            .finish()
                    }),
                )
                .route(
                    "/api/unavailable",
                    web::get().to(|| async {
                        HttpResponse::ServiceUnavailable().json(
                            serde_json::json!({"success": false, "code": "service_unavailable"}),
                        )
                    }),
                )
                .route(
                    "/healthz",
                    web::get().to(|| async { HttpResponse::ServiceUnavailable().finish() }),
                ),
        )
        .await;

        for (uri, expected_status, expected_title_en) in [
            ("/forbidden", StatusCode::FORBIDDEN, "Forbidden"),
            ("/missing", StatusCode::NOT_FOUND, "Page Not Found"),
            (
                "/boom",
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal Server Error",
            ),
            (
                "/unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
                "Service Unavailable",
            ),
        ] {
            let req = actix_test::TestRequest::get()
                .uri(uri)
                .insert_header((header::ACCEPT, "text/html"))
                .insert_header((header::COOKIE, "network_mapping_locale=en"))
                .to_request();
            let resp = actix_test::call_service(&app, req).await;
            assert_eq!(resp.status(), expected_status, "{uri}");
            assert_eq!(
                resp.headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some(TEXT_HTML_UTF_8)
            );
            assert!(resp.headers().contains_key(header::CONTENT_SECURITY_POLICY));
            if expected_status == StatusCode::SERVICE_UNAVAILABLE {
                assert_eq!(
                    resp.headers()
                        .get(header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok()),
                    Some("5")
                );
            }
            let body = String::from_utf8(actix_test::read_body(resp).await.to_vec()).unwrap();
            assert!(body.contains(&format!(
                "<h1 class=\"error-code\">{}</h1>",
                expected_status.as_u16()
            )));
            assert!(body.contains(expected_title_en));
            assert!(body.contains("Copyright © 2026 - All right reserved by Abdc.world"));
            assert!(body.contains("/_error/error-page.js"));
            assert!(body.contains("id=\"theme-toggle\""));
            assert!(body.contains("id=\"lang-trigger\""));
        }

        // API must keep its JSON response untouched
        let api_req = actix_test::TestRequest::get()
            .uri("/api/unavailable")
            .insert_header((header::ACCEPT, "text/html,application/json"))
            .to_request();
        let api_resp = actix_test::call_service(&app, api_req).await;
        assert_eq!(api_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(
            api_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );

        // Health probe must keep empty body
        let health_req = actix_test::TestRequest::get()
            .uri("/healthz")
            .insert_header((header::ACCEPT, "*/*"))
            .to_request();
        let health_resp = actix_test::call_service(&app, health_req).await;
        assert_eq!(health_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(actix_test::read_body(health_resp).await.is_empty());

        // Non-HTML Accept header must not receive HTML error page
        let json_client = actix_test::TestRequest::get()
            .uri("/missing")
            .insert_header((header::ACCEPT, "application/json"))
            .to_request();
        let json_resp = actix_test::call_service(&app, json_client).await;
        assert_eq!(json_resp.status(), StatusCode::NOT_FOUND);
        assert!(actix_test::read_body(json_resp).await.is_empty());

        // HEAD request gets headers without body
        let head_req = actix_test::TestRequest::default()
            .method(Method::HEAD)
            .uri("/missing")
            .insert_header((header::ACCEPT, "text/html"))
            .to_request();
        let head_resp = actix_test::call_service(&app, head_req).await;
        assert_eq!(head_resp.status(), StatusCode::NOT_FOUND);
        assert!(actix_test::read_body(head_resp).await.is_empty());

        // Script endpoint serves JS
        let script_req = actix_test::TestRequest::get().uri(SCRIPT_PATH).to_request();
        let script_resp = actix_test::call_service(&app, script_req).await;
        assert_eq!(script_resp.status(), StatusCode::OK);
        assert_eq!(
            script_resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some(APPLICATION_JAVASCRIPT_UTF_8)
        );
    }
}
