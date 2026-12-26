use std::borrow::Cow;
use std::future::{Ready, ready};

use actix_web::{
    Error, HttpResponse,
    body::EitherBody,
    dev::{Service, ServiceRequest, ServiceResponse, Transform, forward_ready},
    http::header,
};
use futures_util::future::LocalBoxFuture;

// Browser update checks read public repository tags from the GitHub API.
// Keep this exception in connect-src so other resources remain same-origin.
pub(crate) const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; connect-src 'self' https://api.github.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:;";
const TURNSTILE_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; connect-src 'self' https://api.github.com; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com;";
const RECAPTCHA_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; connect-src 'self' https://api.github.com https://www.google.com https://www.gstatic.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://www.gstatic.com; script-src 'self' https://www.google.com https://www.gstatic.com; frame-src https://www.google.com https://recaptcha.google.com;";
const GEETEST_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; connect-src 'self' https://api.github.com https://gcaptcha4.geetest.com https://static.geetest.com; style-src 'self' 'unsafe-inline' https://static.geetest.com; img-src 'self' data: https://static.geetest.com; script-src 'self' https://static.geetest.com https://gcaptcha4.geetest.com;";

pub(crate) fn content_security_policy(req: &actix_web::HttpRequest) -> Cow<'static, str> {
    use crate::human_verification::config::ProviderKind;

    let provider = crate::human_verification::request_provider_kind(req);
    let analytics_csp = crate::web_analytics::request_csp_origins(req);

    if analytics_csp.is_empty() {
        return Cow::Borrowed(match provider {
            ProviderKind::Turnstile => TURNSTILE_CONTENT_SECURITY_POLICY,
            ProviderKind::Recaptcha => RECAPTCHA_CONTENT_SECURITY_POLICY,
            ProviderKind::Geetest => GEETEST_CONTENT_SECURITY_POLICY,
            ProviderKind::None => CONTENT_SECURITY_POLICY,
        });
    }

    let mut connect_sources: Vec<&str> = vec!["'self'", "https://api.github.com"];
    match provider {
        ProviderKind::Recaptcha => {
            connect_sources.push("https://www.google.com");
            connect_sources.push("https://www.gstatic.com");
        }
        ProviderKind::Geetest => {
            connect_sources.push("https://gcaptcha4.geetest.com");
            connect_sources.push("https://static.geetest.com");
        }
        ProviderKind::Turnstile | ProviderKind::None => {}
    }
    for origin in &analytics_csp.connect_origins {
        if !connect_sources.contains(&origin.as_str()) {
            connect_sources.push(origin.as_str());
        }
    }

    let mut script_sources: Vec<&str> = vec!["'self'"];
    match provider {
        ProviderKind::Turnstile => {
            script_sources.push("https://challenges.cloudflare.com");
        }
        ProviderKind::Recaptcha => {
            script_sources.push("https://www.google.com");
            script_sources.push("https://www.gstatic.com");
        }
        ProviderKind::Geetest => {
            script_sources.push("https://static.geetest.com");
            script_sources.push("https://gcaptcha4.geetest.com");
        }
        ProviderKind::None => {}
    }
    for origin in &analytics_csp.script_origins {
        if !script_sources.contains(&origin.as_str()) {
            script_sources.push(origin.as_str());
        }
    }

    let style_src = if provider == ProviderKind::Geetest {
        "'self' 'unsafe-inline' https://static.geetest.com"
    } else {
        "'self' 'unsafe-inline'"
    };
    let img_src = match provider {
        ProviderKind::Recaptcha => "'self' data: https://www.gstatic.com",
        ProviderKind::Geetest => "'self' data: https://static.geetest.com",
        ProviderKind::Turnstile | ProviderKind::None => "'self' data:",
    };

    let mut policy = format!(
        "default-src 'self'; connect-src {}; style-src {}; img-src {}; script-src {};",
        connect_sources.join(" "),
        style_src,
        img_src,
        script_sources.join(" "),
    );
    match provider {
        ProviderKind::Turnstile => {
            policy.push_str(" frame-src https://challenges.cloudflare.com;");
        }
        ProviderKind::Recaptcha => {
            policy.push_str(" frame-src https://www.google.com https://recaptcha.google.com;");
        }
        ProviderKind::Geetest | ProviderKind::None => {}
    }

    Cow::Owned(policy)
}

// There are two steps in middleware processing.
// 1. Middleware initialization, middleware factory gets called with
//    next service in chain as parameter.
// 2. Middleware's call method gets called with normal request.
pub struct SHeaderM;

// Middleware factory is `Transform` trait
// `S` - type of the next service
// `B` - type of response's body
impl<S, B> Transform<S, ServiceRequest> for SHeaderM
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = SHeaderMiddleware<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(SHeaderMiddleware { service }))
    }
}

pub struct SHeaderMiddleware<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for SHeaderMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        if !crate::tls::docker_http_request_allowed(req.request()) {
            let csp = content_security_policy(req.request());
            let csp_header = match csp {
                Cow::Borrowed(static_policy) => header::HeaderValue::from_static(static_policy),
                Cow::Owned(dynamic_policy) => header::HeaderValue::from_str(&dynamic_policy)
                    .unwrap_or_else(|_| header::HeaderValue::from_static(CONTENT_SECURITY_POLICY)),
            };
            let mut resp =
                HttpResponse::Forbidden().body("请通过本机地址或配置的可信 HTTPS 反向代理访问");
            resp.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, csp_header);
            resp.headers_mut().insert(
                header::X_FRAME_OPTIONS,
                header::HeaderValue::from_static("DENY"),
            );
            resp.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                header::HeaderValue::from_static("nosniff"),
            );
            return Box::pin(async move { Ok(req.into_response(resp).map_into_right_body()) });
        }
        let immutable_asset = req.path().starts_with("/assets/");
        let https = crate::tls::request_uses_https(req.request());
        let fut = self.service.call(req);

        Box::pin(async move {
            // 可以在此之前拦截请求

            let mut res = fut.await?;
            let csp = content_security_policy(res.request());

            // 在此拦截响应

            let csp_header = match csp {
                Cow::Borrowed(static_policy) => header::HeaderValue::from_static(static_policy),
                Cow::Owned(dynamic_policy) => header::HeaderValue::from_str(&dynamic_policy)
                    .unwrap_or_else(|_| header::HeaderValue::from_static(CONTENT_SECURITY_POLICY)),
            };
            res.headers_mut()
                .insert(header::CONTENT_SECURITY_POLICY, csp_header);
            if immutable_asset && res.status().is_success() {
                res.headers_mut().insert(
                    header::CACHE_CONTROL,
                    header::HeaderValue::from_static("public, max-age=31536000, immutable"),
                );
            }
            res.headers_mut().insert(
                header::X_FRAME_OPTIONS,
                header::HeaderValue::from_static("DENY"),
            );
            if https {
                res.headers_mut().insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    header::HeaderValue::from_static("max-age=315360000;"),
                );
            }
            res.headers_mut().insert(
                header::X_CONTENT_TYPE_OPTIONS,
                header::HeaderValue::from_static("nosniff"),
            );

            // 通过 HTTP 响应标头下发 CSRF Token
            // 允许前端读取 X-CSRF-Token 头
            // res.headers_mut().insert(
            //     header::ACCESS_CONTROL_EXPOSE_HEADERS,
            //     header::HeaderValue::from_static("X-CSRF-Token")
            // );
            Ok(res.map_into_left_body())
        })
    }
}
