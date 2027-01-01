//! C2 management interface candidates from HTML already collected by the scanner.

use super::{
    Product,
    rules::{Context, RuleSet},
};
use reqwest::Url;
use serde_json::Value;

const MAX_HTML_BYTES: usize = 64 * 1024;
const MAX_REDIRECTS: usize = 10;
const MAX_URL_BYTES: usize = 2048;

fn header<'a>(response: &'a Value, name: &str) -> Option<&'a str> {
    let value = &response["headers"][name];
    value
        .as_str()
        .or_else(|| value.as_array().filter(|values| values.len() == 1)?[0].as_str())
}

fn parse_url(text: &str) -> Option<Url> {
    if text.len() > MAX_URL_BYTES {
        return None;
    }
    Url::parse(text).ok()
}

fn root_request_url(response: &Value) -> Option<Url> {
    let value = &response["request"]["url"];
    let url = if let Some(text) = value.as_str() {
        parse_url(text)?
    } else {
        if value["path"] != "/"
            || value["raw_query"]
                .as_str()
                .is_some_and(|query| !query.is_empty())
        {
            return None;
        }
        let scheme = value["scheme"].as_str()?;
        let authority = value["host"].as_str()?;
        parse_url(&format!("{scheme}://{authority}/"))?
    };
    (url.has_host()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none())
    .then_some(url)
}

fn sni(response: &Value) -> Option<&str> {
    response
        .pointer("/request/tls_log/handshake_log/client_hello/server_name")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
}

fn matches_origin(url: &Url, origin: &Url) -> bool {
    url.username().is_empty() && url.password().is_none() && url.origin() == origin.origin()
}

fn page_favicon(evidence: &[Value], page: &Url, landing_index: Option<usize>) -> Option<String> {
    let valid_assets = |candidate: &Value| {
        candidate["module"] == "web_assets"
            && candidate["status"] == "success"
            && candidate["truncated"] != true
    };
    let result = match landing_index {
        Some(index) => evidence.get(index)?.get("result")?,
        None => {
            let mut matching = evidence.iter().take(64).filter(|item| {
                valid_assets(item)
                    && item["result"]["landing"].is_null()
                    && item["result"]["favicon"]["url"]
                        .as_str()
                        .and_then(parse_url)
                        .is_some_and(|url| matches_origin(&url, page))
            });
            let item = matching.next()?;
            if matching.next().is_some() {
                return None;
            }
            &item["result"]
        }
    };
    let favicon = result.get("favicon")?;
    let url = parse_url(favicon["url"].as_str()?)?;
    if !matches_origin(&url, page) {
        return None;
    }
    crate::web_assets::favicon_md5(favicon)
}

fn same_origin_landing<'a>(
    evidence: &'a [Value],
    response: &Value,
    module: &str,
) -> Option<(usize, &'a Value)> {
    let origin = root_request_url(response).filter(|url| url.scheme() == module)?;
    let location = header(response, "location")
        .filter(|value| !value.is_empty() && value.len() <= MAX_URL_BYTES)?;
    let mut first_hop = origin.join(location).ok()?;
    first_hop.set_fragment(None);
    let expected_origin = origin.origin();
    let same_origin = |url: &Url| {
        url.username().is_empty() && url.password().is_none() && url.origin() == expected_origin
    };
    if let Some(host) = response["request"]["host"]
        .as_str()
        .filter(|host| !host.is_empty())
        && !parse_url(&format!("{module}://{host}/")).is_some_and(|url| {
            url.path() == "/"
                && url.query().is_none()
                && url.fragment().is_none()
                && same_origin(&url)
        })
    {
        return None;
    }
    if sni(response).is_some_and(|name| {
        !origin
            .host_str()
            .is_some_and(|host| host.eq_ignore_ascii_case(name))
    }) {
        return None;
    }
    evidence
        .iter()
        .take(64)
        .enumerate()
        .find_map(|(index, item)| {
            if item["module"] != "web_assets"
                || item["status"] != "success"
                || item["truncated"] == true
            {
                return None;
            }
            let landing = &item["result"]["landing"];
            let redirects = landing["redirects"].as_array()?;
            let actual_first = parse_url(redirects.first()?.as_str()?)?;
            (landing["status_code"] == 200
                && redirects.len() <= MAX_REDIRECTS
                && actual_first == first_hop
                && redirects.iter().all(|hop| {
                    hop.as_str()
                        .and_then(parse_url)
                        .is_some_and(|url| same_origin(&url))
                })
                && redirects.last() == Some(&landing["url"]))
            .then_some((index, landing))
        })
}

pub(super) fn candidate(
    evidence: &[Value],
    index: usize,
    module: &str,
    response: &Value,
    path: &str,
    rules: &RuleSet,
) -> (Vec<Product>, bool) {
    let item = &evidence[index];
    if item["truncated"] == true {
        return (Vec::new(), true);
    }
    let http_host = response
        .pointer("/request/host")
        .or_else(|| response.pointer("/request/url/host"))
        .and_then(Value::as_str);
    let tls_sni = if module == "https" {
        sni(response)
    } else {
        None
    };
    let mut products = if item["status"] == "success" {
        let header_path = format!("/evidence/{index}/result{path}/headers");
        let response_context = Context {
            probe: module,
            field_path: &header_path,
            http_host,
            sni: tls_sni,
        };
        rules.http_response_products(response, &response_context)
    } else {
        Vec::new()
    };
    let code = response["status_code"].as_u64();
    let (page, probe, field_path, landing_index) =
        if code.is_some_and(|code| (300..400).contains(&code)) {
            let Some((index, landing)) = same_origin_landing(evidence, response, module) else {
                return (products, false);
            };
            (
                landing,
                "web_assets",
                format!("/evidence/{index}/result/landing/body"),
                Some(index),
            )
        } else {
            if code != Some(200) || item["status"] != "success" {
                return (products, false);
            }
            if !header(response, "content_type").is_some_and(|value| {
                value
                    .split(';')
                    .next()
                    .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
            }) {
                return (products, false);
            }
            (
                response,
                module,
                format!("/evidence/{index}/result{path}/body"),
                None,
            )
        };
    let Some(body) = page["body"].as_str().filter(|body| {
        page["body_truncated"] != true && !body.trim().is_empty() && body.len() <= MAX_HTML_BYTES
    }) else {
        return (products, true);
    };
    let context = Context {
        probe,
        field_path: &field_path,
        http_host,
        sni: tls_sni,
    };
    let landing_url = if probe == "web_assets" {
        page["url"].as_str().and_then(parse_url)
    } else {
        None
    };
    let page_url = landing_url.clone().or_else(|| {
        root_request_url(response).filter(|url| {
            url.scheme() == module
                && sni(response).is_none_or(|name| {
                    url.host_str()
                        .is_some_and(|host| host.eq_ignore_ascii_case(name))
                })
                && response["request"]["host"].as_str().is_none_or(|host| {
                    parse_url(&format!("{module}://{host}/")).is_some_and(|host_url| {
                        host_url.path() == "/" && matches_origin(&host_url, url)
                    })
                })
        })
    });
    let favicon_md5 = page_url
        .as_ref()
        .and_then(|url| page_favicon(evidence, url, landing_index));
    products.extend(rules.http_products(
        body,
        landing_url.as_ref().map(Url::path),
        favicon_md5.as_deref(),
        &context,
    ));
    (products, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_products::{infer, ruleset_stamp, view};
    use serde_json::json;

    fn mythic(bundle: &str) -> String {
        format!(
            r#"<!doctype html><html><head><title>Mythic</title>
            <link rel="manifest" href="/new/manifest.json"><script src="{bundle}"></script>
            </head><body><div id="root"></div></body></html>"#
        )
    }

    const STARKILLER: &str = r#"<!doctype html><html><head><title>Starkiller</title>
        <script type="module" src="/assets/index-test.js"></script></head><body>
        <noscript><strong>We're sorry but starkiller doesn't work properly without
        JavaScript enabled.</strong></noscript><div id="app"></div></body></html>"#;

    fn observation(body: &str) -> Value {
        json!({"schema_version":2,"evidence":[{"module":"http","status":"success","result":{
            "response":{"status_code":200,"headers":{"content_type":["text/html; charset=utf-8"]},"body":body}
        }}]})
    }

    #[test]
    fn hookbot_requires_an_icon_from_the_same_page_observation() {
        let rules = super::super::rules::default_rules();
        let context = Context {
            probe: "https",
            field_path: "/evidence/0/result/response/body",
            http_host: Some("panel.example"),
            sni: Some("panel.example"),
        };
        let icon = "5d17fbecdbd631b16214c7d7d0d71ff9";
        let body = "<title>HOOKBOT PANEL</title>";
        let hit = rules.http_products(body, None, Some(icon), &context);
        assert_eq!(hit[0].evidence[0].rule_id, "hookbot_management_html_icon");
        assert!(rules.http_products(body, None, None, &context).is_empty());
        assert!(
            rules
                .http_products("<title>Site</title>", None, Some(icon), &context)
                .is_empty()
        );

        let page = Url::parse("https://panel.example/login").unwrap();
        let assets = json!({"module":"web_assets","status":"success","result":{
            "favicon":{"url":"https://panel.example/favicon.ico", "data_base64":"YWJj"}
        }});
        assert_eq!(
            page_favicon(std::slice::from_ref(&assets), &page, None).as_deref(),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        let another = Url::parse("https://other.example/").unwrap();
        assert!(page_favicon(std::slice::from_ref(&assets), &another, None).is_none());
        let mut redirected = assets.clone();
        redirected["result"]["landing"] = json!({"url":"https://panel.example/other-panel"});
        assert!(page_favicon(&[redirected, assets.clone()], &page, Some(1)).is_some());
        assert!(page_favicon(&[assets.clone(), assets], &page, None).is_none());
    }

    #[test]
    fn management_pages_report_only_the_observed_component_with_traceable_evidence() {
        let cases = [
            (
                mythic("/new/static/js/main.12fdaefe.js"),
                "mythic",
                "Web UI",
            ),
            (
                mythic("/new/static/js/main.0f0a7eed.js"),
                "mythic",
                "Web UI",
            ),
            (STARKILLER.into(), "empire", "Starkiller"),
        ];
        for (body, id, component) in cases {
            let data = observation(&body);
            let result = infer(Some(&data), 1200, None);
            let product = &result.products[0];
            assert_eq!(result.products.len(), 1);
            assert_eq!(product.id, id);
            assert_eq!(product.component.as_deref(), Some(component));
            assert_eq!(product.assessment, "suspected");
            assert!(product.version.is_none());
            assert_eq!(product.basis, "http_management_fingerprint");
            assert_eq!(result.product_identification.status, "suspected");
            assert_eq!(
                result.product_identification.ruleset_revision,
                ruleset_stamp().revision
            );
            let evidence = &product.evidence[0];
            assert_eq!(
                evidence.detection_method.as_deref(),
                Some("http_fingerprint")
            );
            assert_eq!(data.pointer(&evidence.field_path), Some(&json!(body)));
        }
    }

    #[test]
    fn generic_incomplete_and_conflicting_pages_do_not_identify_a_product() {
        let cases = [
            "<title>Mythic</title><body>Mythic login</body>".into(),
            mythic("/new/static/js/main.js"),
            mythic("//other.example/new/static/js/main.12fdaefe.js"),
            mythic("/new/static/js/main.12fdaefe.js").replace(
                "<title>Mythic</title>",
                "<title>Mythic</title><title>Other</title>",
            ),
            STARKILLER.replace("starkiller doesn't", "this app doesn't"),
            STARKILLER.replace(
                "/assets/index-test.js",
                "//other.example/assets/index-test.js",
            ),
            STARKILLER.replace("<head>", "<head><base href='https://other.example/'>"),
        ];
        for body in cases {
            assert!(
                infer(Some(&observation(&body)), 1, None)
                    .products
                    .is_empty()
            );
        }
        for (field, value) in [
            ("body_truncated", json!(true)),
            ("status_code", json!(404)),
            ("headers", json!({"content_type":"text/plain"})),
        ] {
            let mut data = observation(STARKILLER);
            data["evidence"][0]["result"]["response"][field] = value;
            let result = infer(Some(&data), 1, None);
            assert!(result.products.is_empty());
            if field == "body_truncated" {
                assert_eq!(result.product_identification.coverage, "partial");
            }
        }
        let oversized = format!("{STARKILLER}{}", " ".repeat(MAX_HTML_BYTES));
        let result = infer(Some(&observation(&oversized)), 1, None);
        assert!(result.products.is_empty());
        assert_eq!(result.product_identification.coverage, "partial");
    }

    #[test]
    fn recorded_landing_is_used_only_with_a_consistent_same_origin_redirect_chain() {
        let mut data = json!({"schema_version":2,"evidence":[
            {"module":"https","status":"success","result":{
                "redirect_response_chain":[{"status_code":302,"headers":{"location":["/new/"]},
                    "request":{"url":{"scheme":"https","host":"192.0.2.1:8443","path":"/"},"host":"192.0.2.1:8443"}}],
                "response":{"status_code":200,"headers":{"content_type":"text/html"},"body":STARKILLER}}},
            {"module":"web_assets","status":"success","result":{"landing":{
                "status_code":200,"redirects":["https://192.0.2.1:8443/new/"],"url":"https://192.0.2.1:8443/new/",
                "body":mythic("/new/static/js/main.12fdaefe.js"), "body_truncated":false}}}
        ]});
        let inferred = infer(Some(&data), 1200, None);
        assert_eq!(inferred.products.len(), 1);
        assert_eq!(inferred.products[0].id, "mythic");
        let evidence = &inferred.products[0].evidence[0];
        assert_eq!(evidence.probe, "web_assets");
        assert_eq!(evidence.field_path, "/evidence/1/result/landing/body");
        assert_eq!(evidence.http_host.as_deref(), Some("192.0.2.1:8443"));

        for hop in [
            "https://unrelated.example:8443/new/",
            "https://192.0.2.1/new/",
            "http://192.0.2.1:8443/new/",
        ] {
            let mut foreign = data.clone();
            let landing = &mut foreign["evidence"][1]["result"]["landing"];
            landing["redirects"] = json!(["https://192.0.2.1:8443/new/", hop, landing["url"]]);
            assert!(infer(Some(&foreign), 1200, None).products.is_empty());
        }
        data["evidence"][0]["result"]["redirect_response_chain"][0]["request"]["tls_log"]["handshake_log"]
            ["client_hello"]["server_name"] = json!("other-vhost.example");
        assert!(infer(Some(&data), 1200, None).products.is_empty());
    }

    #[test]
    fn reading_old_management_results_preserves_the_saved_rule_version() {
        let source = json!({
            "data": observation(STARKILLER),
            "service_observation_ref": {"id":"original"},
            "products": [],
            "product_identification": {"status":"not_matched","coverage":"complete","ruleset_revision":4,
                "observed_at":1200,"stale":false,"observation_ref":{"id":"original"}}
        });
        let updated = view(&source, 1200, true);
        assert!(updated.products.is_empty());
        assert_eq!(updated.product_identification.observed_at, 1200);
        assert_eq!(
            updated.product_identification.observation_ref,
            Some(json!({"id":"original"}))
        );
        assert!(updated.product_identification.stale);
        let port_only = view(&source, 1300, false);
        assert!(port_only.products.is_empty());
        assert_eq!(port_only.product_identification.observed_at, 1200);
        assert!(port_only.product_identification.stale);
    }

    #[test]
    fn gophish_and_havoc_rules_match_strong_signals_without_leaking_cookies() {
        let gophish_html = r#"<!doctype html><html><head><title>Gophish - Login</title></head><body>
            <form class="form-signin" method="POST">
                <img id="logo" src="/images/logo_purple.png" />
                <input type="text" name="username" />
                <input type="password" name="password" />
                <input type="hidden" name="csrf_token" value="SECRET" />
            </form></body></html>"#;
        let hit = infer(Some(&observation(gophish_html)), 1200, None);
        assert_eq!(hit.products.len(), 1);
        assert_eq!(hit.products[0].id, "gophish");
        assert_eq!(hit.products[0].component.as_deref(), Some("Web UI"));
        assert_eq!(
            hit.products[0].evidence[0].rule_id,
            "gophish_management_html"
        );

        // GoPhish redirect response (302) with Server: gophish + gophish cookie name only.
        let gophish_resp = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","result":{
            "response":{"status_code":302,"headers":{
                "server":["gophish"],
                "set_cookie":["gophish=SECRET_SESSION_VALUE; Path=/; HttpOnly"],
                "location":["/login"]
            },"body":""}
        }}]});
        let hit_resp = infer(Some(&gophish_resp), 1200, None);
        assert_eq!(hit_resp.products.len(), 1);
        assert_eq!(hit_resp.products[0].id, "gophish");
        assert_eq!(
            hit_resp.products[0].evidence[0].rule_id,
            "gophish_admin_http_response"
        );
        let serialized = serde_json::to_string(&hit_resp).unwrap();
        assert!(!serialized.contains("SECRET_SESSION_VALUE"));

        // Partial GoPhish header without cookie must not match.
        let partial_gophish = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","result":{
            "response":{"status_code":302,"headers":{"server":["gophish"]},"body":""}
        }}]});
        assert!(
            infer(Some(&partial_gophish), 1200, None)
                .products
                .is_empty()
        );

        // Havoc C2 default HTTP 404 listener response headers.
        for header_name in ["x_havoc", "x_ishavocframework"] {
            let havoc = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","result":{
                "response":{"status_code":404,"headers":{
                    "content_type":["text/plain"],
                    header_name:["true"]
                },"body":"404 page not found\n"}
            }}]});
            let result = infer(Some(&havoc), 1200, None);
            assert_eq!(result.products.len(), 1, "{header_name}");
            assert_eq!(result.products[0].id, "havoc");
            assert_eq!(result.products[0].component.as_deref(), Some("Listener"));
            assert_eq!(
                result.products[0].evidence[0].rule_id,
                "havoc_default_http_headers"
            );
        }

        // Havoc header with non-true value must not match.
        let havoc_false = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","result":{
            "response":{"status_code":404,"headers":{"x_havoc":["false"]},"body":""}
        }}]});
        assert!(infer(Some(&havoc_false), 1200, None).products.is_empty());
    }
}
