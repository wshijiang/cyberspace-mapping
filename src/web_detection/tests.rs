use super::*;

fn elasticsearch_root(version: &str) -> String {
    json!({
        "name":"PRIVATE", "cluster_name":"PRIVATE", "cluster_uuid":"PRIVATE",
        "version":{"number":version,"lucene_version":"9.12.2","build_hash":"0123456789abcdef"},
        "tagline":"You Know, for Search"
    })
    .to_string()
}

#[test]
fn elasticsearch_http_and_https_keep_versions_and_only_sanitized_markers() {
    for module in ["http", "https"] {
        for version in ["7.17.28", "8.19.0", "9.5.0", "9.5.0-SNAPSHOT"] {
            let web = infer(
                Some(module),
                None,
                Some(&json!({"schema_version":2,
                    "evidence":[{"module":module,"result":{"response":{
                        "headers":{"Content-Type":["application/json"],"X-Elastic-Product":["Elasticsearch"]},
                        "body":elasticsearch_root(version)
                    }}}]
                })),
                19200,
                1,
                Some("index/observation"),
            );
            assert_eq!(web.status, "identified");
            assert_eq!(web.technologies.len(), 1);
            let tech = &web.technologies[0];
            assert_eq!(tech.id, "elasticsearch");
            assert_eq!(tech.version.as_deref(), Some(version));
            assert_eq!(tech.category, "database");
            assert_eq!(tech.evidence.len(), 2);
            assert!(!serde_json::to_string(&web).unwrap().contains("PRIVATE"));
        }
    }
}

#[test]
fn elasticsearch_rejects_unrelated_json_opensearch_and_conflicting_product_headers() {
    for body in [
        r#"{"version":{"number":"8.19.0"},"tagline":"You Know, for Search"}"#.to_owned(),
        r#"{"message":"Elasticsearch 8.19.0"}"#.to_owned(),
        elasticsearch_root("<script>"),
        elasticsearch_root("8.19.0").replace("0123456789abcdef", "PRIVATE"),
        elasticsearch_root("8.19.0").replace("\"number\":", "\"number\":\"9.0.0\",\"number\":"),
        format!("<html>{}</html>", elasticsearch_root("8.19.0")),
    ] {
        assert!(
            identify(json!({"content-type":"application/json"}), &body)
                .technologies
                .is_empty()
        );
    }
    let mut root: Value = serde_json::from_str(&elasticsearch_root("2.19.0")).unwrap();
    root["version"]["distribution"] = json!("opensearch");
    for body in [
        root.to_string(),
        r#"{"tagline":"The OpenSearch Project: https://opensearch.org/"}"#.into(),
    ] {
        assert!(
            identify(
                json!({"content-type":"application/json","x-elastic-product":"Elasticsearch"}),
                &body
            )
            .technologies
            .is_empty()
        );
    }
    assert!(identify(json!({"content-type":"application/json","x-elastic-product":["Elasticsearch","OpenSearch"]}), &elasticsearch_root("8.19.0")).technologies.is_empty());
    assert!(
        identify(
            json!({"content-type":"text/html"}),
            &elasticsearch_root("8.19.0")
        )
        .technologies
        .is_empty()
    );
}

#[test]
fn opensearch_replays_only_complete_nonconflicting_http_evidence() {
    let body = json!({
        "name": "PRIVATE",
        "cluster_name": "PRIVATE",
        "version": {
            "distribution": "opensearch",
            "number": "3.2.0",
            "lucene_version": "9.10.0",
            "build_hash": "abc123def456"
        },
        "tagline": "The OpenSearch Project: https://opensearch.org/"
    });
    let inspect = |module: &str, status: u16, headers: Value, body: &Value, truncated: bool| {
        infer(
            Some(module),
            None,
            Some(
                &json!({"schema_version":2,"evidence":[{"module":module,"result":{
                    "response":{"headers":headers,"status_code":status,
                        "body":body.to_string(),"body_truncated":truncated}
                }}]}),
            ),
            9200,
            1000,
            Some("index/observation"),
        )
    };
    let json_header = json!({"content-type": "application/json"});
    for module in ["http", "https"] {
        let web = inspect(module, 200, json_header.clone(), &body, false);
        let [tech] = web.technologies.as_slice() else {
            panic!("expected one OpenSearch identification");
        };
        assert_eq!(tech.id, "opensearch");
        assert_eq!(tech.version.as_deref(), Some("3.2.0"));
        assert_eq!(
            tech.evidence[0].observation_ref.as_deref(),
            Some("index/observation")
        );
        assert!(!serde_json::to_string(&web).unwrap().contains("PRIVATE"));
    }
    for (module, status, headers, truncated) in [
        ("tls", 200, json_header.clone(), false),
        ("https", 401, json_header.clone(), false),
        ("https", 200, json_header.clone(), true),
        ("https", 200, json!({"content-type":"text/html"}), false),
        (
            "https",
            200,
            json!({"content-type":"application/json",
            "x-elastic-product":"Elasticsearch"}),
            false,
        ),
    ] {
        assert!(
            inspect(module, status, headers, &body, truncated)
                .technologies
                .is_empty()
        );
    }
    let mut derivative = body;
    derivative["version"]["distribution"] = json!("fork");
    assert!(
        inspect("https", 200, json_header, &derivative, false)
            .technologies
            .is_empty()
    );
}

#[test]
fn elasticsearch_auth_headers_do_not_guess_versions_and_truncation_is_explicit() {
    for status in [401, 403] {
        let web = infer(
            Some("https"),
            None,
            Some(&json!({"schema_version":2,"evidence":[{
                "module":"https","result":{"response":{"status_code":status,
                    "headers":{"x-elastic-product":"Elasticsearch"},"body":""}}
            }]})),
            9200,
            1,
            None,
        );
        assert_eq!(web.technologies[0].id, "elasticsearch");
        assert_eq!(web.technologies[0].version, None);
        assert!(
            identify(
                json!({"www-authenticate":"Basic realm=security"}),
                "Unauthorized"
            )
            .technologies
            .is_empty()
        );
    }
    let web = infer(
        Some("http"),
        None,
        Some(&json!({"schema_version":2,"evidence":[{
            "module":"http","truncated":true,"result":{"response":{
                "headers":{"content-type":"application/json","x-elastic-product":"Elasticsearch"},
                "body":elasticsearch_root("8.19.0")}}
        }]})),
        9200,
        1,
        None,
    );
    assert_eq!(web.status, "partial");
    assert_eq!(web.technologies[0].version, None);
}

#[test]
fn elasticsearch_keeps_version_conflicts_and_never_reads_tcp_as_http() {
    let evidence = ["8.19.0", "9.5.0"].map(|v| {
        json!({"module":"https","result":{"response":{
        "headers":{"content-type":"application/json"},"body":elasticsearch_root(v)}}})
    });
    let web = infer(
        Some("https"),
        None,
        Some(&json!({"schema_version":2,"evidence":evidence})),
        9200,
        1,
        None,
    );
    assert!(web.technologies[0].version_conflict);
    assert_eq!(web.technologies[0].version, None);
    let web = infer(
        Some("tls"),
        None,
        Some(&json!({"schema_version":2,"evidence":[{
            "module":"tls","result":{"response":{"headers":{"x-elastic-product":"Elasticsearch"},"body":elasticsearch_root("8.19.0")}}
        }]})),
        9300,
        1,
        None,
    );
    assert_eq!(web.status, "not_web");
    assert!(web.technologies.is_empty());
}

#[derive(Deserialize)]
struct TechnologyFixture {
    id: String,
    headers: Value,
    body: String,
    expected: BTreeMap<String, Option<String>>,
}

#[test]
fn catalog_fixtures_identify_each_new_technology_and_explicit_version() {
    // Synthetic protocol/HTML cases, not transcripts from scanned live targets.
    let fixtures: Vec<TechnologyFixture> =
        serde_json::from_str(include_str!("fixtures.json")).unwrap();
    let mut covered = BTreeSet::new();
    for fixture in fixtures {
        let web = identify(fixture.headers, &fixture.body);
        assert_eq!(web.status, "identified", "{}", fixture.id);
        let actual: BTreeMap<_, _> = web
            .technologies
            .iter()
            .map(|t| (t.id.clone(), t.version.clone()))
            .collect();
        assert_eq!(actual, fixture.expected, "{}", fixture.id);
        assert!(!serde_json::to_string(&web).unwrap().contains("PRIVATE"));
        covered.extend(actual.into_keys());
    }
    let initial: BTreeSet<_> = [
        "nginx",
        "apache",
        "openresty",
        "caddy",
        "microsoft-iis",
        "litespeed",
        "express",
        "php",
        "aspnet",
        "jenkins",
        "wordpress",
        "drupal",
        "joomla",
        "laravel",
        "nextjs",
        "nuxt",
        "angular",
        "vue",
        "react",
        "jquery",
        "bootstrap",
        "element-plus",
        "antd",
        "grafana",
    ]
    .into_iter()
    .collect();
    let additions: BTreeSet<_> = RULES
        .iter()
        .map(|r| r.rule.technology.as_str())
        .filter(|t| !initial.contains(t))
        .collect();
    assert_eq!(
        covered.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        additions
    );
}

#[test]
fn minio_requires_its_product_identity_not_s3_compatibility_or_a_port() {
    for headers in [
        json!({"Server":"AmazonS3","X-Amz-Request-Id":"PRIVATE","X-Amz-Id-2":"PRIVATE"}),
        json!({"Server":"nginx","X-Amz-Bucket-Region":"us-east-1"}),
        json!({"Server":"NotMinIO"}),
    ] {
        let web = identify(
            headers,
            "<Error><Code>AccessDenied</Code><Message>MinIO S3 compatible storage</Message></Error>",
        );
        assert!(web.technologies.iter().all(|t| t.id != "minio"));
    }
    let web = infer(Some("http"), None, None, 9000, 1000, None);
    assert!(web.technologies.is_empty());
    assert_eq!(
        identify(json!({"server":"MinIO"}), "").technologies[0].version,
        None
    );
}

#[test]
fn new_technologies_are_not_guessed_from_text_queries_or_python_servers() {
    let web = identify(
        json!({}),
        r#"<p>MinIO Astro SvelteKit Ghost ECharts</p><script src="https://minio.example/app.js?name=echarts@5.6.0/dist/echarts.js"></script><div class="vuetify layui"></div>"#,
    );
    assert!(web.technologies.is_empty());
    for server in ["gunicorn", "uvicorn", "Werkzeug/3.1.3 Python/3.13.1"] {
        let web = identify(json!({"server":server}), "");
        assert_eq!(web.technologies.len(), 1);
        assert!(
            !web.technologies
                .iter()
                .any(|t| matches!(t.id.as_str(), "django" | "flask" | "fastapi"))
        );
    }
}

#[test]
fn composite_markers_require_both_product_structure_and_supporting_evidence() {
    for body in [
        "<title>MinIO Console</title>",
        "<meta name='description' content='MinIO Console'>",
        "<p>MinIO Console</p><meta name='description' content='MinIO Console'>",
        "<form id='login_form'><input name='pma_username'></form>",
        "<form id='login_form'><input name='pma_password'></form>",
        "<div id='swagger-ui'></div>",
        "<script src='/swagger-ui-bundle.js'></script>",
        "<div x-data='{}'></div>",
        "<div x-show='open'></div>",
        "<button hx-get='/search'></button>",
        "<div hx-target='#results'></div>",
        "<p>GitLab Git git-upload-pack https://host/project.git</p>",
    ] {
        assert!(identify(json!({}), body).technologies.is_empty(), "{body}");
    }
    let body = format!(
        "<meta name='description' content='MinIO Console'><title>MinIO Console{}OTHER</title>",
        " ".repeat(MAX_TEXT)
    );
    let web = identify(json!({}), &body);
    assert!(web.technologies.is_empty());
    assert_eq!(web.status, "partial");
}

#[test]
fn conditions_cannot_borrow_evidence_from_a_different_response_or_protocol() {
    for (first, second) in [
        (
            json!({"headers":{},"body":"<title>MinIO Console</title>"}),
            json!({"headers":{},"body":"<meta name='description' content='MinIO Console'>"}),
        ),
        (
            json!({"headers":{"content-type":"application/x-git-upload-pack-advertisement"},"body":""}),
            json!({"headers":{},"body":"001e# service=git-upload-pack\n0000"}),
        ),
        (
            json!({"headers":{"x-minio-deployment-id":"PRIVATE"},"body":""}),
            json!({"headers":{"x-amz-request-id":"PRIVATE"},"body":""}),
        ),
    ] {
        let web = infer(
            Some("http"),
            None,
            Some(
                &json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":first}},{"module":"https","result":{"response":second}}]}),
            ),
            80,
            1000,
            None,
        );
        assert!(web.technologies.is_empty());
    }
    let web = infer(
        Some("ssh"),
        None,
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"ssh","result":{"response":{"headers":{"server":"MinIO"},"body":""}}}]}),
        ),
        22,
        1000,
        None,
    );
    assert!(web.technologies.is_empty());
}

#[test]
fn s3_and_git_reject_generic_headers_and_malformed_or_mismatched_payloads() {
    let headers = json!({"Content-Type":"application/xml","X-Amz-Request-Id":"PRIVATE","X-Amz-Id-2":"PRIVATE"});
    for body in [
        "<Other><Code>AccessDenied</Code><RequestId>PRIVATE</RequestId></Other>",
        "<Error><Code>AccessDenied</Code></Error>",
        r#"<ListBucketResult xmlns="urn:other"><Name>bucket</Name><MaxKeys>1</MaxKeys></ListBucketResult>"#,
        r#"<!DOCTYPE Error [<!ENTITY leak SYSTEM "https://example.invalid/private">]><Error><Code>AccessDenied</Code><RequestId>&leak;</RequestId></Error>"#,
    ] {
        assert!(identify(headers.clone(), body).technologies.is_empty());
    }
    let xml = "<Error><Code>AccessDenied</Code><RequestId>PRIVATE</RequestId></Error>";
    assert!(
        identify(
            json!({"Content-Type":"application/xml","X-Amz-Request-Id":"PRIVATE"}),
            xml
        )
        .technologies
        .is_empty()
    );
    assert!(
        identify(
            json!({"Content-Type":"text/html","X-Amz-Request-Id":"PRIVATE","X-Amz-Id-2":"PRIVATE"}),
            xml
        )
        .technologies
        .is_empty()
    );
    let git_headers = json!({"Content-Type":"application/x-git-upload-pack-advertisement"});
    for body in [
        "",
        "001f# service=git-upload-pack\n0000",
        "001f# service=git-receive-pack\n0000",
        "# service=git-upload-pack\n",
        "<p>Git service</p>",
    ] {
        assert!(identify(git_headers.clone(), body).technologies.is_empty());
    }
}

#[test]
fn grouped_rules_apply_all_any_and_safe_negative_conditions() {
    let rule = json!([{"id":"grouped-fixture","technology":"fixture","name":"Fixture","category":"application","source":"composite","confidence":"high","usage":"response_marker",
        "all":[{"source":"selector","selector":"#app","pattern":"^$"}],
        "any":[{"source":"header_name","field":"x-product","pattern":"^x-product$"},{"source":"selector","selector":"meta[name=product]","attribute":"content","pattern":"^Fixture$"}],
        "not":[{"source":"selector","selector":"meta[name=preview]","pattern":"^$"}]}]);
    let rules = compile_rules(&rule.to_string()).unwrap();
    for (headers, body, truncated, expected) in [
        (
            json!({"X-Product":"PRIVATE"}),
            "<div id='app'></div>",
            false,
            true,
        ),
        (
            json!({}),
            "<div id='app'></div><meta name='product' content='Fixture'>",
            false,
            true,
        ),
        (json!({}), "<div id='app'></div>", false, false),
        (
            json!({"X-Product":"PRIVATE"}),
            "<div id='app'></div><meta name='preview'>",
            false,
            false,
        ),
        (
            json!({"X-Product":"PRIVATE"}),
            "<div id='app'></div>",
            true,
            false,
        ),
    ] {
        let response = json!({"headers":headers,"body":body});
        let view = ResponseView::new(response.as_object().unwrap(), "/data/result", truncated);
        let mut out = Accumulator::new(crate::limits::DEFAULT_EXCERPT_BYTES);
        apply_rules(&mut out, &rules, &view, "http", "/data/result", None);
        assert_eq!(out.technologies.contains_key("fixture"), expected);
        assert!(
            !serde_json::to_string(&out.technologies)
                .unwrap()
                .contains("PRIVATE")
        );
    }
    // Invalid rules fail validation instead of silently weakening a composite.
    for invalid in [
        json!([{"id":"bad","technology":"bad","name":"Bad","category":"application","source":"composite","confidence":"high","usage":"response_marker","not":[{"source":"title","pattern":"^Bad$"}]}]),
        json!([{"id":"bad","technology":"bad","name":"Bad","category":"application","source":"header","field":"set-cookie","pattern":".*","confidence":"high","usage":"response_marker"}]),
    ] {
        assert!(compile_rules(&invalid.to_string()).is_err());
    }
}

fn identify(headers: Value, body: &str) -> WebInference {
    infer(
        Some("https"),
        None,
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"https","result":{"response":{"headers":headers,"body":body,"status_code":200}}}]}),
        ),
        8443,
        1000,
        Some("index/observation"),
    )
}

#[test]
fn expanded_catalog_rejects_ambiguous_html_markers() {
    for (technology, body) in [
        (
            "mediawiki",
            r#"<meta name="generator" content="MediaWiki-compatible 1.43.3">"#,
        ),
        (
            "discourse",
            r#"<meta name="generator" content="Discourse plugin 3.5.0">"#,
        ),
        (
            "moodle",
            r#"<form id="login" action="/login/index.php"><input type="hidden" name="logintoken"></form>"#,
        ),
        (
            "keycloak",
            r#"<script src="/generic/passwordVisibility.js"></script><form id="kc-form-login" method="post" action="/login"></form>"#,
        ),
        (
            "phoenix-liveview",
            r#"<div data-phx-main="true" data-phx-session=""></div>"#,
        ),
        (
            "blazor",
            r#"<script src="/generic.js?src=/_framework/blazor.web.js"></script>"#,
        ),
        (
            "haproxy-stats",
            "<title>Statistics Report for HAProxy</title>",
        ),
        (
            "traefik-dashboard",
            r#"<title>Traefik Proxy</title><meta name="description" content="Traefik Proxy">"#,
        ),
        (
            "shiny",
            r#"<script src="/shared/shiny.min.js"></script><div class="generic-input"></div>"#,
        ),
        (
            "jupyterhub",
            r#"<meta name="description" content="JupyterLab"><div id="jupyterhub-logo"><img src="/logo.png"></div>"#,
        ),
        (
            "fastapi",
            r#"<title>FastAPI - Swagger UI</title><div id="swagger-ui"></div><link rel="shortcut icon" href="https://example.invalid/img/favicon.png">"#,
        ),
    ] {
        let web = identify(json!({}), body);
        assert!(
            !web.technologies.iter().any(|tech| tech.id == technology),
            "{technology}"
        );
    }
}

#[test]
fn catalog_http_conditions_remain_response_scoped() {
    let web = infer(
        Some("https"),
        None,
        Some(&json!({"schema_version": 2, "evidence": [
            {"module": "http", "result": {"response": {"headers": {}, "body":
                r#"<script src="/auth/resources/build/login/keycloak/js/passwordVisibility.js"></script>"#}}},
            {"module": "https", "result": {"response": {"headers": {}, "body":
                r#"<form id="kc-form-login" method="post" action="/login"></form>"#}}}
        ]})),
        443,
        1000,
        None,
    );
    assert!(web.technologies.is_empty());
}

#[test]
fn new_json_rules_require_unambiguous_complete_protocol_evidence() {
    let fixtures: Vec<TechnologyFixture> =
        serde_json::from_str(include_str!("fixtures.json")).unwrap();
    for id in ["opensearch", "spring-boot-actuator"] {
        let fixture = fixtures.iter().find(|item| item.id == id).unwrap();
        for headers in [
            json!({"content-type": "text/html"}),
            json!({"content-type": [fixture.headers["content-type"], "text/html"]}),
        ] {
            assert!(
                identify(headers, &fixture.body).technologies.is_empty(),
                "{id}"
            );
        }
        assert!(
            identify(
                fixture.headers.clone(),
                &fixture.body[..fixture.body.len() - 1]
            )
            .technologies
            .is_empty()
        );
        let web = infer(
            Some("https"),
            None,
            Some(
                &json!({"schema_version": 2, "evidence": [{"module": "https", "result":
                {"response": {"headers": fixture.headers, "body": fixture.body, "status_code": 200, "body_truncated": true}}}]}),
            ),
            443,
            1000,
            None,
        );
        assert!(web.technologies.is_empty(), "{id}");
        assert_eq!(web.status, "partial");
    }

    let opensearch = fixtures
        .iter()
        .find(|item| item.id == "opensearch")
        .unwrap();
    let web = identify(
        json!({"content-type": "application/json", "x-elastic-product":"Elasticsearch"}),
        &opensearch.body,
    );
    assert!(web.technologies.is_empty());
    assert!(
        identify(
            opensearch.headers.clone(),
            &opensearch.body.replace(
                "\"distribution\":",
                "\"distribution\":\"elasticsearch\",\"distribution\":"
            )
        )
        .technologies
        .is_empty()
    );

    let actuator = fixtures
        .iter()
        .find(|item| item.id == "spring-boot-actuator")
        .unwrap();
    for body in [
        actuator.body.replace(
            "PRIVATE.example/actuator/health",
            "other.example/actuator/health",
        ),
        actuator
            .body
            .replace("/actuator/health", "/actuator-other/health"),
        r#"{"status":"UP"}"#.into(),
    ] {
        assert!(
            identify(actuator.headers.clone(), &body)
                .technologies
                .is_empty()
        );
    }
}

#[test]
fn identifies_layers_versions_and_references_without_cookie_values() {
    let web = identify(
        json!({"Server":["nginx/1.26.2"],"X-Powered-By":"Express","Set-Cookie":["laravel_session=PRIVATE; Path=/; HttpOnly"]}),
        r#"<script id="__NEXT_DATA__" type="application/json">{}</script><script src="/jquery-3.7.1.min.js?secret=PRIVATE"></script><div ng-version="18.2.0"></div>"#,
    );
    assert_eq!(web.status, "identified");
    for (name, version) in [
        ("nginx", Some("1.26.2")),
        ("express", None),
        ("nextjs", None),
        ("jquery", Some("3.7.1")),
        ("angular", Some("18.2.0")),
    ] {
        let tech = web.technologies.iter().find(|t| t.id == name).unwrap();
        assert_eq!(tech.version.as_deref(), version);
        assert!(
            tech.evidence
                .iter()
                .all(|e| e.observation_ref.as_deref() == Some("index/observation"))
        );
    }
    assert!(!serde_json::to_string(&web).unwrap().contains("PRIVATE"));
    assert_eq!(
        web.technologies
            .iter()
            .find(|t| t.id == "laravel")
            .unwrap()
            .confidence,
        "medium"
    );
}

#[test]
fn ordinary_text_comments_unrelated_json_and_resource_queries_do_not_identify() {
    let web = identify(
        json!({"x-unrelated":"nginx/1.2"}),
        r#"<p>React Vue WordPress nginx/1.2</p><!-- <script src='/jquery-1.0.js'></script> --><script>const note='jquery Vue';</script><script src="https://jquery.example/app.js?file=jquery-3.7.1.min.js"></script><script src="data:text/javascript,/jquery.js"></script><script src="javascript:/jquery.js"></script>"#,
    );
    assert_eq!(web.status, "unknown");
    assert!(web.technologies.is_empty());
    let non_http = infer(
        Some("ssh"),
        Some("nginx"),
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"ssh","result":{"response":{"body":"<script src='/jquery.js'>"}}}]}),
        ),
        22,
        1,
        None,
    );
    assert_eq!(non_http.status, "not_web");
}

#[test]
fn versions_conflict_and_duplicate_rules_do_not_accumulate_evidence() {
    let web = identify(
        json!({}),
        r#"<script src="/jquery-3.7.1.min.js"></script><script src="/jquery-3.7.1.min.js"></script><script src="/jquery-1.12.4.min.js"></script>"#,
    );
    let jquery = &web.technologies[0];
    assert_eq!(jquery.id, "jquery");
    assert!(jquery.version_conflict);
    assert!(jquery.version.is_none());
    assert_eq!(jquery.evidence.len(), 2);
}

#[test]
fn missing_unknown_schema_and_truncated_evidence_remain_explicit() {
    let unknown = infer(Some("https"), None, None, 443, 1, None);
    assert_eq!(unknown.status, "unknown");
    let unsupported = infer(
        Some("http"),
        None,
        Some(&json!({"schema_version":999,"result":{"response":{"headers":{"server":"nginx"}}}})),
        80,
        1,
        None,
    );
    assert_eq!(unsupported.status, "unsupported");
    assert!(unsupported.technologies.is_empty());
    let partial = infer(
        Some("http"),
        None,
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"http","truncated":true,"result":{"response":{"headers":{"server":"nginx"},"body":""}}}]}),
        ),
        80,
        1,
        None,
    );
    assert_eq!(partial.status, "partial");
    assert_eq!(partial.technologies[0].id, "nginx");
    assert!(endpoint_view(Some(partial), 2, 2).unwrap().stale);
}

#[test]
fn legacy_http_envelopes_and_escaped_attributes_are_supported() {
    let web = infer(
        Some("http"),
        None,
        Some(
            &json!({"result":{"response":{"headers":{},"body":"<META CONTENT='WordPress 6.7' NAME='generator'><script src='/jquery-3.7.1.min.js?a=&amp;b='></script>"}}}),
        ),
        8080,
        1,
        None,
    );
    assert_eq!(web.technologies.len(), 2);
    assert_eq!(
        web.technologies
            .iter()
            .find(|t| t.id == "wordpress")
            .unwrap()
            .version
            .as_deref(),
        Some("6.7")
    );
}

#[test]
fn oversized_bodies_and_multibyte_values_are_bounded() {
    let body = format!(
        "{}<script src='/jquery.js'></script>",
        "界".repeat(MAX_BODY)
    );
    let web = identify(json!({"server":"nginx"}), &body);
    assert_eq!(web.status, "partial");
    assert_eq!(web.technologies.len(), 1);
    assert_eq!(web.technologies[0].id, "nginx");
    assert_eq!(mapping()["properties"]["technologies"]["type"], "nested");
}

#[test]
fn expanded_catalog_avoids_false_positives() {
    // Apache Tomcat / Coyote are Tomcat, never Apache HTTP Server.
    for (server, version) in [
        ("Apache Tomcat/9.0.80", Some("9.0.80")),
        ("Apache-Coyote/1.1", None),
    ] {
        let web = identify(json!({"server":server}), "");
        assert_eq!(web.technologies.len(), 1, "{server}");
        assert_eq!(web.technologies[0].id, "tomcat");
        assert_eq!(web.technologies[0].version.as_deref(), version);
    }
    let apache = identify(json!({"server":"Apache/2.4.62 (Ubuntu)"}), "");
    assert!(apache.technologies.iter().any(|t| t.id == "apache"));
    assert!(!apache.technologies.iter().any(|t| t.id == "tomcat"));

    // Generic class names, titles, resource paths and cookies identify nothing new.
    let generic = identify(
        json!({"set-cookie":"session=PRIVATE; Path=/", "server":"nginx"}),
        r#"<html><head><title>Welcome</title></head><body><div class="container btn btn-primary"><script src="/js/app.min.js"></script></div></body></html>"#,
    );
    assert_eq!(generic.technologies.len(), 1);
    assert_eq!(generic.technologies[0].id, "nginx");

    // A meta generator for an unrelated product does not match the site generators.
    let other = identify(
        json!({}),
        r#"<meta name="generator" content="SomeOtherCMS 1.0" />"#,
    );
    assert!(other.technologies.is_empty());

    // UI class prefixes require their distinctive token, not a bare substring.
    for class in ["button", "n-", "chakra", "arco", "svelte-12", "Mui"] {
        let web = identify(json!({}), &format!(r#"<div class="{class}">x</div>"#));
        assert!(web.technologies.is_empty(), "{class}");
    }
}

#[test]
fn infrastructure_and_database_rules_reject_spoofed_or_incomplete_inputs() {
    // Qdrant requires HTTP 200, JSON content-type, exact title, valid semver, and valid hex commit.
    let qdrant_ok = infer(
        Some("http"),
        None,
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":{
                "status_code":200,
                "headers":{"content-type":"application/json"},
                "body":"{\"title\":\"qdrant - vector search engine\",\"version\":\"1.21.0\",\"commit\":\"59dc45d1027ff33546093a6448b28a53d719544b\"}"
            }}}]}),
        ),
        6333,
        1000,
        None,
    );
    assert_eq!(qdrant_ok.technologies.len(), 1);
    assert_eq!(qdrant_ok.technologies[0].id, "qdrant");
    assert_eq!(qdrant_ok.technologies[0].version.as_deref(), Some("1.21.0"));

    for (status, ctype, body) in [
        (
            404,
            "application/json",
            r#"{"title":"qdrant - vector search engine","version":"1.21.0"}"#,
        ),
        (
            200,
            "text/html",
            r#"{"title":"qdrant - vector search engine","version":"1.21.0"}"#,
        ),
        (
            200,
            "application/json",
            r#"{"title":"other","version":"1.21.0"}"#,
        ),
        (
            200,
            "application/json",
            r#"{"title":"qdrant - vector search engine","version":"bad"}"#,
        ),
        (
            200,
            "application/json",
            r#"{"title":"qdrant - vector search engine","version":"1.21.0","commit":"NOT_HEX!"}"#,
        ),
    ] {
        let web = infer(
            Some("http"),
            None,
            Some(
                &json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":{
                    "status_code":status,"headers":{"content-type":ctype},"body":body
                }}}]}),
            ),
            6333,
            1000,
            None,
        );
        assert!(web.technologies.is_empty(), "{status} {ctype} {body}");
    }

    // Bare titles without required product DOM markers must not match.
    for body in [
        "<title>Vault</title>",
        "<title>Consul by HashiCorp</title>",
        "<title>Alertmanager</title>",
        "<title>Jaeger UI</title>",
        "<title>RabbitMQ Management</title>",
        "<title>Mini-dashboard | Meilisearch</title>",
        "<title>Login - Adminer</title>",
        "<a href=\"./varz\">General</a>",
        "<a href=\"vmui\">vmui</a>",
    ] {
        let web = identify(json!({}), body);
        assert!(web.technologies.is_empty(), "{body}");
    }
}

#[test]
fn ai_cloud_native_and_ops_rules_reject_spoofed_or_incomplete_inputs() {
    // Ollama requires exact HTTP 200 text/plain "Ollama is running".
    let ollama_ok = infer(
        Some("http"),
        None,
        Some(
            &json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":{
                "status_code":200,
                "headers":{"content-type":"text/plain; charset=utf-8"},
                "body":"Ollama is running"
            }}}]}),
        ),
        11434,
        1000,
        None,
    );
    assert_eq!(ollama_ok.technologies.len(), 1);
    assert_eq!(ollama_ok.technologies[0].id, "ollama");

    for (status, ctype, body) in [
        (404, "text/plain", "Ollama is running"),
        (200, "text/html", "Ollama is running"),
        (200, "text/plain", "Ollama is running\nextra"),
        (200, "text/plain", "not ollama"),
    ] {
        let web = infer(
            Some("http"),
            None,
            Some(
                &json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":{
                    "status_code":status,"headers":{"content-type":ctype},"body":body
                }}}]}),
            ),
            11434,
            1000,
            None,
        );
        assert!(web.technologies.is_empty(), "{status} {ctype} {body}");
    }

    // Bare titles or partial markers without companion DOM elements must not match.
    for body in [
        "<title>Open WebUI</title>",
        "<title>MLflow</title><div id=\"root\"></div>",
        "<title>ComfyUI</title>",
        "<title>Argo CD</title><div id=\"app\"></div>",
        "<title>Harbor</title>",
        "<title>Nexus Repository Manager</title>",
        "<title>Rancher</title><div id=\"app\"></div>",
        "<title>node1 - Proxmox Virtual Environment</title>",
        "<title>Uptime Kuma</title><div id=\"app\"></div>",
        "<title>Nginx Proxy Manager</title><div id=\"app\"></div>",
        "<title>EMQX Dashboard</title><div id=\"app\"></div>",
        "<ak-flow-executor></ak-flow-executor>",
        "<head data-requesttoken=\"x\"><title>Nextcloud</title></head>",
    ] {
        let web = identify(json!({}), body);
        assert!(web.technologies.is_empty(), "{body}");
    }

    // ownCloud-only oc_sessionPassphrase without Nextcloud cookie must not match Nextcloud.
    let partial_nc = identify(
        json!({"set-cookie": "oc_sessionPassphrase=PRIVATE; path=/"}),
        "<html><head><title>Login</title></head><body></body></html>",
    );
    assert!(partial_nc.technologies.is_empty());

    // Unrelated Server/Via headers must not match Tengine, ATS, Nexus, or Proxmox VE.
    for headers in [
        json!({"server": "MyTengineProxy/1.0"}),
        json!({"server": "ATSProxy/1.0"}),
        json!({"server": "NotNexus/3.0"}),
        json!({"server": "pve-api-daemon-fake/3.0"}),
    ] {
        let web = identify(headers.clone(), "");
        assert!(web.technologies.is_empty(), "{headers}");
    }
}

#[test]
#[ignore = "requires live Docker captures file in NM_LIVE_WEB_CAPTURES"]
fn live_docker_captures_identify_all_new_technologies() {
    let path = std::env::var("NM_LIVE_WEB_CAPTURES").expect("NM_LIVE_WEB_CAPTURES must be set");
    let raw = std::fs::read_to_string(&path).expect("read live captures");
    let captures: BTreeMap<String, Value> = serde_json::from_str(&raw).expect("parse captures");
    let expected: [(&str, &[&str]); 11] = [
        ("alertmanager", &["alertmanager"]),
        ("consul", &["consul"]),
        ("vault", &["vault"]),
        ("meilisearch", &["meilisearch"]),
        ("qdrant", &["qdrant"]),
        ("victoriametrics", &["victoriametrics"]),
        ("adminer", &["adminer"]),
        ("jaeger", &["jaeger"]),
        ("rabbitmq-management", &["rabbitmq-management", "cowboy"]),
        ("nats", &["nats"]),
        ("clickhouse", &["clickhouse"]),
    ];
    for (target, expected_ids) in expected {
        let entry = captures
            .get(target)
            .unwrap_or_else(|| panic!("missing live capture for {target}"));
        let response = &entry["followed"];
        let web = infer(
            Some("http"),
            None,
            Some(&json!({
                "schema_version": 2,
                "evidence": [{
                    "module": "http",
                    "result": {
                        "response": {
                            "status_code": response["status_code"],
                            "headers": response["headers"],
                            "body": response["body"]
                        }
                    }
                }]
            })),
            80,
            1000,
            None,
        );
        let found: BTreeSet<&str> = web.technologies.iter().map(|t| t.id.as_str()).collect();
        eprintln!(
            "LIVE WEB CHECK {target}: status={} found={:?}",
            web.status,
            web.technologies
                .iter()
                .map(|t| format!("{}@{:?}", t.id, t.version))
                .collect::<Vec<_>>()
        );
        for id in expected_ids {
            assert!(
                found.contains(id),
                "expected {id} in live capture of {target}, got {found:?}"
            );
        }
    }
}
