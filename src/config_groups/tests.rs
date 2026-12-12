use super::*;
use serde_json::json;

fn input(kind: Kind, values: &[&str]) -> Input {
    Input {
        name: " example ".into(),
        description: String::new(),
        kind,
        values: values.iter().map(|s| s.to_string()).collect(),
        user_mode: None,
        user_ids: vec![],
        expected_revision: None,
    }
}
fn user(id: i32, role: i32) -> crate::admin::UserBaseI {
    crate::admin::UserBaseI {
        id,
        role,
        username: format!("user{id}"),
        email: None,
        limit_login: false,
        enable_2fa: false,
    }
}

#[test]
fn groups_normalize_addresses_asns_and_country_codes() {
    assert_eq!(
        validation::normalize(&input(
            Kind::Ip,
            &[
                "192.0.2.129/24",
                "192.0.2.0/24",
                "2001:0db8::1",
                "192.0.2.1"
            ]
        ))
        .unwrap()
        .entries,
        json!(["192.0.2.0/24", "192.0.2.1/32", "2001:db8::1/128"])
    );
    assert_eq!(
        validation::normalize(&input(
            Kind::Asn,
            &["aS123", "123", "AS00123", "4294967295"]
        ))
        .unwrap()
        .entries,
        json!([123, 4294967295_u32])
    );
    assert_eq!(
        validation::normalize(&input(Kind::Country, &["cn", "CN", "HK", "US"]))
            .unwrap()
            .entries,
        json!(["CN", "HK", "US"])
    );
    for (kind, values) in [
        (Kind::Ip, vec!["192.0.2.1/33"]),
        (Kind::Ip, vec!["2001:db8::/129"]),
        (Kind::Asn, vec!["0"]),
        (Kind::Asn, vec!["4294967296"]),
        (Kind::Asn, vec!["AS+123"]),
        (Kind::Country, vec!["ZZ"]),
    ] {
        assert!(validation::normalize(&input(kind, &values)).is_err());
    }
    assert_eq!(
        validation::normalize(&input(Kind::Ip, &["0.0.0.0/0", "::/0"]))
            .unwrap()
            .entries,
        json!(["0.0.0.0/0", "::/0"])
    );
}

#[test]
fn domains_normalize_exact_names_and_validate_dns_boundaries() {
    assert_eq!(
        validation::normalize(&input(
            Kind::Domain,
            &[
                " Example.COM. ",
                "example.com",
                "WWW.Example.COM",
                "xn--fiqs8s.xn--fiqs8s"
            ]
        ))
        .unwrap()
        .entries,
        json!(["example.com", "www.example.com", "xn--fiqs8s.xn--fiqs8s"])
    );
    let longest = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(longest.len(), 253);
    assert_eq!(
        validation::normalize(&input(Kind::Domain, &[&format!("{longest}.")]))
            .unwrap()
            .entries,
        json!([longest])
    );
    for value in [
        "",
        "localhost",
        "https://example.com/path",
        "example.com:443",
        "*.example.com",
        "192.0.2.1",
        "192.0.2.1.",
        "2001:db8::1",
        "bad..example.com",
        "-bad.example",
        "bad-.example",
        "example.com..",
        "中国.example",
    ] {
        assert!(
            validation::normalize(&input(Kind::Domain, &[value])).is_err(),
            "{value}"
        );
    }
    for value in [
        format!("{}.example", "a".repeat(64)),
        format!("{longest}x"),
        format!("{longest}x."),
    ] {
        assert!(validation::normalize(&input(Kind::Domain, &[&value])).is_err());
    }
    for role in 1..=4 {
        assert!(authorize(&user(1, role), Kind::Domain).is_ok());
    }
}

#[test]
fn ports_merge_intervals_without_expanding_or_overflowing() {
    assert_eq!(
        validation::normalize(&input(
            Kind::Port,
            &["443,80,81-90,85-100,65534-65535,65535"]
        ))
        .unwrap()
        .entries,
        json!(["80-100", "443", "65534-65535"])
    );
    assert_eq!(
        validation::normalize(&input(Kind::Port, &["1-65535"]))
            .unwrap()
            .entries,
        json!(["1-65535"])
    );
    for value in [
        "0", "65536", "1-0", "100-99", "1-2-3", "80,,443", "-80", "80,", "+80",
    ] {
        assert!(
            validation::normalize(&input(Kind::Port, &[value])).is_err(),
            "{value}"
        );
    }
    let example = "1-11000,11211,20000,27017,47808,11210,11300,11371,12174,13720,13721,16379,16992,16993,17185,19071,26379,27018,27019,28015,29015,34962-34964,37777,44818,50000,50090,51413,51820,60010,60030,61613,61616,62078,64738";
    let normalized = validation::normalize(&input(Kind::Port, &[example]))
        .unwrap()
        .entries;
    fn expand(values: &[String]) -> std::collections::BTreeSet<u16> {
        let mut set = std::collections::BTreeSet::new();
        for text in values {
            for token in text.split(',') {
                let mut p = token.split('-').map(|s| s.parse::<u16>().unwrap());
                let a = p.next().unwrap();
                let b = p.next().unwrap_or(a);
                set.extend(a..=b);
            }
        }
        set
    }
    let normalized: Vec<String> = serde_json::from_value(normalized).unwrap();
    assert_eq!(expand(&[example.into()]), expand(&normalized));
}

#[test]
fn user_modes_are_exclusive_and_admin_only() {
    let mut value = input(Kind::User, &[]);
    assert!(validation::normalize(&value).is_err());
    value.user_mode = Some(UserMode::All);
    assert!(validation::normalize(&value).unwrap().user_ids.is_empty());
    value.user_ids = vec![1];
    assert!(validation::normalize(&value).is_err());
    value.user_mode = Some(UserMode::Selected);
    value.user_ids = vec![2, 1, 2];
    assert_eq!(validation::normalize(&value).unwrap().user_ids, vec![1, 2]);
    for role in [0, 2, 3, 4] {
        assert!(authorize(&user(1, role), Kind::User).is_err());
    }
    assert!(authorize(&user(1, 1), Kind::User).is_ok());
    for role in 1..=4 {
        assert!(authorize(&user(1, role), Kind::Ip).is_ok());
    }
    let mut wrong = input(Kind::Port, &["80"]);
    wrong.user_mode = Some(UserMode::All);
    assert!(validation::normalize(&wrong).is_err());
    assert!(validation::normalize(&input(Kind::Ip, &[])).is_err());
    assert!(validation::normalize(&input(Kind::Asn, &vec!["123"; MAX_ENTRIES + 1])).is_err());
}

#[actix_web::test]
#[ignore = "requires STORAGE_TEST_DATABASE_URL; isolated schema, no existing data touched"]
async fn storage_isolation_revisions_and_all_users_match_without_membership_writes() {
    use deadpool_postgres::{Manager, Pool};
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("config_groups_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema}"));
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(4)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    c.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    c.batch_execute(include_str!("../../source/database/init.sql"))
        .await
        .unwrap();
    for _ in 0..2 {
        c.batch_execute(include_str!(
            "../../source/database/migrate_config_groups.sql"
        ))
        .await
        .unwrap();
    }
    c.batch_execute("INSERT INTO users(id,username,password,role) VALUES(1,'admin','test',1),(2,'normal','test',2),(3,'readonly','test',3),(4,'system','test',0);UPDATE users SET disabled_at=NOW() WHERE id=3").await.unwrap();
    // Simulate a database already using the original five-kind schema.
    c.batch_execute("ALTER TABLE user_config_group DROP CONSTRAINT user_config_group_kind_check; \
        ALTER TABLE user_config_group ADD CONSTRAINT user_config_group_kind_check CHECK (kind IN ('ip','asn','country','port','user'))").await.unwrap();
    let legacy_id = Uuid::now_v7();
    c.execute("INSERT INTO user_config_group(id,owner_id,kind,name,entries) VALUES($1,2,'ip','Before upgrade','[\"192.0.2.1/32\"]')", &[&legacy_id]).await.unwrap();
    for _ in 0..2 {
        c.batch_execute(include_str!(
            "../../source/database/migrate_config_groups.sql"
        ))
        .await
        .unwrap();
    }
    let admin = user(1, 1);
    let normal = user(2, 2);
    let context = crate::audit::AuditContext::from_request(
        &actix_web::test::TestRequest::default().to_http_request(),
    );
    assert_eq!(
        store::detail(&pool, &normal, legacy_id).await.unwrap()["values"],
        json!(["192.0.2.1/32"])
    );
    let domain_id = store::save(
        &pool,
        &normal,
        None,
        input(
            Kind::Domain,
            &["EXAMPLE.COM.", "example.com", "www.example.com"],
        ),
        &context,
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    assert_eq!(
        store::detail(&pool, &normal, domain_id).await.unwrap()["values"],
        json!(["example.com", "www.example.com"])
    );
    let mut extra = input(Kind::Domain, &["Example.com", "api.example.com"]);
    extra.name = "More domains".into();
    let extra_id = store::save(&pool, &normal, None, extra, &context)
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    assert_eq!(
        resolve(&pool, &normal, Kind::Domain, &[domain_id, extra_id])
            .await
            .unwrap()
            .values,
        json!(["api.example.com", "example.com", "www.example.com"])
    );
    assert!(
        resolve(&pool, &admin, Kind::Domain, &[domain_id])
            .await
            .is_err()
    );
    assert_eq!(
        store::list(&pool, &normal, Some(Kind::Domain), "", 20, 0, 3)
            .await
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    let id = store::save(
        &pool,
        &normal,
        None,
        input(Kind::Asn, &["as123", "123"]),
        &context,
    )
    .await
    .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    assert!(store::detail(&pool, &admin, id).await.is_err());
    assert_eq!(
        store::detail(&pool, &normal, id).await.unwrap()["values"],
        json!([123])
    );
    let mut update = input(Kind::Asn, &["456"]);
    update.expected_revision = Some(1);
    assert_eq!(
        store::save(&pool, &normal, Some(id), update, &context)
            .await
            .unwrap()["revision"],
        2
    );
    let mut stale = input(Kind::Asn, &["999"]);
    stale.expected_revision = Some(1);
    assert_eq!(
        store::save(&pool, &normal, Some(id), stale, &context)
            .await
            .unwrap_err()
            .status,
        actix_web::http::StatusCode::CONFLICT
    );
    assert_eq!(
        resolve(&pool, &normal, Kind::Asn, &[id, id])
            .await
            .unwrap()
            .values,
        json!([456])
    );
    assert!(resolve(&pool, &admin, Kind::Asn, &[id]).await.is_err());
    assert!(resolve(&pool, &normal, Kind::Ip, &[id]).await.is_err());
    assert!(
        store::delete(&pool, &normal, id, 1, &context)
            .await
            .is_err()
    );
    let mut all = input(Kind::User, &[]);
    all.user_mode = Some(UserMode::All);
    let all_id = store::save(&pool, &admin, None, all, &context)
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    assert_eq!(
        store::users(&pool, &admin, Some(all_id), "", 100, 0)
            .await
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    c.execute(
        "INSERT INTO users(id,username,password,role) VALUES(5,'new user','test',2)",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(
        store::users(&pool, &admin, Some(all_id), "", 100, 0)
            .await
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    assert_eq!(
        c.query_one(
            "SELECT COUNT(*) FROM user_config_group_member WHERE group_id=$1",
            &[&all_id]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        0
    );
    let resolved = resolve(&pool, &admin, Kind::User, &[all_id]).await.unwrap();
    assert_eq!(resolved.user_mode, Some(UserMode::All));
    assert!(resolved.user_ids.is_empty());
    let mut selected = input(Kind::User, &[]);
    selected.name = "Selected".into();
    selected.user_mode = Some(UserMode::Selected);
    selected.user_ids = vec![2, 3];
    let selected_id = store::save(&pool, &admin, None, selected, &context)
        .await
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    c.batch_execute("UPDATE users SET username='renamed' WHERE id=2;UPDATE users SET deleted_at=NOW() WHERE id=3").await.unwrap();
    assert_eq!(
        resolve(&pool, &admin, Kind::User, &[selected_id])
            .await
            .unwrap()
            .user_ids,
        vec![2]
    );
    let detail = store::detail(&pool, &admin, selected_id).await.unwrap();
    assert_eq!(detail["users"][0]["username"], "renamed");
    assert_eq!(detail["users"][1]["deleted"], true);
    assert!(store::detail(&pool, &user(1, 2), all_id).await.is_err());
    assert!(store::users(&pool, &normal, None, "", 20, 0).await.is_err());
    assert!(
        resolve(&pool, &normal, Kind::User, &[all_id])
            .await
            .is_err()
    );
    assert!(
        store::list(&pool, &user(1, 2), None, "", 100, 0, 3)
            .await
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    store::delete(&pool, &normal, id, 2, &context)
        .await
        .unwrap();
    assert!(store::detail(&pool, &normal, id).await.is_err());
    // Exercise the actual JSON/HTTP contract and CSRF layer with authenticated
    // request extensions, independently from the storage helper assertions.
    use crate::middlewares::{ExpectedCsrfToken, csrfmiddleware::CsrfMiddleware};
    use actix_web::{App, HttpMessage, dev::Service, http::StatusCode, test as http_test, web};
    let app = http_test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .wrap(CsrfMiddleware)
            .wrap_fn(|req, service| {
                req.extensions_mut().insert(user(2, 2));
                req.extensions_mut()
                    .insert(ExpectedCsrfToken::new("groups-test-csrf".into()));
                service.call(req)
            })
            .configure(super::configure),
    )
    .await;
    let addresses: Vec<String> = (0..2000)
        .map(|index| format!("10.0.{}.{}/32", index / 256, index % 256))
        .collect();
    let mut large = input(Kind::Ip, &[]);
    large.name = "Large IP preview".into();
    large.values = addresses.clone();
    store::save(&pool, &normal, None, large, &context)
        .await
        .unwrap();
    for (query, expected) in [("", 3), ("&preview_limit=50", 50)] {
        let response = http_test::call_service(
            &app,
            http_test::TestRequest::get()
                .uri(&format!(
                    "/api/config-groups?kind=ip&search=Large&limit=10{query}"
                ))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: serde_json::Value = http_test::read_body_json(response).await;
        let group = &body["data"]["items"][0];
        assert_eq!(group["item_count"], 2000);
        assert_eq!(group["preview"].as_array().unwrap().len(), expected);
        assert_eq!(group["preview"][0], addresses[0]);
        assert!(serde_json::to_vec(&body).unwrap().len() < 4096);
    }
    for count in [0, 51] {
        let response = http_test::call_service(
            &app,
            http_test::TestRequest::get()
                .uri(&format!("/api/config-groups?preview_limit={count}"))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::post()
            .uri("/api/config-groups")
            .set_json(json!({"kind":"port","name":"HTTP ports","values":["443,80-81"]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::post()
            .uri("/api/config-groups")
            .insert_header(("X-CSRF-Token", "groups-test-csrf"))
            .set_json(json!({"kind":"port","name":"HTTP ports","values":["443,80-81"]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body: serde_json::Value = http_test::read_body_json(response).await;
    let port_id = body["data"]["id"].as_str().unwrap();
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri(&format!("/api/config-groups/{port_id}"))
            .to_request(),
    )
    .await;
    let body: serde_json::Value = http_test::read_body_json(response).await;
    assert_eq!(body["data"]["values"], json!(["80-81", "443"]));
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri("/api/config-groups/user-options")
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::post()
            .uri("/api/config-groups")
            .insert_header(("X-CSRF-Token", "groups-test-csrf"))
            .set_json(json!({"kind":"user","name":"Forbidden collection","user_mode":"all"}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    for payload in [
        json!({"kind":"port","name":"Bad","values":["65536"]}),
        json!({"kind":"ip","name":"Bad","values":["192.0.2.1"],"owner_id":1}),
    ] {
        let response = http_test::call_service(
            &app,
            http_test::TestRequest::post()
                .uri("/api/config-groups")
                .insert_header(("X-CSRF-Token", "groups-test-csrf"))
                .set_json(payload)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    // Same-type names are unique per owner, with case ignored.
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::post()
            .uri("/api/config-groups")
            .insert_header(("X-CSRF-Token", "groups-test-csrf"))
            .set_json(json!({"kind":"port","name":"http PORTS","values":["80"]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let large_group = || {
        let mut group = input(Kind::User, &[]);
        group.name = "Large membership".into();
        group.user_mode = Some(UserMode::Selected);
        group.user_ids = (100..=10100).collect();
        group
    };
    assert!(
        store::save(&pool, &admin, None, large_group(), &context)
            .await
            .is_err()
    );
    c.batch_execute("INSERT INTO users(id,username,password,role) SELECT i,'member'||i,'test',2 FROM generate_series(100,10100) AS i;
        INSERT INTO runtime_configuration(namespace,document) VALUES ('platform_capacity',jsonb_build_object('groups_per_account',1,'members_per_group',0,'notification_channels',0))").await.unwrap();
    assert!(
        store::save(&pool, &admin, None, large_group(), &context)
            .await
            .is_err()
    );
    c.batch_execute("UPDATE runtime_configuration SET document=jsonb_set(document,'{groups_per_account}','0') WHERE namespace='platform_capacity'").await.unwrap();
    let group = store::save(&pool, &admin, None, large_group(), &context)
        .await
        .unwrap();
    let group_id = serde_json::from_value(group["id"].clone()).unwrap();
    assert_eq!(
        resolve(&pool, &admin, Kind::User, &[group_id])
            .await
            .unwrap()
            .user_ids,
        large_group().user_ids
    );
    c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
