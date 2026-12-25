use super::*;
use serde_json::json;

#[test]
fn referenced_policy_never_becomes_unrestricted_on_missing_or_empty_groups() {
    let id = Uuid::new_v4();
    let mut policy = LoginIpPolicy {
        entries: vec![],
        group_ids: vec![id],
        groups: vec![],
    };
    assert!(policy.effective().is_err());
    assert_eq!(policy.response(None)["data"]["enabled"], true);
    assert_eq!(
        policy.response(None)["data"]["groups"][0]["available"],
        false
    );
    policy.groups.push(IpGroup {
        id,
        name: "office".into(),
        values: vec![],
    });
    assert!(policy.effective().is_err());
    policy.groups[0].values = vec!["192.0.2.0/24".into(), "2001:db8::/64".into()];
    let effective = policy.effective().unwrap();
    assert!(login_ip_is_allowed(
        &effective,
        Some("192.0.2.3".parse().unwrap())
    ));
    assert!(!login_ip_is_allowed(&effective, None));
    policy.groups[0].values = vec!["not-an-ip".into()];
    assert!(policy.effective().is_err());
    policy.groups[0].values = vec!["192.0.2.0/24".into(); MAX_EFFECTIVE_ENTRIES + 1];
    assert!(policy.effective().is_err());
}

#[actix_web::test]
#[ignore = "requires LOGIN_IP_TEST_DATABASE_URL; creates an isolated schema"]
async fn http_references_follow_updates_enforce_ownership_and_fail_closed() {
    use actix_web::{App, HttpMessage, dev::Service, test, web};
    use deadpool_postgres::Manager;
    let mut config: tokio_postgres::Config = std::env::var("LOGIN_IP_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("login_ip_groups_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema}"));
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(4)
        .build()
        .unwrap();
    let client = pool.get().await.unwrap();
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    for _ in 0..2 {
        client
            .batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        client
            .batch_execute(include_str!(
                "../../source/database/migrate_config_groups.sql"
            ))
            .await
            .unwrap();
    }
    let password = crate::identity::generate_hash_password(
        "allowlist-test-password",
        crate::config::PasswordHashConfig { m: 1, t: 1, p: 1 },
    )
    .unwrap();
    client.execute("INSERT INTO users(id,username,password,role,limit_login,enable_2fa) VALUES(1,'admin',$1,1,false,false),(2,'normal',$1,2,false,false),(3,'other',$1,2,false,false)", &[&password]).await.unwrap();
    let id = Uuid::new_v4();
    let foreign = Uuid::new_v4();
    let wrong_kind = Uuid::new_v4();
    for (id, owner, kind, name, entries) in [
        (
            id,
            2,
            "ip",
            "Office",
            json!(["192.0.2.0/24", "2001:db8::/64"]),
        ),
        (foreign, 3, "ip", "Private", json!(["0.0.0.0/0"])),
        (wrong_kind, 2, "asn", "ASNs", json!([13335])),
    ] {
        client.execute("INSERT INTO user_config_group(id,owner_id,kind,name,entries) VALUES($1,$2,$3,$4,$5)", &[&id,&owner,&kind,&name,&entries]).await.unwrap();
    }
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(crate::config::ServerConfig {
                host: "127.0.0.1".into(),
                hosts: Vec::new(),
                port: 0,
                encrypt_key: openssl::base64::encode_block(&[7_u8; 32]),
                max_body_size: 1024 * 1024,
            }))
            .app_data(web::Data::new(
                crate::human_verification::HumanVerificationService::new(Default::default())
                    .unwrap(),
            ))
            .route(
                "/api/user/login",
                web::post().to(crate::handlers::user::user_login_h),
            )
            .wrap_fn(|req, svc| {
                let admin = req.headers().contains_key("x-test-admin");
                req.extensions_mut().insert(crate::admin::UserBaseI {
                    id: if admin { 1 } else { 2 },
                    role: if admin { 1 } else { 2 },
                    username: if admin { "admin" } else { "normal" }.into(),
                    email: None,
                    limit_login: false,
                    enable_2fa: false,
                });
                svc.call(req)
            })
            .service(crate::handlers::login_allowlist::get_login_ip_allowlist)
            .service(crate::handlers::login_allowlist::update_login_ip_allowlist)
            .service(crate::handlers::login_allowlist::get_managed_login_ip_allowlist)
            .service(crate::handlers::login_allowlist::update_managed_login_ip_allowlist),
    )
    .await;
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/user/security/login-ip-allowlist")
            .set_json(json!({"entries":["198.51.100.8","198.51.100.129/24"],"groupIds":[id]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = test::read_body_json(response).await;
    assert_eq!(body["data"]["groupIds"], json!([id]));
    assert_eq!(body["data"]["entries"].as_array().unwrap().len(), 2);
    let allowed = load_login_allowlist(&pool, 2).await.unwrap();
    assert!(login_ip_is_allowed(
        &allowed,
        Some("192.0.2.8".parse().unwrap())
    ));
    assert!(
        crate::login::user_login(
            "normal",
            "allowlist-test-password",
            Some("192.0.2.8".parse().unwrap()),
            &pool
        )
        .await
        .is_ok()
    );
    for bad_id in [foreign, wrong_kind, Uuid::new_v4()] {
        let response = test::call_service(
            &app,
            test::TestRequest::put()
                .uri("/api/user/security/login-ip-allowlist")
                .set_json(json!({"entries":[],"groupIds":[bad_id]}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), 400);
    }
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/user/security/login-ip-allowlist")
            .set_json(json!({"entries":[],"groupIds":vec![id;51]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 400);
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/admin/users/2/login-ip-allowlist")
            .set_json(json!({"entries":[],"groupIds":[]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 403);
    // Legacy clients do not erase references when changing direct entries.
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/user/security/login-ip-allowlist")
            .set_json(json!({"entries":[]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 200);
    let policy = read_policy(&client, 2, false).await.unwrap().unwrap();
    assert_eq!(policy.group_ids, vec![id]);
    assert!(policy.entries.is_empty());
    client
        .execute(
            "UPDATE user_config_group SET entries=$2 WHERE id=$1",
            &[&id, &json!(["203.0.113.0/24"])],
        )
        .await
        .unwrap();
    let allowed = load_login_allowlist(&pool, 2).await.unwrap();
    assert!(!login_ip_is_allowed(
        &allowed,
        Some("192.0.2.8".parse().unwrap())
    ));
    assert!(login_ip_is_allowed(
        &allowed,
        Some("203.0.113.8".parse().unwrap())
    ));
    assert!(
        crate::login::user_login(
            "normal",
            "allowlist-test-password",
            Some("192.0.2.8".parse().unwrap()),
            &pool
        )
        .await
        .is_err()
    );
    assert!(
        crate::login::user_login(
            "normal",
            "allowlist-test-password",
            Some("203.0.113.8".parse().unwrap()),
            &pool
        )
        .await
        .is_ok()
    );
    // Request-level measurements include real password verification, policy DB
    // reads, session creation and audit; local in-process HTTP excludes network.
    client.batch_execute("INSERT INTO users(id,username,password,role) SELECT 100+i,'scale-'||i,'fixture',2 FROM generate_series(0,99) i; INSERT INTO user_config_group(id,owner_id,kind,name,entries) SELECT md5(i::text)::uuid,100+(i%100),'ip','scale-'||i,'[\"10.0.0.0/8\"]'::jsonb FROM generate_series(1,10000) i").await.unwrap();
    let mut large_ids = Vec::new();
    for group_index in 0..50 {
        let group_id = Uuid::new_v4();
        large_ids.push(group_id);
        let values: Vec<_> = (0..200)
            .map(|entry| format!("10.{group_index}.{entry}.1/32"))
            .collect();
        client.execute("INSERT INTO user_config_group(id,owner_id,kind,name,entries) VALUES($1,2,'ip',$2,$3)",&[&group_id,&format!("bounded-{group_index}"),&json!(values)]).await.unwrap();
    }
    for (label, ids, source) in [
        ("no_groups", vec![], "10.0.0.1"),
        ("fifty_groups_10000_entries", large_ids, "10.0.0.1"),
    ] {
        client
            .execute("UPDATE users SET login_ip_group_ids=$1 WHERE id=2", &[&ids])
            .await
            .unwrap();
        let mut times = Vec::new();
        for _ in 0..20 {
            let started = std::time::Instant::now();
            let response = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/user/login")
                    .peer_addr(format!("{source}:12345").parse().unwrap())
                    .set_json(json!({"username":"normal","password":"allowlist-test-password"}))
                    .to_request(),
            )
            .await;
            assert_eq!(response.status(), 200);
            times.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "login_ip_group_request_check {}",
            json!({"case":label,"samples":20,"p50_ms":times[10],"p95_ms":times[18],"max_ms":times[19],"global_groups":10053,"profile":"debug","password_hash":"1 MiB, 1 iteration fixture; not production authentication latency","scope":"actual login HTTP handler in process; includes DB policy, password verification, session and audit; excludes network and notification delivery"})
        );
    }
    client
        .execute(
            "UPDATE users SET login_ip_group_ids=$1 WHERE id=2",
            &[&vec![id]],
        )
        .await
        .unwrap();
    client
        .execute("DELETE FROM user_config_group WHERE id=$1", &[&id])
        .await
        .unwrap();
    assert!(load_login_allowlist(&pool, 2).await.is_err());
    assert!(
        crate::login::user_login(
            "normal",
            "allowlist-test-password",
            Some("203.0.113.8".parse().unwrap()),
            &pool
        )
        .await
        .is_err()
    );
    let response = test::call_service(
        &app,
        test::TestRequest::get()
            .uri("/api/user/security/login-ip-allowlist")
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = test::read_body_json(response).await;
    assert_eq!(body["data"]["enabled"], true);
    assert_eq!(body["data"]["valid"], false);
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/admin/users/2/login-ip-allowlist")
            .insert_header(("x-test-admin", "1"))
            .set_json(json!({"entries":[],"groupIds":[]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 200);
    assert!(login_ip_is_allowed(
        &load_login_allowlist(&pool, 2).await.unwrap(),
        None
    ));
    // Audit failure must roll back both direct addresses and references.
    client
        .batch_execute("ALTER TABLE audit_event RENAME TO audit_event_hidden")
        .await
        .unwrap();
    let response = test::call_service(
        &app,
        test::TestRequest::put()
            .uri("/api/user/security/login-ip-allowlist")
            .set_json(json!({"entries":["192.0.2.1"],"groupIds":[]}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), 500);
    assert!(
        read_policy(&client, 2, false)
            .await
            .unwrap()
            .unwrap()
            .entries
            .is_empty()
    );
    client
        .batch_execute("ALTER TABLE audit_event_hidden RENAME TO audit_event")
        .await
        .unwrap();
    let audits: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM audit_event WHERE changes ? 'login_ip_group_ids'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(audits >= 3);
    let excessive = vec![Uuid::new_v4(); 51];
    assert!(
        client
            .execute(
                "UPDATE users SET login_ip_group_ids=$1 WHERE id=2",
                &[&excessive]
            )
            .await
            .is_err()
    );
    assert!(
        client
            .batch_execute("UPDATE users SET login_ip_group_ids=ARRAY[NULL]::UUID[] WHERE id=2")
            .await
            .is_err()
    );
    client
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
