use super::*;
use actix_web::{App, cookie::Cookie, test as http_test, web};

const SETTINGS: &str = r#"{
    "display_name": "Enterprise SSO",
    "issuer": "https://idp.example.com/tenant",
    "client_id": "console",
    "client_authentication": "client_secret_basic",
    "redirect_uri": "https://console.example.com/api/auth/oidc/callback",
    "web_origin": "https://console.example.com",
    "session_ttl_seconds": 28800
}"#;

#[test]
fn accepts_exact_https_endpoints_and_rejects_ambiguous_urls() {
    let settings: Settings = serde_json::from_str(SETTINGS).unwrap();
    settings.validate().unwrap();
    assert!(https_url("https://idp.example.com").is_some());
    for value in [
        "http://idp.example.com",
        "https://idp.example.com?",
        "https://idp.example.com#",
        "https://*.example.com",
        "https://user@idp.example.com",
        "https://idp.example.com:443",
        "https://idp.example.com/a/../tenant",
    ] {
        assert!(https_url(value).is_none(), "{value}");
    }
    let mut settings = settings;
    settings.redirect_uri.push('/');
    assert!(settings.validate().is_err());
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn web_and_cli_share_revision_guards_secret_versions_and_audit() {
    const MIGRATION: &str = include_str!("../../source/database/migrate_sso.sql");
    const PASSWORD: &str = "fixture-password";
    const SECRET: &str = "fixture-client-secret";
    let key = openssl::base64::encode_block(&[11; 32]);
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("sso_test_{}", uuid::Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema} -c timezone=UTC"));
    let pool = Pool::builder(deadpool_postgres::Manager::new(
        config,
        tokio_postgres::NoTls,
    ))
    .max_size(8)
    .build()
    .unwrap();
    let mut client = pool.get().await.unwrap();
    client
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    for sql in [
        include_str!("../../source/database/init.sql"),
        include_str!("../../source/database/migrate_open_api.sql"),
        include_str!("../../source/database/migrate_account_security.sql"),
    ] {
        client.batch_execute(sql).await.unwrap();
    }
    assert!(!cli::storage_initialized(&pool).await.unwrap());
    client.batch_execute(MIGRATION).await.unwrap();
    client.batch_execute(LOGIN_SCHEMA).await.unwrap();
    assert!(cli::storage_initialized(&pool).await.unwrap());
    let password_hash = crate::identity::generate_hash_password(
        PASSWORD,
        crate::config::PasswordHashConfig { m: 1, t: 1, p: 1 },
    )
    .unwrap();
    client.execute(
        "INSERT INTO users(id,username,password,role) VALUES(1,'sso-admin',$1,1),(2,'sso-member',$1,2)",
        &[&password_hash],
    ).await.unwrap();
    client
        .batch_execute(
            "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES(1,'https://fixture.example.invalid','admin');
             INSERT INTO session(user_id,token,csrf_token,totp_verify_successful,oidc_identity_id)
             VALUES(1,'admin-session','admin-csrf',TRUE,(SELECT id FROM oidc_identity WHERE user_id=1)),
                   (2,'member-session','member-csrf',TRUE,NULL)",
        )
        .await
        .unwrap();

    let app = http_test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(crate::config::ServerConfig {
                host: "127.0.0.1".into(),
                port: 0,
                encrypt_key: key.clone(),
                max_body_size: 1024 * 1024,
            }))
            .configure(crate::http::configure)
            .wrap(crate::middlewares::csrfmiddleware::CsrfMiddleware)
            .wrap(crate::middlewares::smiddleware::AuthMiddleware)
            .wrap(crate::api_response::ApiErrorMiddleware),
    )
    .await;
    let path = "/api/config/sso";
    let admin = |request: http_test::TestRequest| {
        request
            .cookie(Cookie::new("session", "admin-session"))
            .insert_header(("X-CSRF-Token", "admin-csrf"))
    };
    let mut settings: Value = serde_json::from_str(SETTINGS).unwrap();
    settings["username_claim"] = json!("directory.login");
    settings["email_claim"] = json!("mail");
    let payload = json!({"document":settings,"expected_revision":1,"change_reason":"SSO fixture"});
    let get =
        http_test::call_service(&app, http_test::TestRequest::get().uri(path).to_request()).await;
    assert_eq!(get.status(), StatusCode::UNAUTHORIZED);
    let get = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri(path)
            .cookie(Cookie::new("session", "member-session"))
            .to_request(),
    )
    .await;
    assert_eq!(get.status(), StatusCode::FORBIDDEN);
    let response = http_test::call_service(
        &app,
        http_test::TestRequest::put()
            .uri(path)
            .cookie(Cookie::new("session", "admin-session"))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let response = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri(path))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let denied: Value = http_test::read_body_json(response).await;
    assert_eq!(denied["code"], "step_up_required");
    let response = http_test::call_service(
        &app,
        admin(http_test::TestRequest::post().uri("/api/user/security/verify"))
            .set_json(json!({"purpose":"sso_configuration", "password":PASSWORD}))
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri(path))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let stale = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri(path))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let saved_draft = read(&pool).await.unwrap();
    assert_eq!(saved_draft["revision"], 2);
    assert_eq!(
        saved_draft["draft"]["document"]["username_claim"],
        "directory.login"
    );
    assert_eq!(saved_draft["draft"]["document"]["email_claim"], "mail");

    let revision = |expected_revision| Revision {
        expected_revision,
        change_reason: "CLI test".into(),
    };
    let context = AuditContext::cli("sso secret set");
    let (first, second) = tokio::join!(
        save(
            &pool,
            revision(2),
            Change::Secret(SECRET.into()),
            &key,
            Actor::Cli,
            &context
        ),
        save(
            &pool,
            revision(2),
            Change::Secret(SECRET.into()),
            &key,
            Actor::Cli,
            &context
        ),
    );
    let (saved, error) = match (first, second) {
        (Ok(saved), Err(error)) | (Err(error), Ok(saved)) => (saved, error),
        results => panic!("expected one commit and one conflict: {results:?}"),
    };
    assert_eq!(error.status, StatusCode::CONFLICT);
    assert_eq!(saved["draft"]["secret_version"], 3);
    assert!(saved["active_revision"].is_null());
    assert!(!saved.to_string().contains(SECRET));
    let get = http_test::call_service(
        &app,
        admin(http_test::TestRequest::get().uri(path)).to_request(),
    )
    .await;
    let body: Value = http_test::read_body_json(get).await;
    assert_eq!(body["data"], saved);
    assert_eq!(
        validate(&pool, None, &key).await.unwrap()["secret_version"],
        3
    );
    assert!(
        validate(&pool, None, &openssl::base64::encode_block(&[12; 32]))
            .await
            .is_err()
    );
    let mut next: Settings = serde_json::from_str(SETTINGS).unwrap();
    next.issuer.push_str("/new");
    let changed = save(
        &pool,
        revision(3),
        Change::Settings(next),
        &key,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    assert!(changed["draft"]["secret_version"].is_null());
    assert_eq!(
        validate(&pool, Some(3), &key).await.unwrap()["secret_version"],
        3
    );

    client.batch_execute(MIGRATION).await.unwrap();
    let history = history(&pool).await.unwrap();
    assert_eq!(history["revisions"].as_array().unwrap().len(), 4);
    assert!(!history.to_string().contains(SECRET));
    let ciphertext: Vec<u8> = client
        .query_one("SELECT ciphertext FROM sso_client_secret", &[])
        .await
        .unwrap()
        .get(0);
    assert!(
        !ciphertext
            .windows(SECRET.len())
            .any(|window| window == SECRET.as_bytes())
    );
    let audit_count: i64 = client
        .query_one(
            "SELECT count(*) FROM audit_event WHERE action='config.sso.update'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audit_count, 3);

    let settings: Settings = serde_json::from_str(SETTINGS).unwrap();
    let issuer = settings.issuer.clone();
    let provider = provider::Provider::new(provider::TrustConfig {
        issuer: settings.issuer,
        web_origin: settings.web_origin.clone(),
        callback_origin: settings.web_origin,
        ca_certificate_file: None,
        ..provider::TrustConfig::default()
    });
    let activation = lifecycle::change_activation(
        &pool,
        &provider,
        &key,
        revision(4),
        lifecycle::Activation::Rollback(3),
        Actor::Cli,
        &context,
    )
    .await
    .unwrap_err();
    assert_eq!(activation.code, "oidc_trial_required");
    client
        .batch_execute("UPDATE users SET enable_2fa=TRUE,totp_secret='fixture' WHERE id=1")
        .await
        .unwrap();
    let trial = lifecycle::invitation(
        &pool,
        &provider,
        1,
        3,
        lifecycle::TRIAL,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap_err();
    assert_eq!(trial.code, "oidc_pilot_binding_required");
    client
        .execute(
            "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES(1,$1,'trial-subject')",
            &[&issuer],
        )
        .await
        .unwrap();
    let trial = lifecycle::invitation(
        &pool,
        &provider,
        1,
        3,
        lifecycle::TRIAL,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    let invite: uuid::Uuid = serde_json::from_value(trial["id"].clone()).unwrap();
    let state = "test-state";
    let proof = "test-browser-secret";
    let (nonce, tag, encrypted) =
        crate::identity::encrypt_data(&[b'a'; 43], &encryption_key(&key).unwrap()).unwrap();
    let ciphertext = [nonce, tag, encrypted].concat();
    client
        .execute(
            "UPDATE oidc_invitation SET started_at=NOW() WHERE id=$1",
            &[&invite],
        )
        .await
        .unwrap();
    client.execute(
        "INSERT INTO oidc_login_transaction(state_hash,browser_hash,revision,nonce,encrypted_verifier,return_path,invitation_id,local_session_id)
         VALUES($1,$2,3,'test-nonce',$3,'/setting/sso',$4,(SELECT id FROM session WHERE token='admin-session'))",
        &[&openssl::sha::sha256(b"trial-state").to_vec(),&openssl::sha::sha256(proof.as_bytes()).to_vec(),&ciphertext,&invite],
    ).await.unwrap();
    let pending = browser::consume(&pool, &key, "trial-state", proof)
        .await
        .unwrap();
    let identity = |subject: &str| provider::Identity {
        subject: subject.into(),
        username: "pilot".into(),
        email: "pilot@example.invalid".into(),
        sid: None,
        auth_time: None,
        issued_at: 0,
    };
    assert_eq!(
        browser::complete_invitation(&pool, &pending, invite, identity("unbound"), &context)
            .await
            .unwrap_err()
            .code,
        "oidc_pilot_binding_required"
    );
    browser::complete_invitation(&pool, &pending, invite, identity("trial-subject"), &context)
        .await
        .unwrap();
    assert_eq!(
        lifecycle::trial_status(&pool, invite).await.unwrap()["status"],
        "passed"
    );
    client.execute("INSERT INTO oidc_login_transaction(state_hash,browser_hash,revision,generation,nonce,encrypted_verifier,return_path)
                    VALUES ($1,$2,3,1,'test-nonce',$3,'/')", &[&openssl::sha::sha256(state.as_bytes()).to_vec(),&openssl::sha::sha256(proof.as_bytes()).to_vec(),&ciphertext]).await.unwrap();
    assert!(
        browser::consume(&pool, &key, state, "wrong-browser")
            .await
            .is_err()
    );
    let (a, b) = tokio::join!(
        browser::consume(&pool, &key, state, proof),
        browser::consume(&pool, &key, state, proof)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let enabled = lifecycle::change_activation(
        &pool,
        &provider,
        &key,
        revision(4),
        lifecycle::Activation::Rollback(3),
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    assert_eq!(enabled["revision"], 5);
    assert_eq!(enabled["active_revision"], 3);
    client
        .batch_execute(
            "SELECT setval(pg_get_serial_sequence('users','id'),(SELECT max(id) FROM users))",
        )
        .await
        .unwrap();
    let identity = provider::Identity {
        subject: "99999".into(),
        username: "provisioned".into(),
        email: "provisioned@example.invalid".into(),
        sid: None,
        auth_time: None,
        issued_at: 0,
    };
    let tx = client.transaction().await.unwrap();
    lifecycle::config_lock(&tx).await.unwrap();
    let account = registration::provision(&tx, &issuer, &identity, &context)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let user = client
        .query_one(
            "SELECT username,email,password,role,sso_only FROM users WHERE id=$1",
            &[&account.id],
        )
        .await
        .unwrap();
    assert_ne!(account.id.to_string(), identity.subject);
    assert_eq!(user.get::<_, &str>("username"), identity.username);
    assert_eq!(user.get::<_, &str>("email"), identity.email);
    assert_eq!(user.get::<_, &str>("password"), "1");
    assert_eq!(user.get::<_, i32>("role"), crate::access::READ_ONLY);
    assert!(user.get::<_, bool>("sso_only"));
    client
        .execute(
            "UPDATE users SET password=$1,enable_2fa=TRUE,totp_secret='fixture' WHERE id=$2",
            &[&password_hash, &account.id],
        )
        .await
        .unwrap();
    assert!(
        crate::identity::get_password_and_id_from_database(&pool, &identity.username)
            .await
            .unwrap()
            .is_none()
    );
    client
        .execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful,oidc_identity_id)
         VALUES($1,'provisioned-session','fixture-csrf',TRUE,$2)",
            &[&account.id, &account.identity_id],
        )
        .await
        .unwrap();
    let methods = crate::account_security::verification_methods(
        &pool,
        account.id,
        "provisioned-session",
        Some(crate::account_security::Purpose::TotpBinding),
    )
    .await
    .unwrap();
    assert_eq!(
        json!(methods),
        json!({"password":false,"totp":false,"email":true,"default_method":"email","password_change_allowed":false})
    );
    let tx = client.transaction().await.unwrap();
    lifecycle::config_lock(&tx).await.unwrap();
    let mut identity = identity;
    identity.subject = "different".into();
    identity.username = "different".into();
    assert_eq!(
        registration::provision(&tx, &issuer, &identity, &context)
            .await
            .err()
            .unwrap()
            .code,
        "oidc_account_conflict"
    );
    tx.rollback().await.unwrap();
    let admin = crate::admin::get_user_base_info(&pool, 1).await.unwrap();
    let session = UserSession {
        session: "admin-session".into(),
    };
    let invitation = registration::invite(
        &pool,
        &provider,
        "invite@example.invalid",
        3,
        false,
        &key,
        &crate::network_proxy::GlobalProxyState::system(),
        Actor::Admin(&admin, &session),
        &context,
    )
    .await
    .unwrap();
    let id: uuid::Uuid = invitation["link"]
        .as_str()
        .unwrap()
        .split('=')
        .next_back()
        .unwrap()
        .parse()
        .unwrap();
    let generation = lifecycle::active(&client)
        .await
        .unwrap()
        .unwrap()
        .generation;
    registration::check_invitation(&client, id, generation)
        .await
        .unwrap();
    let tx = client.transaction().await.unwrap();
    assert!(
        registration::redeem(&tx, id, generation, "other@example.invalid")
            .await
            .is_err()
    );
    assert!(
        registration::redeem(&tx, id, generation + 1, "invite@example.invalid")
            .await
            .is_err()
    );
    registration::redeem(&tx, id, generation, "Invite@example.invalid")
        .await
        .unwrap();
    assert!(
        registration::redeem(&tx, id, generation, "invite@example.invalid")
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
    assert!(
        registration::check_invitation(&client, id, generation)
            .await
            .is_err()
    );
    let disabled = lifecycle::change_activation(
        &pool,
        &provider,
        &key,
        revision(5),
        lifecycle::Activation::Disable,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    assert_eq!(disabled["revision"], 6);
    assert!(disabled["active_revision"].is_null());
    let oidc: i64 = client
        .query_one(
            "SELECT id FROM oidc_identity WHERE issuer=$1 AND subject='trial-subject'",
            &[&issuer],
        )
        .await
        .unwrap()
        .get(0);
    client.execute(
        "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful,oidc_identity_id,oidc_client_id,oidc_sid)
         VALUES(1,'logout-a','csrf-a',TRUE,$1,'console','sid-a'),
               (1,'logout-b','csrf-b',FALSE,$1,'console','sid-b'),
               (1,'logout-other-client','csrf-c',TRUE,$1,'other-client','sid-a'),
               (1,'local-password','csrf-local',TRUE,NULL,NULL,NULL)",
        &[&oidc],
    ).await.unwrap();
    let issued_at = chrono::Utc::now().timestamp();
    let mut claims = provider::logout::LogoutClaims {
        issuer: issuer.clone(),
        audiences: vec!["other-client".into()],
        issued_at,
        jwt_id: "logout-1".into(),
        sid: Some("sid-a".into()),
        subject: None,
    };
    assert_eq!(
        logout::apply(&pool, &claims, &context)
            .await
            .unwrap_err()
            .code,
        "oidc_logout_invalid"
    );
    claims.audiences = vec!["console".into()];
    claims.subject = Some("wrong-subject".into());
    assert_eq!(logout::apply(&pool, &claims, &context).await.unwrap(), 0);
    claims.subject = None;
    claims.jwt_id = "logout-2".into();
    assert_eq!(logout::apply(&pool, &claims, &context).await.unwrap(), 1);
    assert_eq!(logout::apply(&pool, &claims, &context).await.unwrap(), 0);
    claims.jwt_id = "logout-3".into();
    claims.sid = None;
    claims.subject = Some("trial-subject".into());
    assert_eq!(logout::apply(&pool, &claims, &context).await.unwrap(), 1);
    let kept = client.query(
        "SELECT token FROM session WHERE token IN ('logout-a','logout-b','logout-other-client','local-password') AND is_enable ORDER BY token",
        &[],
    ).await.unwrap().iter().map(|row|row.get::<_,String>(0)).collect::<Vec<_>>();
    assert_eq!(kept, ["local-password", "logout-other-client"]);
    let tx = client.transaction().await.unwrap();
    let before = provider::Identity {
        subject: "trial-subject".into(),
        username: "pilot".into(),
        email: "pilot@example.invalid".into(),
        sid: Some("sid-b".into()),
        auth_time: None,
        issued_at,
    };
    assert!(
        logout::check_login(&tx, &issuer, "console", &before)
            .await
            .is_err()
    );
    let after = provider::Identity {
        issued_at: issued_at + 1,
        ..before
    };
    logout::check_login(&tx, &issuer, "console", &after)
        .await
        .unwrap();
    tx.rollback().await.unwrap();
    client
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
