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

async fn pending_login(
    pool: &Pool,
    key: &str,
    registration_invitation: Option<uuid::Uuid>,
) -> browser::Pending {
    let client = pool.get().await.unwrap();
    let active = lifecycle::active(&client).await.unwrap().unwrap();
    let state = uuid::Uuid::new_v4().to_string();
    let proof = "fixture-browser-proof";
    let (nonce, tag, encrypted) =
        crate::identity::encrypt_data(&[b'a'; 43], &encryption_key(key).unwrap()).unwrap();
    client.execute(
        "INSERT INTO oidc_login_transaction(state_hash,browser_hash,revision,generation,nonce,encrypted_verifier,return_path,registration_invitation_id)
         VALUES($1,$2,$3,$4,'fixture-nonce',$5,'/',$6)",
        &[&openssl::sha::sha256(state.as_bytes()).to_vec(), &openssl::sha::sha256(proof.as_bytes()).to_vec(),
          &active.candidate.revision, &active.generation, &[nonce, tag, encrypted].concat(), &registration_invitation],
    ).await.unwrap();
    drop(client);
    browser::consume(pool, key, &state, proof).await.unwrap()
}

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
        include_str!("../../source/database/migrate_config_groups.sql"),
    ] {
        client.batch_execute(sql).await.unwrap();
    }
    assert!(!cli::storage_initialized(&pool).await.unwrap());
    client.batch_execute(MIGRATION).await.unwrap();
    client.batch_execute(LOGIN_SCHEMA).await.unwrap();
    client.batch_execute(SCIM_SCHEMA).await.unwrap();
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
                hosts: Vec::new(),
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
        email: None,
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
    // Trial succeeds without email, while binding must require a verified email.
    let bind_invite = lifecycle::invitation(
        &pool,
        &provider,
        2,
        3,
        lifecycle::BIND,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    let bind_id: uuid::Uuid = serde_json::from_value(bind_invite["id"].clone()).unwrap();
    client
        .execute(
            "UPDATE oidc_invitation SET started_at=NOW() WHERE id=$1",
            &[&bind_id],
        )
        .await
        .unwrap();
    client.execute(
        "INSERT INTO oidc_login_transaction(state_hash,browser_hash,revision,nonce,encrypted_verifier,return_path,invitation_id,local_session_id)
         VALUES($1,$2,3,'bind-nonce',$3,'/user/security',$4,(SELECT id FROM session WHERE token='member-session'))",
        &[&openssl::sha::sha256(b"bind-state").to_vec(),&openssl::sha::sha256(proof.as_bytes()).to_vec(),&ciphertext,&bind_id],
    ).await.unwrap();
    let bind_pending = browser::consume(&pool, &key, "bind-state", proof)
        .await
        .unwrap();
    assert_eq!(
        browser::complete_invitation(
            &pool,
            &bind_pending,
            bind_id,
            identity("member-sub"),
            &context
        )
        .await
        .unwrap_err()
        .code,
        "oidc_email_required"
    );

    let identity = provider::Identity {
        subject: "99999".into(),
        username: "provisioned".into(),
        email: Some("provisioned@example.invalid".into()),
        sid: None,
        auth_time: None,
        issued_at: 0,
    };
    let tx = client.transaction().await.unwrap();
    lifecycle::config_lock(&tx).await.unwrap();
    let account = registration::provision(
        &tx,
        &issuer,
        &identity,
        identity.email.as_deref().unwrap(),
        &context,
    )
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
    assert_eq!(
        user.get::<_, &str>("email"),
        identity.email.as_deref().unwrap()
    );
    assert_eq!(user.get::<_, &str>("password"), "1");
    assert_eq!(user.get::<_, i32>("role"), crate::access::READ_ONLY);
    assert!(user.get::<_, bool>("sso_only"));

    let login_request = http_test::TestRequest::default().to_http_request();
    let claim = |subject: &str, email: Option<&str>, issued_at: i64| provider::Identity {
        subject: subject.into(),
        username: "directory-user".into(),
        email: email.map(str::to_owned),
        sid: None,
        auth_time: None,
        issued_at,
    };
    for (claimed_email, issued_at, expected) in [
        (None, 1, "provisioned@example.invalid"),
        (
            Some("updated@example.invalid"),
            4,
            "updated@example.invalid",
        ),
        (None, 5, "updated@example.invalid"),
        (Some("older@example.invalid"), 3, "updated@example.invalid"),
    ] {
        let pending = pending_login(&pool, &key, None).await;
        browser::make_session(
            &pool,
            &pending,
            claim("99999", claimed_email, issued_at),
            &login_request,
            &context,
        )
        .await
        .unwrap();
        assert_eq!(
            client
                .query_one("SELECT email FROM users WHERE id=$1", &[&account.id])
                .await
                .unwrap()
                .get::<_, &str>(0),
            expected
        );
    }
    browser::complete_invitation(
        &pool,
        &bind_pending,
        bind_id,
        claim("member-sub", Some("local@example.invalid"), 6),
        &context,
    )
    .await
    .unwrap();
    for (subject, email, user_id, expected) in [
        (
            "member-sub",
            "directory@example.invalid",
            2,
            "local@example.invalid",
        ),
        (
            "99999",
            "LOCAL@example.invalid",
            account.id,
            "updated@example.invalid",
        ),
    ] {
        browser::make_session(
            &pool,
            &pending_login(&pool, &key, None).await,
            claim(subject, Some(email), 6),
            &login_request,
            &context,
        )
        .await
        .unwrap();
        assert_eq!(
            client
                .query_one("SELECT email FROM users WHERE id=$1", &[&user_id])
                .await
                .unwrap()
                .get::<_, &str>(0),
            expected
        );
    }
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
    client
        .batch_execute(
            "INSERT INTO setting(item_type,key,value) VALUES
             ('smtp','host','smtp.example.invalid'),
             ('smtp','sender','noreply@example.invalid'),
             ('smtp','sender_key','encrypted-fixture')
             ON CONFLICT DO NOTHING",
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
        json!({"password":false,"totp":false,"email":true,"sso":false,"default_method":"email","password_change_allowed":false})
    );
    let secret = [41; 20];
    let (nonce, tag, ciphertext_totp) =
        crate::identity::encrypt_data(&secret, &encryption_key(&key).unwrap()).unwrap();
    let totp_secret = openssl::base64::encode_block(&[nonce, tag, ciphertext_totp].concat());
    client
        .execute(
            "UPDATE users SET totp_secret=$1 WHERE id=$2",
            &[&totp_secret, &account.id],
        )
        .await
        .unwrap();
    let login = browser::make_session(
        &pool,
        &pending_login(&pool, &key, None).await,
        claim("99999", Some("after-totp@example.invalid"), 7),
        &login_request,
        &context,
    )
    .await
    .unwrap();
    assert_eq!(
        client
            .query_one("SELECT email FROM users WHERE id=$1", &[&account.id])
            .await
            .unwrap()
            .get::<_, &str>(0),
        "updated@example.invalid"
    );
    let submit_totp = |code: &str| {
        http_test::TestRequest::post()
            .uri("/api/totp/verify")
            .cookie(Cookie::new("session", login.session.clone()))
            .insert_header(("X-CSRF-Token", login.csrf.as_str()))
            .set_json(json!({"token":code}))
            .to_request()
    };
    let rejected = http_test::call_service(&app, submit_totp("invalid")).await;
    assert_eq!(rejected.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        client
            .query_one("SELECT email FROM users WHERE id=$1", &[&account.id])
            .await
            .unwrap()
            .get::<_, &str>(0),
        "updated@example.invalid"
    );
    let current_code = crate::account_security::build_totp(&secret, None)
        .unwrap()
        .generate_current()
        .to_string();
    let accepted = http_test::call_service(&app, submit_totp(&current_code)).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    let refreshed = client
        .query_one(
            "SELECT u.email, s.oidc_pending_email, s.totp_verify_successful FROM users u
         JOIN session s ON s.user_id=u.id WHERE s.token=$1",
            &[&login.session],
        )
        .await
        .unwrap();
    assert_eq!(
        refreshed.get::<_, &str>("email"),
        "after-totp@example.invalid"
    );
    assert!(
        refreshed
            .get::<_, Option<String>>("oidc_pending_email")
            .is_none()
    );
    assert!(refreshed.get::<_, bool>("totp_verify_successful"));
    let tx = client.transaction().await.unwrap();
    lifecycle::config_lock(&tx).await.unwrap();
    let mut identity = identity;
    identity.subject = "different".into();
    identity.username = "different".into();
    identity.email = Some("after-totp@example.invalid".into());
    assert_eq!(
        registration::provision(
            &tx,
            &issuer,
            &identity,
            identity.email.as_deref().unwrap(),
            &context
        )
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
    let missing_email = browser::make_session(
        &pool,
        &pending_login(&pool, &key, Some(id)).await,
        claim("new-user", None, 8),
        &login_request,
        &context,
    )
    .await;
    assert_eq!(missing_email.err().unwrap().code, "oidc_email_required");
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
        email: None,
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

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn scim_v2_provisioning_allowlist_and_admin_protection() {
    const PASSWORD: &str = "fixture-password";
    const SECRET: &str = "fixture-client-secret";
    let raw_key = [17; 32];
    let key = openssl::base64::encode_block(&raw_key);
    let totp_secret = [39; 20];
    let (mut encrypted_totp, tag, ciphertext) =
        crate::identity::encrypt_data(&totp_secret, &raw_key).unwrap();
    encrypted_totp.extend(tag);
    encrypted_totp.extend(ciphertext);
    let encrypted_totp = openssl::base64::encode_block(&encrypted_totp);
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("scim_test_{}", uuid::Uuid::new_v4().simple());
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
        include_str!("../../source/database/migrate_config_groups.sql"),
        include_str!("../../source/database/migrate_sso.sql"),
        LOGIN_SCHEMA,
        SCIM_SCHEMA,
    ] {
        client.batch_execute(sql).await.unwrap();
    }
    let password_hash = crate::identity::generate_hash_password(
        PASSWORD,
        crate::config::PasswordHashConfig { m: 1, t: 1, p: 1 },
    )
    .unwrap();
    client
        .execute(
            "INSERT INTO users(id,username,password,role,email,enable_2fa,totp_secret)
         VALUES(1,'scim-admin',$1,1,'admin@example.invalid',TRUE,$2),
               (2,'scim-member',$1,2,'member@example.invalid',FALSE,NULL)",
            &[&password_hash, &encrypted_totp],
        )
        .await
        .unwrap();
    client
        .batch_execute(
            "SELECT setval(pg_get_serial_sequence('users','id'),(SELECT max(id) FROM users));
             INSERT INTO session(user_id,token,csrf_token,totp_verify_successful)
             VALUES(1,'admin-session','admin-csrf',TRUE),(2,'member-session','member-csrf',TRUE);",
        )
        .await
        .unwrap();

    // Activate SSO revision 3
    let settings: Settings = serde_json::from_str(SETTINGS).unwrap();
    let issuer = settings.issuer.clone();
    let context = AuditContext::cli("scim test");
    save(
        &pool,
        Revision {
            expected_revision: 1,
            change_reason: "draft".into(),
        },
        Change::Settings(settings.clone()),
        &key,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    save(
        &pool,
        Revision {
            expected_revision: 2,
            change_reason: "secret".into(),
        },
        Change::Secret(SECRET.into()),
        &key,
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();
    client
        .execute(
            "INSERT INTO oidc_identity(user_id,issuer,subject) VALUES(1,$1,'admin-sub')",
            &[&issuer],
        )
        .await
        .unwrap();
    let trial_id: uuid::Uuid = client
        .query_one(
            "INSERT INTO oidc_invitation(id,purpose,user_id,revision,secret_version,started_at,completed_at,trial_identity_id)
             VALUES($1,'trial',1,3,3,NOW(),NOW(),(SELECT id FROM oidc_identity WHERE user_id=1)) RETURNING id",
            &[&uuid::Uuid::new_v4()],
        )
        .await
        .unwrap()
        .get(0);
    let _ = trial_id;
    let provider = provider::Provider::new(provider::TrustConfig {
        issuer: settings.issuer.clone(),
        web_origin: settings.web_origin.clone(),
        callback_origin: settings.web_origin.clone(),
        ..provider::TrustConfig::default()
    });
    lifecycle::change_activation(
        &pool,
        &provider,
        &key,
        Revision {
            expected_revision: 3,
            change_reason: "enable".into(),
        },
        lifecycle::Activation::Enable(3),
        Actor::Cli,
        &context,
    )
    .await
    .unwrap();

    let app = http_test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(crate::config::ServerConfig {
                host: "127.0.0.1".into(),
                hosts: Vec::new(),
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

    let admin = |req: http_test::TestRequest| {
        req.cookie(Cookie::new("session", "admin-session"))
            .insert_header(("X-CSRF-Token", "admin-csrf"))
    };

    // Non-admin cannot read SCIM config
    let forbidden = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri("/api/config/sso/scim")
            .cookie(Cookie::new("session", "member-session"))
            .to_request(),
    )
    .await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    // Step-up required for SCIM writes
    let no_step_up = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({"enabled": true, "allow_profile_sync": true, "ip_allowlist": []}))
            .to_request(),
    )
    .await;
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);

    let totp = crate::account_security::build_totp(&totp_secret, None).unwrap();
    let verified = http_test::call_service(
        &app,
        admin(http_test::TestRequest::post().uri("/api/user/security/verify"))
            .set_json(
                json!({"purpose":"sso_configuration", "totp":totp.generate_current().to_string()}),
            )
            .to_request(),
    )
    .await;
    assert_eq!(verified.status(), StatusCode::OK);

    // Cannot enable SCIM without token
    let no_token = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({"enabled": true, "allow_profile_sync": true, "ip_allowlist": []}))
            .to_request(),
    )
    .await;
    assert_eq!(no_token.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // Disabled SCIM returns 403
    let disabled_resp = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri("/api/scim/v2/Users")
            .to_request(),
    )
    .await;
    assert_eq!(disabled_resp.status(), StatusCode::FORBIDDEN);

    // Generate token
    let token_resp = http_test::call_service(
        &app,
        admin(http_test::TestRequest::post().uri("/api/config/sso/scim/token"))
            .set_json(json!({"change_reason": "init"}))
            .to_request(),
    )
    .await;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_body: Value = http_test::read_body_json(token_resp).await;
    let bearer = token_body["data"]["token"].as_str().unwrap().to_owned();
    assert!(bearer.starts_with("nm_scim_"));

    // Enable with allowlist 203.0.113.0/24
    let enabled_resp = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({
                "enabled": true,
                "allow_profile_sync": true,
                "ip_allowlist": ["203.0.113.10/24"],
                "change_reason": "enable scim"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(enabled_resp.status(), StatusCode::OK);
    let enabled_body: Value = http_test::read_body_json(enabled_resp).await;
    assert_eq!(
        enabled_body["data"]["ip_allowlist"],
        json!(["203.0.113.0/24"])
    );

    // Non-allowlisted IP rejected with 403
    let bad_ip_req = http_test::TestRequest::get()
        .uri("/api/scim/v2/Users")
        .peer_addr("198.51.100.5:12345".parse().unwrap())
        .insert_header(("Authorization", format!("Bearer {bearer}")))
        .to_request();
    let bad_ip = http_test::call_service(&app, bad_ip_req).await;
    assert_eq!(bad_ip.status(), StatusCode::FORBIDDEN);

    let scim_req = |req: http_test::TestRequest| {
        req.peer_addr("203.0.113.25:443".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {bearer}")))
    };

    // Invalid token rejected with 401
    let bad_tok = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri("/api/scim/v2/Users")
            .peer_addr("203.0.113.25:443".parse().unwrap())
            .insert_header(("Authorization", "Bearer nm_scim_wrong"))
            .to_request(),
    )
    .await;
    assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

    // Discovery endpoints work and return application/scim+json
    for uri in [
        "/api/scim/v2/ServiceProviderConfig",
        "/api/scim/v2/ResourceTypes",
        "/api/scim/v2/Schemas",
    ] {
        let resp = http_test::call_service(
            &app,
            scim_req(http_test::TestRequest::get().uri(uri)).to_request(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        assert!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("application/scim+json")
        );
    }

    // Create SCIM user with application/scim+json (no externalId to test first-login claim)
    let create_no_ext = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                    "userName": "alice.scim",
                    "emails": [{ "value": "alice.scim@example.invalid", "primary": true }],
                    "active": true
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(create_no_ext.status(), StatusCode::CREATED);
    let alice: Value = http_test::read_body_json(create_no_ext).await;
    let alice_id: i32 = alice["id"].as_str().unwrap().parse().unwrap();

    // Verify classified as automatic registration (sso_only=true, READ_ONLY)
    let alice_row = client
        .query_one(
            "SELECT role, sso_only, password FROM users WHERE id=$1",
            &[&alice_id],
        )
        .await
        .unwrap();
    assert_eq!(alice_row.get::<_, i32>("role"), crate::access::READ_ONLY);
    assert!(alice_row.get::<_, bool>("sso_only"));
    assert_eq!(alice_row.get::<_, &str>("password"), "1");

    // Duplicate username returns 409 uniqueness
    let dup = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "userName": "alice.scim",
                    "emails": [{ "value": "other@example.invalid", "primary": true }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(dup.status(), StatusCode::CONFLICT);

    // Missing email on create returns 400
    let missing_email = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users"))
            .insert_header(("Content-Type", "application/json"))
            .set_payload(json!({ "userName": "noemail" }).to_string())
            .to_request(),
    )
    .await;
    assert_eq!(missing_email.status(), StatusCode::BAD_REQUEST);

    // Create with externalId auto-binds oidc_identity
    let create_ext = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "userName": "bob.scim",
                    "externalId": "idp-bob-1",
                    "emails": [{ "value": "bob.scim@example.invalid", "primary": true }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(create_ext.status(), StatusCode::CREATED);
    let bob: Value = http_test::read_body_json(create_ext).await;
    let bob_id: i32 = bob["id"].as_str().unwrap().parse().unwrap();
    let bob_bound: bool = client
        .query_one(
            "SELECT EXISTS(SELECT 1 FROM oidc_identity WHERE user_id=$1 AND issuer=$2 AND subject='idp-bob-1' AND revoked_at IS NULL)",
            &[&bob_id, &issuer],
        )
        .await
        .unwrap()
        .get(0);
    assert!(bob_bound);

    // Search via POST /Users/.search with filter
    let search_resp = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users/.search"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(json!({ "filter": "externalId eq \"idp-bob-1\"" }).to_string())
            .to_request(),
    )
    .await;
    assert_eq!(search_resp.status(), StatusCode::OK);
    let search_body: Value = http_test::read_body_json(search_resp).await;
    assert_eq!(search_body["totalResults"], 1);
    assert_eq!(search_body["Resources"][0]["userName"], "bob.scim");

    // Claim unlinked SCIM user (alice) requires email when unlinked, binds with email
    let tx = client.transaction().await.unwrap();
    let no_email_id = provider::Identity {
        subject: "alice-sub".into(),
        username: "alice.scim".into(),
        email: None,
        sid: None,
        auth_time: None,
        issued_at: 0,
    };
    assert_eq!(
        scim::claim_unlinked_account(&tx, &issuer, &no_email_id, &context)
            .await
            .err()
            .unwrap()
            .code,
        "oidc_email_required"
    );
    let with_email_id = provider::Identity {
        email: Some("alice.scim@example.invalid".into()),
        ..no_email_id
    };
    let claimed = scim::claim_unlinked_account(&tx, &issuer, &with_email_id, &context)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, alice_id);
    tx.commit().await.unwrap();

    // PATCH non-admin updates username and email
    let patch_resp = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Users/{bob_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                    "Operations": [
                        { "op": "Replace", "path": "userName", "value": "bob.updated" },
                        { "op": "replace", "path": "emails[primary eq true].value", "value": "bob.new@example.invalid" }
                    ]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(patch_resp.status(), StatusCode::OK);
    let updated: Value = http_test::read_body_json(patch_resp).await;
    assert_eq!(updated["userName"], "bob.updated");
    assert_eq!(updated["emails"][0]["value"], "bob.new@example.invalid");
    let scim_email_issued_at: i64 = client
        .query_one(
            "SELECT oidc_email_issued_at FROM users WHERE id=$1",
            &[&bob_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(scim_email_issued_at > 0);

    // Admin user PUT/PATCH syncs profile (username & email), while ignoring deactivation, role/access changes, and DELETE
    let admin_patch_request = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::put().uri("/api/scim/v2/Users/1"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "userName": "admin.synced",
                    "emails": [{ "value": "admin.synced@example.invalid", "primary": true }],
                    "active": false,
                    "roles": [{ "value": "read_only" }]
                })
                .to_string(),
            )
            .to_request(),
    );
    let login_request = http_test::TestRequest::default().to_http_request();
    let pending = pending_login(&pool, &key, None).await;
    let admin_login = browser::make_session(
        &pool,
        &pending,
        provider::Identity {
            subject: "admin-sub".into(),
            username: "scim-admin".into(),
            email: None,
            sid: None,
            auth_time: None,
            issued_at: chrono::Utc::now().timestamp(),
        },
        &login_request,
        &context,
    );
    let (admin_put, admin_login) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::join!(admin_patch_request, admin_login)
    })
    .await
    .expect("concurrent SCIM profile sync and OIDC login should finish");
    assert!(admin_login.is_ok());
    assert_eq!(admin_put.status(), StatusCode::OK);
    let admin_patch = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri("/api/scim/v2/Users/1"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [
                        { "op": "replace", "path": "active", "value": false },
                        { "op": "replace", "path": "entitlements", "value": [{ "value": "read_results" }] }
                    ]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(admin_patch.status(), StatusCode::OK);
    let admin_del = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::delete().uri("/api/scim/v2/Users/1")).to_request(),
    )
    .await;
    assert_eq!(admin_del.status(), StatusCode::NO_CONTENT);
    let admin_row = client
        .query_one(
            "SELECT username, email, role, access_policy IS NULL AS full_access, disabled_at IS NULL AS active, deleted_at IS NULL AS kept FROM users WHERE id=1",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(admin_row.get::<_, &str>("username"), "admin.synced");
    assert_eq!(
        admin_row.get::<_, &str>("email"),
        "admin.synced@example.invalid"
    );
    assert_eq!(admin_row.get::<_, i32>("role"), crate::access::ADMIN);
    assert!(admin_row.get::<_, bool>("full_access"));
    assert!(admin_row.get::<_, bool>("active"));
    assert!(admin_row.get::<_, bool>("kept"));
    let ignored_count: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM audit_event WHERE action='scim.user_ignored' AND outcome='denied'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(ignored_count, 3);

    // Configure custom role mapping and test non-admin role/permission sync + SCIM Groups
    let configure_mappings = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({
                "enabled": true,
                "allow_profile_sync": true,
                "allow_access_sync": true,
                "ip_allowlist": ["203.0.113.0/24"],
                "role_mappings": [
                    {
                        "external_value": "SecOps-Scanners",
                        "role": 2,
                        "permissions": ["read_results", "create_scan", "cancel_scan"]
                    }
                ],
                "change_reason": "configure role mappings"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(configure_mappings.status(), StatusCode::OK);

    // Provision user directly with mapped role via SCIM POST /Users
    let create_mapped = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Users"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "userName": "carol.scim",
                    "emails": [{ "value": "carol.scim@example.invalid", "primary": true }],
                    "roles": [{ "value": "SecOps-Scanners" }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(create_mapped.status(), StatusCode::CREATED);
    let carol: Value = http_test::read_body_json(create_mapped).await;
    let carol_id: i32 = carol["id"].as_str().unwrap().parse().unwrap();
    let carol_role: i32 = client
        .query_one("SELECT role FROM users WHERE id=$1", &[&carol_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(carol_role, crate::access::USER);

    // Attempt to escalate non-admin to admin via roles is ignored (role stays USER)
    let escalate = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Users/{carol_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [{ "op": "replace", "path": "roles", "value": [{ "value": "admin" }] }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(escalate.status(), StatusCode::OK);
    let carol_role_after: i32 = client
        .query_one("SELECT role FROM users WHERE id=$1", &[&carol_id])
        .await
        .unwrap()
        .get(0);
    assert_eq!(carol_role_after, crate::access::USER);

    // PATCH roles to auditor invalidates active session
    client
        .execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,'carol-session','carol-csrf',TRUE)",
            &[&carol_id],
        )
        .await
        .unwrap();
    let to_auditor = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Users/{carol_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [
                        { "op": "replace", "path": "roles", "value": [{ "value": "auditor" }] },
                        { "op": "replace", "path": "entitlements", "value": [{ "value": "read_audit" }] }
                    ]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(to_auditor.status(), StatusCode::OK);
    let carol_session_enabled: bool = client
        .query_one(
            "SELECT is_enable FROM session WHERE token='carol-session'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!carol_session_enabled);

    let carol_uri = format!("/api/scim/v2/Users/{carol_id}");
    for (index, clear_roles) in [
        http_test::TestRequest::put()
            .uri(&carol_uri)
            .set_json(json!({ "roles": [] })),
        http_test::TestRequest::patch()
            .uri(&carol_uri)
            .set_json(json!({
                "Operations": [{ "op": "replace", "path": "roles", "value": [] }]
            })),
    ]
    .into_iter()
    .enumerate()
    {
        let assign_role = http_test::call_service(
            &app,
            scim_req(http_test::TestRequest::put().uri(&carol_uri))
                .set_json(json!({ "roles": [{ "value": "auditor" }] }))
                .to_request(),
        )
        .await;
        assert_eq!(assign_role.status(), StatusCode::OK);
        let token = format!("carol-roles-{index}");
        let csrf_token = format!("carol-roles-csrf-{index}");
        client.execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,$2,$3,TRUE)",
            &[&carol_id, &token, &csrf_token],
        ).await.unwrap();
        let clear_response =
            http_test::call_service(&app, scim_req(clear_roles).to_request()).await;
        assert_eq!(clear_response.status(), StatusCode::OK);
        let user: Value = http_test::read_body_json(clear_response).await;
        assert_eq!(
            user["roles"],
            json!([{ "value": "read_only", "primary": true }])
        );
        assert_eq!(
            user["entitlements"],
            json!([{ "value": "read_results" }, { "value": "export_results" }])
        );
        let session_enabled: bool = client
            .query_one("SELECT is_enable FROM session WHERE token=$1", &[&token])
            .await
            .unwrap()
            .get(0);
        assert!(!session_enabled);
    }

    // SCIM Group reconciles non-admin member (bob -> USER) and ignores admin member
    let create_group = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::post().uri("/api/scim/v2/Groups"))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
                    "displayName": "SecOps-Scanners",
                    "members": [{ "value": bob_id.to_string() }, { "value": "1" }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(create_group.status(), StatusCode::CREATED);
    let group: Value = http_test::read_body_json(create_group).await;
    let group_id = group["id"].as_str().unwrap();
    assert_eq!(
        client
            .query_one("SELECT role FROM users WHERE id=$1", &[&bob_id])
            .await
            .unwrap()
            .get::<_, i32>(0),
        crate::access::USER
    );
    assert_eq!(
        client
            .query_one("SELECT role FROM users WHERE id=1", &[])
            .await
            .unwrap()
            .get::<_, i32>(0),
        crate::access::ADMIN
    );

    // Removing bob from the group downgrades bob back to READ_ONLY
    let remove_member = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Groups/{group_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [
                        { "op": "remove", "path": format!("members[value eq \"{bob_id}\"]") }
                    ]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(remove_member.status(), StatusCode::OK);
    assert_eq!(
        client
            .query_one("SELECT role FROM users WHERE id=$1", &[&bob_id])
            .await
            .unwrap()
            .get::<_, i32>(0),
        crate::access::READ_ONLY
    );

    // Disable allow_profile_sync -> PATCH username ignored
    let disable_sync = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({
                "enabled": true,
                "allow_profile_sync": false,
                "ip_allowlist": ["203.0.113.0/24"],
                "change_reason": "no sync"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(disable_sync.status(), StatusCode::OK);
    let no_sync_patch = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Users/{bob_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [{ "op": "replace", "path": "userName", "value": "bob.ignored" }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(no_sync_patch.status(), StatusCode::OK);
    let no_sync_body: Value = http_test::read_body_json(no_sync_patch).await;
    assert_eq!(no_sync_body["userName"], "bob.updated");

    // Deactivate bob invalidates session
    client
        .execute(
            "INSERT INTO session(user_id,token,csrf_token,totp_verify_successful) VALUES($1,'bob-session','bob-csrf',TRUE)",
            &[&bob_id],
        )
        .await
        .unwrap();
    let deactivate = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::patch().uri(&format!("/api/scim/v2/Users/{bob_id}")))
            .insert_header(("Content-Type", "application/scim+json"))
            .set_payload(
                json!({
                    "Operations": [{ "op": "replace", "path": "active", "value": false }]
                })
                .to_string(),
            )
            .to_request(),
    )
    .await;
    assert_eq!(deactivate.status(), StatusCode::OK);
    let bob_session_active: bool = client
        .query_one(
            "SELECT is_enable FROM session WHERE token='bob-session'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!bob_session_active);

    // Delete bob soft-deletes and revokes oidc_identity
    let del_bob = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::delete().uri(&format!("/api/scim/v2/Users/{bob_id}")))
            .to_request(),
    )
    .await;
    assert_eq!(del_bob.status(), StatusCode::NO_CONTENT);
    let bob_deleted: bool = client
        .query_one(
            "SELECT deleted_at IS NOT NULL FROM users WHERE id=$1",
            &[&bob_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(bob_deleted);
    let bob_oidc_revoked: bool = client
        .query_one(
            "SELECT revoked_at IS NOT NULL FROM oidc_identity WHERE user_id=$1",
            &[&bob_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(bob_oidc_revoked);

    // Reusable IP group allowlist works and fails closed if group is deleted
    let ip_group_id = uuid::Uuid::new_v4();
    client
        .execute(
            "INSERT INTO user_config_group(id, owner_id, kind, name, entries)
             VALUES($1, 1, 'ip', 'SCIM IdP Egress', '[\"198.51.100.0/24\"]'::jsonb)",
            &[&ip_group_id],
        )
        .await
        .unwrap();
    let group_saved = http_test::call_service(
        &app,
        admin(http_test::TestRequest::put().uri("/api/config/sso/scim"))
            .set_json(json!({
                "enabled": true,
                "allow_profile_sync": false,
                "ip_allowlist": ["203.0.113.0/24"],
                "ip_group_ids": [ip_group_id],
                "change_reason": "attach ip group"
            }))
            .to_request(),
    )
    .await;
    assert_eq!(group_saved.status(), StatusCode::OK);
    let group_body: Value = http_test::read_body_json(group_saved).await;
    assert_eq!(group_body["data"]["ip_group_ids"], json!([ip_group_id]));
    assert_eq!(group_body["data"]["ip_allowlist_valid"], json!(true));
    let from_group_ok = http_test::call_service(
        &app,
        http_test::TestRequest::get()
            .uri("/api/scim/v2/Users")
            .peer_addr("198.51.100.42:443".parse().unwrap())
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .to_request(),
    )
    .await;
    assert_eq!(from_group_ok.status(), StatusCode::OK);
    client
        .execute("DELETE FROM user_config_group WHERE id=$1", &[&ip_group_id])
        .await
        .unwrap();
    let group_deleted_closed = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::get().uri("/api/scim/v2/Users")).to_request(),
    )
    .await;
    assert_eq!(group_deleted_closed.status(), StatusCode::FORBIDDEN);

    // Revoke token disables SCIM
    let revoke = http_test::call_service(
        &app,
        admin(http_test::TestRequest::delete().uri("/api/config/sso/scim/token")).to_request(),
    )
    .await;
    assert_eq!(revoke.status(), StatusCode::OK);
    let after_revoke = http_test::call_service(
        &app,
        scim_req(http_test::TestRequest::get().uri("/api/scim/v2/Users")).to_request(),
    )
    .await;
    assert_eq!(after_revoke.status(), StatusCode::FORBIDDEN);

    client
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}
