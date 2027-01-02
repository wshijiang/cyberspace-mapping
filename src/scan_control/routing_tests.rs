use super::*;
use crate::{
    identity::hash_scanner_token,
    scan_control::dispatch::{ApplyTaskError, apply_task, recover_scanner_task},
};
use uuid::Uuid;

const PEPPER: &str = "routing-test-pepper-with-sufficient-length";
const TOKEN: &str = "routing-test-runtime-token";

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn equivalent_ports_reuse_active_and_legacy_successful_work() {
    let f = Fixture::new().await;
    let (task, _, _) = f.task("automatic", None).await;
    let mut c = f.pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    let key = "sequential_subnet:192.0.2.1/32";
    let now = crate::clock::get_unix_epoch_ms();
    tx.execute(
        "UPDATE scan_task SET generation_key=$2,task_port='80-81,443' WHERE id=$1",
        &[&task, &key],
    )
    .await
    .unwrap();
    for status in ["pending", "running"] {
        tx.execute(
            "UPDATE scan_task SET task_status=$2 WHERE id=$1",
            &[&task, &status],
        )
        .await
        .unwrap();
        for ports in ["443,80,81", "80-81,443,80", "00080-81,443"] {
            assert_eq!(
                crate::target_generated::history::plan_key("port_only", ports),
                crate::target_generated::history::plan_key("port_only", "80-81,443")
            );
            assert!(
                !crate::target_generated::history::eligible(
                    &tx,
                    key,
                    "port_only",
                    ports,
                    1000,
                    now + 60000
                )
                .await
                .unwrap()
            );
        }
        assert!(
            crate::target_generated::history::eligible(&tx, key, "port_only", "80,443", 1000, now)
                .await
                .unwrap()
        );
    }
    tx.execute(
        "UPDATE scan_task SET task_status='succeeded',task_end_time=$2 WHERE id=$1",
        &[&task, &now],
    )
    .await
    .unwrap();
    assert!(
        !crate::target_generated::history::eligible(
            &tx,
            key,
            "port_only",
            "443,80,81",
            604800000,
            now + 60000
        )
        .await
        .unwrap()
    );
    // Invalid old tokens do not make an upgrade or a queue query fail.
    tx.query_one(
        "SELECT scan_port_set('65536,999999999999999999999999,1--2,81-80')",
        &[],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    drop(c);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn due_window_filters_256_running_targets_before_refilling() {
    let f = Fixture::new().await;
    f.scanner().await;
    let profile = crate::admin::get_default_scan_profile_from_database(&f.pool)
        .await
        .unwrap();
    let policy = crate::config::AutomaticTargetConfig {
        enabled: true,
        strategy: "smart_refresh".into(),
        authorized_cidrs: vec!["10.0.0.0/16".into()],
        ipv4_task_prefix: 32,
        pending_low_watermark: 1,
        pending_high_watermark: 2,
        common_ports: "443,80".into(),
        ..Default::default()
    };
    let c = f.pool.get().await.unwrap();
    c.execute("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,task_level,task_source,generation_key,scan_profile,task_status) \
        SELECT $1,'active-'||i,'system',ARRAY['10.0.0.0'::INET+i],'80,443',1,'automatic','sequential_subnet:'||('10.0.0.0'::INET+i)::TEXT,$2,'running' FROM generate_series(0,255) i", &[&f.owner,&profile]).await.unwrap();
    c.execute("INSERT INTO automatic_target_history(generation_key,plan_key,address_family,target) \
        SELECT 'sequential_subnet:'||('10.0.0.0'::INET+i)::TEXT,$1,'ipv4',('10.0.0.0'::INET+i)::TEXT FROM generate_series(0,257) i", &[&crate::target_generated::history::plan_key(&profile,"443,80")]).await.unwrap();
    drop(c);
    let service = crate::target_generated::AutomaticTargetService::new(policy).unwrap();
    assert_eq!(service.refill(&f.pool).await.unwrap().generated, 2);
    let c = f.pool.get().await.unwrap();
    let pending=c.query("SELECT task_target::TEXT[] AS targets FROM scan_task WHERE task_status='pending' ORDER BY task_target", &[]).await.unwrap();
    assert_eq!(pending.len(), 2);
    let targets: Vec<String> = pending
        .into_iter()
        .flat_map(|r| r.get::<_, Vec<String>>("targets"))
        .collect();
    assert_eq!(targets, vec!["10.0.1.0/32", "10.0.1.1/32"]);
    drop(c);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn refill_jumps_the_mandatory_zero_exclusion_in_one_tick() {
    let f = Fixture::new().await;
    f.scanner().await;
    let policy = crate::config::AutomaticTargetConfig {
        enabled: true,
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        pending_low_watermark: 1,
        pending_high_watermark: 2,
        common_ports: "443".into(),
        ..Default::default()
    };
    let service = crate::target_generated::AutomaticTargetService::new(policy).unwrap();
    // Cursor starts at 0 inside the mandatory 0.0.0.0/8 exclusion; a single
    // refill must jump the whole block instead of stalling for hours.
    let report = service.refill(&f.pool).await.unwrap();
    assert_eq!(report.generated, 2);
    let c = f.pool.get().await.unwrap();
    let targets: Vec<String> = c
        .query(
            "SELECT task_target::TEXT[] AS targets FROM scan_task WHERE task_status='pending' ORDER BY task_target",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .flat_map(|r| r.get::<_, Vec<String>>("targets"))
        .collect();
    assert_eq!(targets, vec!["1.0.0.0/24", "1.0.1.0/24"]);
    let cursor: String = c
        .query_one(
            "SELECT cursor->>'position' FROM automatic_target_state WHERE strategy='sequential_subnet'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(cursor, "65538");
    drop(c);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn manual_cursor_update_moves_generation_and_writes_audit() {
    let f = Fixture::new().await;
    f.scanner().await;
    let policy = crate::config::AutomaticTargetConfig {
        enabled: true,
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        pending_low_watermark: 1,
        pending_high_watermark: 2,
        common_ports: "443".into(),
        ..Default::default()
    };
    let service = crate::target_generated::AutomaticTargetService::new(policy).unwrap();
    let user = crate::admin::UserBaseI {
        id: f.owner,
        username: "routing".into(),
        role: 1,
        email: None,
        limit_login: false,
        enable_2fa: false,
    };
    let audit = crate::audit::AuditContext::cli("routing-test");
    let update = service
        .set_cursor(&f.pool, "ipv4", 65_538, &audit, &user)
        .await
        .unwrap();
    assert_eq!(update.target, "1.0.2.0/24");
    assert_eq!(update.previous_position, json!(0));
    // Out-of-range positions and unknown families are rejected.
    assert!(
        service
            .set_cursor(&f.pool, "ipv4", 1 << 24, &audit, &user)
            .await
            .is_err()
    );
    assert!(
        service
            .set_cursor(&f.pool, "ipv5", 0, &audit, &user)
            .await
            .is_err()
    );

    let report = service.refill(&f.pool).await.unwrap();
    assert_eq!(report.generated, 2);
    let c = f.pool.get().await.unwrap();
    let targets: Vec<String> = c
        .query(
            "SELECT task_target::TEXT[] AS targets FROM scan_task WHERE task_status='pending' ORDER BY task_target",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .flat_map(|r| r.get::<_, Vec<String>>("targets"))
        .collect();
    assert_eq!(targets, vec!["1.0.2.0/24", "1.0.3.0/24"]);
    let audited: i64 = c
        .query_one(
            "SELECT COUNT(*) FROM audit_event WHERE category='automatic_target' AND action='cursor.manual_update' AND actor_id=$1",
            &[&f.owner.to_string()],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(audited, 1);
    drop(c);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn dns_preview_and_creation_require_the_same_dual_stack_scanner() {
    use actix_web::{App, HttpMessage, dev::Service, http::StatusCode, test, web};
    let f = Fixture::new().await;
    let dual = f.scanner().await;
    let v6_only = f.scanner().await;
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_info SET supports_ipv6=true,ipv6_ready=true",
        &[],
    )
    .await
    .unwrap();
    c.execute(
        "UPDATE scanner_info SET supports_ipv4=false,ipv4_ready=false WHERE scanner_id=$1",
        &[&v6_only.to_string()],
    )
    .await
    .unwrap();
    drop(c);
    let owner = f.owner;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(MaxMindState::from_directory(
                "/workspace/work/absent-mmdb",
            )))
            .app_data(web::Data::new(crate::runtime_config::RuntimeConfig::new(
                crate::dns_follow_up::DnsFollowUpConfig::default(),
                0,
            )))
            .wrap_fn(move |req, srv| {
                req.extensions_mut().insert(crate::admin::UserBaseI {
                    id: owner,
                    username: "routing".into(),
                    role: 1,
                    email: None,
                    limit_login: false,
                    enable_2fa: false,
                });
                srv.call(req)
            })
            .service(crate::handlers::scan_routing::placement_preview)
            .service(crate::handlers::task::create_dns_task),
    )
    .await;
    let resolvers = json!([{"id":"v6","label":"IPv6 resolver","ip":"2001:db8::53","port":53,"transport":"udp"}]);
    let response=test::call_service(&app,test::TestRequest::post().uri("/api/task/placement-preview")
        .set_json(json!({"targets":["example.com"],"scan_profile":"dns_records","port":"53","dns_resolvers":resolvers})).to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let preview: Value = test::read_body_json(response).await;
    assert_eq!(preview["data"]["preferred_scanner_id"], dual.to_string());
    assert_eq!(preview["data"]["candidates"].as_array().unwrap().len(), 1);
    let response=test::call_service(&app,test::TestRequest::post().uri("/api/task/create-dns")
        .set_json(json!({"domains":["example.com"],"scan_profile":"dns_records","level":1,"dns_resolvers":resolvers})).to_request()).await;
    assert_eq!(response.status(), StatusCode::OK);
    let c = f.pool.get().await.unwrap();
    let family: String = c
        .query_one("SELECT address_family FROM scan_task", &[])
        .await
        .unwrap()
        .get("address_family");
    assert_eq!(family, "ipv4");
    drop(c);
    assert!(matches!(
        apply_task(&f.pool, v6_only, &token(v6_only), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    assert!(
        apply_task(&f.pool, dual, &token(dual), PEPPER)
            .await
            .is_ok()
    );
    drop(app);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn dns_performance_accepts_only_task_scoped_resolution_samples() {
    use actix_web::{App, http::StatusCode, test, web};
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let (task, id, execution) = f.task("automatic", None).await;
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[&scanner.to_string(), &json!({"profiles":["dns_full"]})],
    )
    .await
    .unwrap();
    c.execute("UPDATE scan_task SET task_kind='dns',task_target=ARRAY[]::INET[],dns_targets=ARRAY['example.com'],scan_profile='dns_full' WHERE id=$1", &[&task]).await.unwrap();
    drop(c);
    apply_task(&f.pool, scanner, &token(scanner), PEPPER)
        .await
        .unwrap();
    let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&f.pool)
        .await
        .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(crate::config::SecurityConfig {
                scanner_token_pepper: PEPPER.into(),
            }))
            .app_data(web::Data::new(maintenance))
            .service(crate::handlers::scan_routing::report_performance),
    )
    .await;
    let payload = json!({"scanner_id":scanner,"task_id":id,"performance":{"elapsed_ms":100,"connections":[{"ip":"192.0.2.1","port":443,"elapsed_ms":5,"outcome":"connected"}],"resolved_targets":[{"domain":"EXAMPLE.COM.","ip":"192.0.2.1"}]}});
    for mutation in 0..4 {
        let mut invalid = payload.clone();
        match mutation {
            0 => {
                invalid["performance"]["resolved_targets"][0]["domain"] = json!("other.example.com")
            }
            1 => invalid["performance"]["connections"][0]["ip"] = json!("198.51.100.1"),
            2 => invalid["performance"]["connections"][0]["port"] = json!(22),
            _ => invalid["performance"]["resolved_targets"] = json!([]),
        }
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/scanner/task/performance")
                .insert_header(("Authorization", format!("Bearer {}", token(scanner))))
                .set_json(invalid)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let response = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/scanner/task/performance")
            .insert_header(("Authorization", format!("Bearer {}", token(scanner))))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    let c = f.pool.get().await.unwrap();
    let saved: Value = c
        .query_one(
            "SELECT performance FROM scan_task_execution WHERE id=$1",
            &[&execution],
        )
        .await
        .unwrap()
        .get("performance");
    assert_eq!(saved["connections"][0]["ip"], "192.0.2.1");
    c.execute(
        "UPDATE scan_task SET scan_profile='dns_records' WHERE id=$1",
        &[&task],
    )
    .await
    .unwrap();
    let response = test::call_service(
        &app,
        test::TestRequest::post()
            .uri("/api/scanner/task/performance")
            .insert_header(("Authorization", format!("Bearer {}", token(scanner))))
            .set_json(&payload)
            .to_request(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    drop(c);
    drop(app);
    f.finish().await;
}
fn token(id: Uuid) -> String {
    format!("{TOKEN}-{id}")
}
struct Fixture {
    pool: Pool,
    schema: String,
    owner: i32,
}
impl Fixture {
    async fn new() -> Self {
        let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .expect("disposable PostgreSQL URL")
            .parse()
            .unwrap();
        let schema = format!("routing_{}", Uuid::new_v4().simple());
        config.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            config,
            tokio_postgres::NoTls,
        ))
        .max_size(16)
        .build()
        .unwrap();
        let c = pool.get().await.unwrap();
        c.batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        c.batch_execute(include_str!("../../source/database/init.sql"))
            .await
            .unwrap();
        c.batch_execute(include_str!(
            "../../source/database/migrate_smart_scanning.sql"
        ))
        .await
        .unwrap();
        c.batch_execute(include_str!(
            "../../source/database/migrate_distributed_sharding.sql"
        ))
        .await
        .unwrap();
        c.batch_execute(include_str!(
            "../../source/database/migrate_scanner_diagnostics.sql"
        ))
        .await
        .unwrap();
        c.batch_execute(include_str!("../../source/database/migrate_open_api.sql"))
            .await
            .unwrap();
        let owner=c.query_one("INSERT INTO users(username,password,role) VALUES('routing','unused',0) RETURNING id", &[]).await.unwrap().get("id");
        drop(c);
        Self {
            pool,
            schema,
            owner,
        }
    }
    async fn scanner(&self) -> Uuid {
        let id = Uuid::now_v7();
        let c = self.pool.get().await.unwrap();
        c.execute("INSERT INTO scanner_info(scanner_id,name,create_user,runtime_token_hash,is_enable,last_seen_at,runtime_state,supports_ipv4,ipv4_ready,scan_capabilities,dispatch_scope,publish_global) VALUES($1,$1,$2,$3,true,NOW(),'idle',true,true,$4,'shared',true)", &[&id.to_string(),&self.owner,&hash_scanner_token(&token(id),PEPPER).unwrap(),&json!({"profiles":["port_only","dns_records","vulnerability_scan"],"explicit_dns_resolvers":true})]).await.unwrap();
        id
    }
    async fn task(&self, mode: &str, requested: Option<Uuid>) -> (i32, Uuid, i32) {
        let id = Uuid::now_v7();
        let c = self.pool.get().await.unwrap();
        let task=c.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,task_level,dispatch_mode,scan_profile) VALUES($1,$2,'routing',ARRAY['192.0.2.1'::INET],'443',1,$3,'port_only') RETURNING id", &[&self.owner,&id.to_string(),&mode]).await.unwrap().get("id");
        let execution=c.query_one("INSERT INTO scan_task_execution(execution_id,task_id,requested_scanner_id) VALUES($1,$2,$3) RETURNING id", &[&Uuid::now_v7().to_string(),&task,&requested.map(|id|id.to_string())]).await.unwrap().get("id");
        (task, id, execution)
    }
    async fn preference(&self, task: i32, scanner: Uuid, expires: i64) {
        self.pool.get().await.unwrap().execute("INSERT INTO scan_task_routing(task_id,preferred_scanner_id,prefer_until,decision) VALUES($1,$2,$3,$4) ON CONFLICT(task_id) DO UPDATE SET preferred_scanner_id=$2,prefer_until=$3", &[&task,&scanner.to_string(),&expires,&json!({"policy":"geo_balanced","preferred_scanner_id":scanner})]).await.unwrap();
    }
    async fn finish(self) {
        self.pool
            .get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .unwrap();
    }
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn heartbeat_distinguishes_concurrent_completion_from_lost_lease() {
    use actix_web::{App, test, web};
    use std::time::Duration;

    let f = Fixture::new().await;
    let owner = f.scanner().await;
    let other = f.scanner().await;
    let (task_row, task_id, execution) = f.task("automatic", None).await;
    apply_task(&f.pool, owner, &token(owner), PEPPER)
        .await
        .unwrap();
    let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&f.pool)
        .await
        .unwrap();
    let (history, _history_rx) = crate::scanner_latency::ScannerLatencyHistory::channel();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(crate::config::SecurityConfig {
                scanner_token_pepper: PEPPER.into(),
            }))
            .app_data(web::Data::new(history))
            .app_data(web::Data::new(maintenance))
            .service(crate::handlers::task::scanner_heartbeat_handler),
    )
    .await;
    let heartbeat = |scanner: Uuid, active_task: Uuid| {
        test::TestRequest::post()
            .uri("/api/scanner/heartbeat")
            .insert_header(("Authorization", format!("Bearer {}", token(scanner))))
            .set_json(json!({
                "scanner_id": scanner, "state": "scanning", "active_task_id": active_task,
                "scanner_version": "fixture", "system": {
                    "os_name": "fixture", "os_version": "1", "cpu_model": "fixture",
                    "cpu_cores": 1, "ram_total_mb": 512, "uptime_seconds": 1
                }
            }))
            .to_request()
    };
    let response: serde_json::Value =
        test::call_and_read_body_json(&app, heartbeat(owner, task_id)).await;
    assert_eq!(response["lease"]["status"], "renewed");

    let mut writer = f.pool.get().await.unwrap();
    let transaction = writer.transaction().await.unwrap();
    let writer_pid: i32 = transaction
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    transaction.execute(
        "UPDATE scan_task_execution SET execution_status = 'succeeded', lease_expires_at = NULL WHERE id = $1",
        &[&execution],
    ).await.unwrap();
    transaction
        .execute(
            "UPDATE scan_task SET task_status = 'succeeded' WHERE id = $1",
            &[&task_row],
        )
        .await
        .unwrap();
    let observer = f.pool.get().await.unwrap();
    let (response, ()) = tokio::join!(
        test::call_and_read_body_json::<_, _, serde_json::Value>(&app, heartbeat(owner, task_id)),
        async {
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    let blocked: bool = observer.query_one(
                        "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) \
                         AND query LIKE 'UPDATE scan_task_execution e SET lease_expires_at%');",
                        &[&writer_pid],
                    ).await.unwrap().get(0);
                    if blocked {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("heartbeat renewal should wait behind the final upload");
            transaction.commit().await.unwrap();
        },
    );
    assert_eq!(response["lease"]["status"], "completed");
    assert_eq!(response["lease"]["ttl_ms"], 0);
    assert!(response["lease"]["expires_at_ms"].is_null());

    for (scanner, task) in [(other, task_id), (owner, Uuid::now_v7())] {
        let response: serde_json::Value =
            test::call_and_read_body_json(&app, heartbeat(scanner, task)).await;
        assert_eq!(response["lease"]["status"], "lost");
    }
    drop(app);
    drop(observer);
    drop(writer);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn preference_is_shared_by_claim_and_recovery_then_expires() {
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let b = f.scanner().await;
    let (task, id, _) = f.task("automatic", None).await;
    f.preference(task, b, crate::clock::get_unix_epoch_ms() + 15000)
        .await;
    assert!(matches!(
        apply_task(&f.pool, a, &token(a), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    assert!(matches!(
        recover_scanner_task(&f.pool, a, Some(id), None, &token(a), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    f.preference(task, b, 0).await;
    plan_queue(
        &f.pool,
        &MaxMindState::from_directory("/workspace/work/absent-mmdb"),
    )
    .await
    .unwrap();
    assert_eq!(
        apply_task(&f.pool, a, &token(a), PEPPER)
            .await
            .unwrap()
            .task_id,
        id
    );
    assert!(matches!(
        apply_task(&f.pool, a, &token(a), PEPPER).await,
        Err(ApplyTaskError::UnfinishedTask(_))
    ));
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn disabled_or_draining_preferred_node_does_not_hold_work() {
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let b = f.scanner().await;
    let (task, id, _) = f.task("automatic", None).await;
    f.preference(task, b, crate::clock::get_unix_epoch_ms() + 15000)
        .await;
    f.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE scanner_info SET accepting_tasks=false WHERE scanner_id=$1",
            &[&b.to_string()],
        )
        .await
        .unwrap();
    assert_eq!(
        apply_task(&f.pool, a, &token(a), PEPPER)
            .await
            .unwrap()
            .task_id,
        id
    );
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn selected_mode_and_disabled_routing_preserve_manual_choice() {
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let b = f.scanner().await;
    let (task, id, _) = f.task("selected", Some(a)).await;
    f.preference(task, b, crate::clock::get_unix_epoch_ms() + 15000)
        .await;
    assert_eq!(
        apply_task(&f.pool, a, &token(a), PEPPER)
            .await
            .unwrap()
            .task_id,
        id
    );
    let (task, id, _) = f.task("automatic", None).await;
    f.preference(task, a, crate::clock::get_unix_epoch_ms() + 15000)
        .await;
    f.pool
        .get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO runtime_configuration(namespace,document) VALUES('scan_routing',$1)",
            &[&json!({"enabled":false})],
        )
        .await
        .unwrap();
    assert_eq!(
        apply_task(&f.pool, b, &token(b), PEPPER)
            .await
            .unwrap()
            .task_id,
        id
    );
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn concurrent_scanners_claim_an_execution_once() {
    let f = Fixture::new().await;
    let (_, id, _) = f.task("automatic", None).await;
    let mut scanners = Vec::new();
    for _ in 0..12 {
        scanners.push(f.scanner().await);
    }
    let results =
        futures::future::join_all(scanners.iter().map(|scanner| async {
            apply_task(&f.pool, *scanner, &token(*scanner), PEPPER).await
        }))
        .await;
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(
        results
            .iter()
            .filter_map(|r| r.as_ref().ok())
            .all(|t| t.task_id == id)
    );
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Ok(_) | Err(ApplyTaskError::NoTask)))
    );
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn planner_reserves_compatible_idle_nodes_and_route_feedback_is_idempotent() {
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let b = f.scanner().await;
    let (task, _, execution) = f.task("automatic", None).await;
    let c = f.pool.get().await.unwrap();
    c.execute("UPDATE scan_task_execution SET assigned_scanner_id=$2,execution_status='running',attempt_count=1 WHERE id=$1", &[&execution,&a.to_string()]).await.unwrap();
    drop(c);
    let mut c = f.pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    record_outcome(&tx, execution, true).await.unwrap();
    record_outcome(&tx, execution, true).await.unwrap();
    tx.execute("UPDATE scan_task_execution SET execution_status='pending',assigned_scanner_id=NULL WHERE id=$1", &[&execution]).await.unwrap();
    tx.commit().await.unwrap();
    drop(c);
    let maxmind = MaxMindState::from_directory("/workspace/work/absent-mmdb");
    plan_queue(&f.pool, &maxmind).await.unwrap();
    let c = f.pool.get().await.unwrap();
    let row = c
        .query_one(
            "SELECT preferred_scanner_id FROM scan_task_routing WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>("preferred_scanner_id"), b.to_string());
    assert_eq!(
        c.query_one(
            "SELECT route_failures FROM scanner_target_feedback WHERE scanner_id=$1",
            &[&a.to_string()]
        )
        .await
        .unwrap()
        .get::<_, i32>("route_failures"),
        1
    );
    drop(c);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn zero_port_success_updates_freshness_and_survives_task_deletion() {
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let (task, _, execution) = f.task("automatic", None).await;
    let mut c = f.pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    tx.execute("UPDATE scan_task SET task_source='automatic',generation_key='sequential_subnet:192.0.2.1/32',task_status='succeeded',task_end_time=$2 WHERE id=$1", &[&task,&crate::clock::get_unix_epoch_ms()]).await.unwrap();
    tx.execute("UPDATE scan_task_execution SET execution_status='succeeded',assigned_scanner_id=$2,attempt_count=1,result_port_count=0 WHERE id=$1", &[&execution,&a.to_string()]).await.unwrap();
    crate::target_generated::history::record_result(&tx, task)
        .await
        .unwrap();
    crate::target_generated::history::record_result(&tx, task)
        .await
        .unwrap();
    record_outcome(&tx, execution, false).await.unwrap();
    record_outcome(&tx, execution, false).await.unwrap();
    tx.commit().await.unwrap();
    c.execute("DELETE FROM scan_task WHERE id=$1", &[&task])
        .await
        .unwrap();
    let tx = c.transaction().await.unwrap();
    assert!(
        !crate::target_generated::history::eligible(
            &tx,
            "sequential_subnet:192.0.2.1/32",
            "port_only",
            "443",
            604800000,
            crate::clock::get_unix_epoch_ms()
        )
        .await
        .unwrap()
    );
    let success: i64 = tx
        .query_one("SELECT last_success_at FROM automatic_target_history", &[])
        .await
        .unwrap()
        .get("last_success_at");
    assert!(
        crate::target_generated::history::eligible(
            &tx,
            "sequential_subnet:192.0.2.1/32",
            "port_only",
            "443",
            1000,
            success + 2000
        )
        .await
        .unwrap()
    );
    assert!(
        !crate::target_generated::history::eligible(
            &tx,
            "sequential_subnet:192.0.2.1/32",
            "port_only",
            "443",
            2592000000,
            success + 1728000000
        )
        .await
        .unwrap()
    );
    assert_eq!(
        tx.query_one("SELECT successes FROM scanner_target_feedback", &[])
            .await
            .unwrap()
            .get::<_, i32>("successes"),
        1
    );
    tx.commit().await.unwrap();
    drop(c);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn changed_plan_can_refresh_but_active_compatible_work_is_reused() {
    let f = Fixture::new().await;
    let (task, _, _) = f.task("automatic", None).await;
    let mut c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scan_task SET generation_key='sequential_subnet:192.0.2.1/32' WHERE id=$1",
        &[&task],
    )
    .await
    .unwrap();
    let tx = c.transaction().await.unwrap();
    let now = crate::clock::get_unix_epoch_ms();
    assert!(
        !crate::target_generated::history::eligible(
            &tx,
            "sequential_subnet:192.0.2.1/32",
            "port_only",
            "443",
            1000,
            now
        )
        .await
        .unwrap()
    );
    assert!(
        crate::target_generated::history::eligible(
            &tx,
            "sequential_subnet:192.0.2.1/32",
            "port_only",
            "80",
            1000,
            now
        )
        .await
        .unwrap()
    );
    tx.commit().await.unwrap();
    drop(c);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn performance_requires_owned_live_lease_and_preserves_first_report() {
    use actix_web::{App, http::StatusCode, test, web};
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let (_, id, execution) = f.task("automatic", None).await;
    apply_task(&f.pool, a, &token(a), PEPPER).await.unwrap();
    let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&f.pool)
        .await
        .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(crate::config::SecurityConfig {
                scanner_token_pepper: PEPPER.into(),
            }))
            .app_data(web::Data::new(maintenance))
            .service(crate::handlers::scan_routing::report_performance),
    )
    .await;
    let payload = json!({"scanner_id":a,"task_id":id,"performance":{"elapsed_ms":200,"connections":[{"ip":"192.0.2.1","port":443,"elapsed_ms":5,"outcome":"connected"}]}});
    let request = test::TestRequest::post()
        .uri("/api/scanner/task/performance")
        .insert_header(("Authorization", format!("Bearer {}", token(a))))
        .set_json(&payload)
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::OK
    );
    let mut changed = payload.clone();
    changed["performance"]["elapsed_ms"] = json!(999);
    let request = test::TestRequest::post()
        .uri("/api/scanner/task/performance")
        .insert_header(("Authorization", format!("Bearer {}", token(a))))
        .set_json(&changed)
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::OK
    );
    let c = f.pool.get().await.unwrap();
    let performance: Value = c
        .query_one(
            "SELECT performance FROM scan_task_execution WHERE id=$1",
            &[&execution],
        )
        .await
        .unwrap()
        .get("performance");
    assert_eq!(performance["elapsed_ms"], 200);
    changed["performance"]["connections"][0]["ip"] = json!("198.51.100.1");
    let request = test::TestRequest::post()
        .uri("/api/scanner/task/performance")
        .insert_header(("Authorization", format!("Bearer {}", token(a))))
        .set_json(&changed)
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::BAD_REQUEST
    );
    c.execute(
        "UPDATE scan_task_execution SET lease_expires_at=0 WHERE id=$1",
        &[&execution],
    )
    .await
    .unwrap();
    let request = test::TestRequest::post()
        .uri("/api/scanner/task/performance")
        .insert_header(("Authorization", format!("Bearer {}", token(a))))
        .set_json(&payload)
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        StatusCode::CONFLICT
    );
    drop(c);
    drop(app);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn explicit_route_failure_requeues_once_and_prefers_another_node() {
    use actix_web::{App, test, web};
    let f = Fixture::new().await;
    let a = f.scanner().await;
    let b = f.scanner().await;
    let (_, id, _) = f.task("automatic", None).await;
    apply_task(&f.pool, a, &token(a), PEPPER).await.unwrap();
    let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&f.pool)
        .await
        .unwrap();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(crate::config::SecurityConfig {
                scanner_token_pepper: PEPPER.into(),
            }))
            .app_data(web::Data::new(maintenance))
            .service(crate::handlers::task::scanner_task_failure_handler),
    )
    .await;
    let payload = json!({"scanner_id":a,"task_id":id,"error":"network is unreachable","retryable":true,"failure_class":"route_unavailable"});
    for _ in 0..2 {
        let request = test::TestRequest::post()
            .uri("/api/scanner/task/fail")
            .insert_header(("Authorization", format!("Bearer {}", token(a))))
            .set_json(&payload)
            .to_request();
        let _ = test::call_service(&app, request).await;
    }
    plan_queue(
        &f.pool,
        &MaxMindState::from_directory("/workspace/work/absent-mmdb"),
    )
    .await
    .unwrap();
    assert_eq!(
        apply_task(&f.pool, b, &token(b), PEPPER)
            .await
            .unwrap()
            .task_id,
        id
    );
    let c = f.pool.get().await.unwrap();
    assert_eq!(
        c.query_one(
            "SELECT route_failures FROM scanner_target_feedback WHERE scanner_id=$1",
            &[&a.to_string()]
        )
        .await
        .unwrap()
        .get::<_, i32>("route_failures"),
        1
    );
    drop(c);
    drop(app);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn changed_asset_gets_earlier_refresh_and_stable_asset_returns_to_normal_interval() {
    let f = Fixture::new().await;
    let key = "sequential_subnet:192.0.2.1/32";
    let c = f.pool.get().await.unwrap();
    c.execute(
        "INSERT INTO runtime_configuration(namespace,document) VALUES('automatic_target',$1)",
        &[&json!({"repeat_after_seconds":604800,"change_refresh_seconds":60})],
    )
    .await
    .unwrap();
    drop(c);
    let mut last_due = 0;
    for (index, signature) in ["0".repeat(256), "1".repeat(256), "1".repeat(256)]
        .into_iter()
        .enumerate()
    {
        let (task, _, execution) = f.task("automatic", None).await;
        let mut c = f.pool.get().await.unwrap();
        let tx = c.transaction().await.unwrap();
        let now = crate::clock::get_unix_epoch_ms();
        tx.execute("UPDATE scan_task SET task_source='automatic',generation_key=$2,task_status='succeeded',task_end_time=$3 WHERE id=$1", &[&task,&key,&now]).await.unwrap();
        tx.execute("UPDATE scan_task_execution SET execution_status='succeeded',asset_signature=$2::TEXT::BIT(256),result_port_count=1 WHERE id=$1", &[&execution,&signature]).await.unwrap();
        crate::target_generated::history::record_result(&tx, task)
            .await
            .unwrap();
        let due: i64 = tx
            .query_one(
                "SELECT next_refresh_at FROM automatic_target_history WHERE generation_key=$1",
                &[&key],
            )
            .await
            .unwrap()
            .get("next_refresh_at");
        if index == 1 {
            assert!(due - now <= 60000);
            assert!(due < last_due);
        } else {
            assert_eq!(due - now, 604800000);
        }
        last_due = due;
        tx.commit().await.unwrap();
    }
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn smart_generator_refills_authorized_targets_without_repeating_fresh_or_active_work() {
    let f = Fixture::new().await;
    let _scanner = f.scanner().await;
    let policy = crate::config::AutomaticTargetConfig {
        enabled: true,
        strategy: "smart_refresh".into(),
        authorized_cidrs: vec!["192.0.2.0/24".into()],
        excluded_cidrs: vec!["192.0.2.0/32".into(), "192.0.2.2/32".into()],
        ipv4_task_prefix: 32,
        pending_low_watermark: 1,
        pending_high_watermark: 2,
        common_ports: "443".into(),
        ..Default::default()
    };
    let profile = crate::admin::get_default_scan_profile_from_database(&f.pool)
        .await
        .unwrap();
    let c = f.pool.get().await.unwrap();
    c.execute(
        "INSERT INTO runtime_configuration(namespace,document) VALUES('automatic_target',$1)",
        &[&json!(policy)],
    )
    .await
    .unwrap();
    c.execute("INSERT INTO automatic_target_history(generation_key,plan_key,address_family,target) VALUES('outside-current-scope',$1,'ipv4','198.51.100.1/32')", &[&crate::target_generated::history::plan_key(&profile,"443")]).await.unwrap();
    drop(c);
    let service = crate::target_generated::AutomaticTargetService::new(policy).unwrap();
    assert_eq!(service.refill(&f.pool).await.unwrap().generated, 2);
    assert_eq!(service.refill(&f.pool).await.unwrap().generated, 0);
    let mut c = f.pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    let tasks = tx
        .query("SELECT id FROM scan_task ORDER BY id", &[])
        .await
        .unwrap();
    for task in tasks {
        let id: i32 = task.get("id");
        tx.execute(
            "UPDATE scan_task SET task_status='succeeded',task_end_time=$2 WHERE id=$1",
            &[&id, &crate::clock::get_unix_epoch_ms()],
        )
        .await
        .unwrap();
        tx.execute("UPDATE scan_task_execution SET execution_status='succeeded',result_port_count=0 WHERE task_id=$1", &[&id]).await.unwrap();
        crate::target_generated::history::record_result(&tx, id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    drop(c);
    assert_eq!(service.refill(&f.pool).await.unwrap().generated, 2);
    let c = f.pool.get().await.unwrap();
    let targets = c
        .query("SELECT task_target::TEXT[] AS targets FROM scan_task", &[])
        .await
        .unwrap()
        .into_iter()
        .flat_map(|r| r.get::<_, Vec<String>>("targets"))
        .collect::<Vec<_>>();
    assert_eq!(targets.len(), 4);
    assert_eq!(
        targets
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        4
    );
    assert!(
        targets
            .iter()
            .all(|t| t.starts_with("192.0.2.") && t != "192.0.2.0/32" && t != "192.0.2.2/32")
    );
    drop(c);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn native_service_requirements_gate_claim_resume_and_candidates() {
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let (task, id, _) = f.task("automatic", None).await;
    let c = f.pool.get().await.unwrap();
    let plan = crate::scan_control::creation::build_service_scan_plan(
        "vulnerability_scan",
        &["dns".into(), "vnc".into()],
    )
    .unwrap();
    c.execute(
        "UPDATE scan_task SET scan_profile='vulnerability_scan', scan_plan=$2 WHERE id=$1",
        &[&task, &plan],
    )
    .await
    .unwrap();
    drop(c);
    assert!(matches!(
        apply_task(&f.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[
            &scanner.to_string(),
            &json!({"profiles":["vulnerability_scan"],"max_service_probes":10,"service_protocols":["dns"]}),
        ],
    )
    .await
    .unwrap();
    let cfg = RoutingConfig::default();
    let geo = MaxMindState::from_directory("/workspace/work/absent-mmdb");
    let required = json!(["dns", "vnc"]);
    assert!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "vulnerability_scan",
            "443",
            f.owner,
            &json!([]),
            &required,
            &plan,
            "manual",
            &cfg
        )
        .await
        .unwrap()
        .is_empty()
    );
    drop(c);
    assert!(matches!(
        apply_task(&f.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    let c = f.pool.get().await.unwrap();
    c.execute("UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",&[&scanner.to_string(),&json!({"profiles":["vulnerability_scan"],"max_service_probes":1,"service_protocols":["dns","vnc"]})]).await.unwrap();
    assert!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "vulnerability_scan",
            "443",
            f.owner,
            &json!([]),
            &required,
            &plan,
            "manual",
            &cfg
        )
        .await
        .unwrap()
        .is_empty()
    );
    drop(c);
    assert!(matches!(
        apply_task(&f.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[
            &scanner.to_string(),
            &json!({"profiles":["vulnerability_scan"],"max_service_probes":10,"service_protocols":["dns","vnc"]}),
        ],
    )
    .await
    .unwrap();
    assert_eq!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "vulnerability_scan",
            "443",
            f.owner,
            &json!([]),
            &required,
            &plan,
            "manual",
            &cfg
        )
        .await
        .unwrap()
        .len(),
        1
    );
    drop(c);
    apply_task(&f.pool, scanner, &token(scanner), PEPPER)
        .await
        .unwrap();
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[
            &scanner.to_string(),
            &json!({"profiles":["vulnerability_scan"]}),
        ],
    )
    .await
    .unwrap();
    drop(c);
    assert!(matches!(
        recover_scanner_task(&f.pool, scanner, Some(id), None, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn server_runtime_configuration_gates_claim_candidates_and_preferences() {
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let (task, id, execution) = f.task("automatic", None).await;
    let plan = crate::scan_control::creation::build_scan_plan("vulnerability_scan").unwrap();
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scan_task SET scan_profile='vulnerability_scan', scan_plan=$2 WHERE id=$1",
        &[&task, &plan],
    )
    .await
    .unwrap();
    drop(c);

    // No runtime configuration row yet: advertised local capabilities alone
    // must remain sufficient (backward compatibility with older scanners).
    apply_task(&f.pool, scanner, &token(scanner), PEPPER)
        .await
        .unwrap();
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scan_task_execution SET execution_status='pending', assigned_scanner_id=NULL, lease_expires_at=NULL, task_start_time=NULL WHERE id=$1",
        &[&execution],
    )
    .await
    .unwrap();

    // The server-published document disables nuclei even though the heartbeat
    // capabilities still advertise vulnerability_scan: claims and planner
    // candidates must both exclude the node immediately.
    let document =
        serde_json::to_value(crate::scanner_config::ScannerRuntimeConfig::default()).unwrap();
    assert_eq!(document["nuclei"]["enabled"], json!(false));
    c.execute(
        "INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES($1,$2)",
        &[&scanner.to_string(), &document],
    )
    .await
    .unwrap();
    drop(c);
    assert!(matches!(
        apply_task(&f.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    let c = f.pool.get().await.unwrap();
    let cfg = RoutingConfig::default();
    let geo = MaxMindState::from_directory("/workspace/work/absent-mmdb");
    assert!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "vulnerability_scan",
            "443",
            f.owner,
            &json!([]),
            &json!([]),
            &plan,
            "manual",
            &cfg
        )
        .await
        .unwrap()
        .is_empty()
    );
    drop(c);

    // A preference for a node whose server configuration disables the required
    // engine must not block other capable nodes (claim_guard applies the gate).
    let preferred = f.scanner().await;
    let c = f.pool.get().await.unwrap();
    c.execute(
        "INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES($1,$2)",
        &[&preferred.to_string(), &document],
    )
    .await
    .unwrap();
    c.execute(
        "UPDATE scanner_runtime_configuration SET document=jsonb_set(document,'{nuclei,enabled}','true') WHERE scanner_id=$1",
        &[&scanner.to_string()],
    )
    .await
    .unwrap();
    drop(c);
    f.preference(task, preferred, crate::clock::get_unix_epoch_ms() + 15000)
        .await;
    let c = f.pool.get().await.unwrap();
    assert_eq!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "vulnerability_scan",
            "443",
            f.owner,
            &json!([]),
            &json!([]),
            &plan,
            "manual",
            &cfg
        )
        .await
        .unwrap()
        .len(),
        1
    );
    drop(c);
    apply_task(&f.pool, scanner, &token(scanner), PEPPER)
        .await
        .unwrap();
    let _ = id;
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn recovery_does_not_return_running_tasks_whose_required_engine_was_disabled() {
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let (task, id, _) = f.task("automatic", None).await;
    let plan = crate::scan_control::creation::build_scan_plan("vulnerability_scan").unwrap();
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scan_task SET scan_profile='vulnerability_scan', scan_plan=$2 WHERE id=$1",
        &[&task, &plan],
    )
    .await
    .unwrap();
    drop(c);
    apply_task(&f.pool, scanner, &token(scanner), PEPPER)
        .await
        .unwrap();

    // The server disables nuclei while the execution is running. Recovery at
    // the next task boundary must not hand the task back to this scanner,
    // which would resume it under the new configuration and fail.
    let c = f.pool.get().await.unwrap();
    let document =
        serde_json::to_value(crate::scanner_config::ScannerRuntimeConfig::default()).unwrap();
    c.execute(
        "INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES($1,$2)",
        &[&scanner.to_string(), &document],
    )
    .await
    .unwrap();
    drop(c);
    assert!(matches!(
        recover_scanner_task(&f.pool, scanner, Some(id), None, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));
    assert!(matches!(
        recover_scanner_task(&f.pool, scanner, None, None, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask)
    ));

    // Re-enabling the engine restores recovery of the same execution.
    let c = f.pool.get().await.unwrap();
    c.execute(
        "UPDATE scanner_runtime_configuration SET document=jsonb_set(document,'{nuclei,enabled}','true') WHERE scanner_id=$1",
        &[&scanner.to_string()],
    )
    .await
    .unwrap();
    drop(c);
    let recovered = recover_scanner_task(&f.pool, scanner, Some(id), None, &token(scanner), PEPPER)
        .await
        .unwrap();
    assert_eq!(recovered.task_id, id);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn server_runtime_configuration_gates_dns_and_service_engines() {
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let c = f.pool.get().await.unwrap();
    let mut document =
        serde_json::to_value(crate::scanner_config::ScannerRuntimeConfig::default()).unwrap();
    document["dns"]["enabled"] = json!(false);
    document["service_detection"]["enabled"] = json!(false);
    c.execute(
        "INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES($1,$2)",
        &[&scanner.to_string(), &document],
    )
    .await
    .unwrap();
    // Advertise every profile so only the runtime configuration can exclude it.
    c.execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[
            &scanner.to_string(),
            &json!({"profiles":["port_only","dns_records","service_inventory","vulnerability_scan"],"explicit_dns_resolvers":true}),
        ],
    )
    .await
    .unwrap();
    drop(c);
    let c = f.pool.get().await.unwrap();
    let cfg = RoutingConfig::default();
    let geo = MaxMindState::from_directory("/workspace/work/absent-mmdb");
    for (profile, expected) in [
        ("dns_records", 0),
        ("service_inventory", 0),
        ("vulnerability_scan", 0),
        ("port_only", 1),
    ] {
        let plan = crate::scan_control::creation::build_scan_plan(profile).unwrap();
        assert_eq!(
            candidates(
                &c,
                &geo,
                &["192.0.2.1".into()],
                "ipv4",
                profile,
                "443",
                f.owner,
                &json!([]),
                &json!([]),
                &plan,
                "manual",
                &cfg
            )
            .await
            .unwrap()
            .len(),
            expected,
            "profile {profile}"
        );
    }
    drop(c);
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn server_runtime_configuration_gates_task_creation_and_preview() {
    use actix_web::{App, HttpMessage, dev::Service, http::StatusCode, test, web};
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let owner = f.owner;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(MaxMindState::from_directory(
                "/workspace/work/absent-mmdb",
            )))
            .wrap_fn(move |req, srv| {
                req.extensions_mut().insert(crate::admin::UserBaseI {
                    id: owner,
                    username: "routing".into(),
                    role: 1,
                    email: None,
                    limit_login: false,
                    enable_2fa: false,
                });
                srv.call(req)
            })
            .service(crate::handlers::scan_routing::placement_preview)
            .service(crate::handlers::task::create_task),
    )
    .await;
    let c = f.pool.get().await.unwrap();
    let document =
        serde_json::to_value(crate::scanner_config::ScannerRuntimeConfig::default()).unwrap();
    c.execute(
        "INSERT INTO scanner_runtime_configuration(scanner_id, document) VALUES($1,$2)",
        &[&scanner.to_string(), &document],
    )
    .await
    .unwrap();
    drop(c);
    for enabled in [false, true] {
        if enabled {
            f.pool
                .get()
                .await
                .unwrap()
                .execute(
                    "UPDATE scanner_runtime_configuration SET document=jsonb_set(document,'{nuclei,enabled}','true') WHERE scanner_id=$1",
                    &[&scanner.to_string()],
                )
                .await
                .unwrap();
        }
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/placement-preview")
                .set_json(json!({"targets":["192.0.2.1"],"port":"443","scan_profile":"vulnerability_scan"}))
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = test::read_body_json(response).await;
        assert_eq!(
            data["data"]["candidates"].as_array().unwrap().len(),
            usize::from(enabled)
        );
        for mode in ["selected", "all"] {
            let ids = if mode == "selected" {
                json!([scanner])
            } else {
                json!([])
            };
            let response = test::call_service(
                &app,
                test::TestRequest::post()
                    .uri("/api/task/create")
                    .set_json(json!({"ip":"192.0.2.1","port":"443","level":1,"scan_profile":"vulnerability_scan","dispatch_mode":mode,"scanner_ids":ids}))
                    .to_request(),
            )
            .await;
            assert_eq!(
                response.status(),
                if enabled {
                    StatusCode::OK
                } else if mode == "all" {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                },
                "mode {mode}, enabled {enabled}"
            );
        }
    }
    f.finish().await;
}

#[actix_web::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn native_service_creation_and_preview_agree_on_node_capabilities() {
    use actix_web::{App, HttpMessage, dev::Service, http::StatusCode, test, web};
    let f = Fixture::new().await;
    let scanner = f.scanner().await;
    let owner = f.owner;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(f.pool.clone()))
            .app_data(web::Data::new(MaxMindState::from_directory(
                "/workspace/work/absent-mmdb",
            )))
            .wrap_fn(move |req, srv| {
                req.extensions_mut().insert(crate::admin::UserBaseI {
                    id: owner,
                    username: "routing".into(),
                    role: 1,
                    email: None,
                    limit_login: false,
                    enable_2fa: false,
                });
                srv.call(req)
            })
            .service(crate::handlers::scan_routing::placement_preview)
            .service(crate::handlers::task::create_task),
    )
    .await;
    for supported in [false, true] {
        if supported {
            f.pool
                .get()
                .await
                .unwrap()
                .execute(
                    "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
                    &[
                        &scanner.to_string(),
                        &json!({"profiles":["vulnerability_scan"],"max_service_probes":10,"service_protocols":["vnc"]}),
                    ],
                )
                .await
                .unwrap();
        }
        let response=test::call_service(&app,test::TestRequest::post().uri("/api/task/placement-preview").set_json(json!({"targets":["192.0.2.1"],"port":"5900","scan_profile":"vulnerability_scan","required_services":["vnc"]})).to_request()).await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = test::read_body_json(response).await;
        assert_eq!(
            data["data"]["candidates"].as_array().unwrap().len(),
            usize::from(supported)
        );
        for mode in ["selected", "all"] {
            let ids = if mode == "selected" {
                json!([scanner])
            } else {
                json!([])
            };
            let response=test::call_service(&app,test::TestRequest::post().uri("/api/task/create").set_json(json!({"ip":"192.0.2.1","port":"5900","level":1,"scan_profile":"vulnerability_scan","dispatch_mode":mode,"scanner_ids":ids,"required_services":["vnc"]})).to_request()).await;
            assert_eq!(
                response.status(),
                if supported {
                    StatusCode::OK
                } else if mode == "all" {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                }
            );
        }
    }
    let c = f.pool.get().await.unwrap();
    let plans = c
        .query("SELECT scan_plan FROM scan_task", &[])
        .await
        .unwrap();
    assert_eq!(plans.len(), 2);
    for row in plans {
        assert_eq!(
            row.get::<_, Value>("scan_plan")["required_services"],
            json!(["vnc"])
        );
    }
    drop(c);
    // Omitting UDP requirements must normalize the same protocol set for the
    // preview, selected-node creation and the persisted recovery plan.
    for budget in [19_i32, 20] {
        f.pool.get().await.unwrap().execute(
            "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
            &[&scanner.to_string(), &json!({"profiles":["udp_inventory"],"plan_versions":[4],"max_service_probes":budget,"service_protocols":["dns_udp","enip_udp","bacnet","ntp","stun","snmp","coap","rpcbind_udp","sql_browser","http3","quic","dtls","tftp","nbns","sip","memcached_udp","ike","ipmi","cldap","l2tp"]})]
        ).await.unwrap();
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/placement-preview")
                .set_json(
                    json!({"targets":["192.0.2.1"],"port":"8443","scan_profile":"udp_inventory","service_probe_options":{"server_name":"web.example"}}),
                )
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = test::read_body_json(response).await;
        assert_eq!(
            data["data"]["candidates"].as_array().unwrap().len(),
            usize::from(budget == 20)
        );
        let response = test::call_service(&app, test::TestRequest::post().uri("/api/task/create")
            .set_json(json!({"ip":"192.0.2.1","port":"8443","level":1,"scan_profile":"udp_inventory","dispatch_mode":"selected","scanner_ids":[scanner],"service_probe_options":{"server_name":"web.example"}})).to_request()).await;
        assert_eq!(
            response.status(),
            if budget == 20 {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
    }
    let plan: Value = f
        .pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT scan_plan FROM scan_task WHERE scan_profile='udp_inventory'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        plan["required_services"],
        json!([
            "dns_udp",
            "enip_udp",
            "bacnet",
            "ntp",
            "stun",
            "snmp",
            "coap",
            "rpcbind_udp",
            "sql_browser",
            "http3",
            "quic",
            "dtls",
            "tftp",
            "nbns",
            "sip",
            "memcached_udp",
            "ike",
            "ipmi",
            "cldap",
            "l2tp"
        ])
    );
    assert_eq!(plan["service_probe_options"]["server_name"], "web.example");

    for (protocols, budget, supported) in [
        (json!(["dns_udp", "enip_udp", "bacnet"]), 3, false),
        (json!(["ntp", "stun"]), 1, false),
        (json!(["ntp", "stun"]), 2, true),
    ] {
        let capabilities = json!({
            "profiles": ["udp_inventory"],
            "plan_versions": [4],
            "max_service_probes": budget,
            "service_protocols": protocols
        });
        f.pool
            .get()
            .await
            .unwrap()
            .execute(
                "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
                &[&scanner.to_string(), &capabilities],
            )
            .await
            .unwrap();
        let selection = json!({
            "targets": ["192.0.2.1"],
            "port": "123,3478",
            "scan_profile": "udp_inventory",
            "required_services": ["ntp", "stun"]
        });
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/placement-preview")
                .set_json(&selection)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = test::read_body_json(response).await;
        assert_eq!(
            data["data"]["candidates"].as_array().unwrap().len(),
            usize::from(supported)
        );

        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/create")
                .set_json(json!({
                    "ip": "192.0.2.1", "port": "123,3478", "level": 1,
                    "scan_profile": "udp_inventory", "required_services": ["ntp", "stun"],
                    "dispatch_mode": "selected", "scanner_ids": [scanner]
                }))
                .to_request(),
        )
        .await;
        assert_eq!(
            response.status(),
            if supported {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
    }
    let plan: Value = f.pool.get().await.unwrap().query_one(
        "SELECT scan_plan FROM scan_task WHERE scan_profile='udp_inventory' AND task_port='123,3478'",
        &[],
    ).await.unwrap().get(0);
    assert_eq!(plan["required_services"], json!(["ntp", "stun"]));

    let selection = json!({
        "targets": ["192.0.2.1"],
        "port": "636,5671",
        "scan_profile": "service_inventory",
        "required_services": ["ldaps", "amqps"],
        "service_probe_options": {"server_name":"inventory.example"}
    });
    for (protocols, supported) in [(json!(["dot"]), false), (json!(["ldaps", "amqps"]), true)] {
        let capabilities = json!({
            "profiles": ["service_inventory"],
            "max_service_probes": 2,
            "service_protocols": protocols
        });
        f.pool
            .get()
            .await
            .unwrap()
            .execute(
                "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
                &[&scanner.to_string(), &capabilities],
            )
            .await
            .unwrap();
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/placement-preview")
                .set_json(&selection)
                .to_request(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let data: Value = test::read_body_json(response).await;
        assert_eq!(
            data["data"]["candidates"].as_array().unwrap().len(),
            usize::from(supported)
        );
    }
    for ports in ["", "1-11000", "636,5671"] {
        let response = test::call_service(
            &app,
            test::TestRequest::post()
                .uri("/api/task/create")
                .set_json(json!({
                    "ip": "192.0.2.1", "port": ports, "level": 1,
                    "scan_profile": "service_inventory", "required_services": ["ldaps", "amqps"],
                    "dispatch_mode": "selected", "scanner_ids": [scanner]
                }))
                .to_request(),
        )
        .await;
        assert_eq!(
            response.status(),
            if ports == "636,5671" {
                StatusCode::OK
            } else {
                StatusCode::BAD_REQUEST
            }
        );
    }
    let plan: Value = f.pool.get().await.unwrap().query_one(
        "SELECT scan_plan FROM scan_task WHERE scan_profile='service_inventory' AND task_port='636,5671'",
        &[],
    ).await.unwrap().get(0);
    assert_eq!(plan["required_services"], json!(["ldaps", "amqps"]));

    // The retired passive profile is rejected at the creation boundary even
    // when a scanner still advertises the legacy capability set.
    f.pool.get().await.unwrap().execute(
        "UPDATE scanner_info SET scan_capabilities=$2 WHERE scanner_id=$1",
        &[&scanner.to_string(), &json!({"profiles":["udp_passive"],"max_service_probes":2,"service_protocols":["opcua_pubsub","enip_io"]})]
    ).await.unwrap();
    let response = test::call_service(&app, test::TestRequest::post().uri("/api/task/create")
        .set_json(json!({"ip":"192.0.2.1","port":"2222","level":1,"scan_profile":"udp_passive","dispatch_mode":"selected","scanner_ids":[scanner],"service_probe_options":{"passive_bind":"192.0.2.10"}})).to_request()).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let passive_tasks: i64 = f
        .pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM scan_task WHERE scan_profile='udp_passive'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(passive_tasks, 0);
    drop(app);
    f.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
async fn dispatch_scope_blocks_unreviewed_and_cross_user_claims() {
    let fixture = Fixture::new().await;
    let scanner = fixture.scanner().await;
    let (_, selected, _) = fixture.task("selected", Some(scanner)).await;
    let connection = fixture.pool.get().await.unwrap();
    let other: i32 = connection.query_one(
        "INSERT INTO users(username,password,role) VALUES('dedicated_owner','unused',0) RETURNING id", &[],
    ).await.unwrap().get(0);
    connection
        .execute(
            "UPDATE scanner_info SET dispatch_scope='pending_review' WHERE scanner_id=$1",
            &[&scanner.to_string()],
        )
        .await
        .unwrap();
    assert!(matches!(
        apply_task(&fixture.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::ScannerUnauthorized),
    ));
    connection.execute(
        "UPDATE scanner_info SET dispatch_scope='dedicated', dispatch_owner_id=$2 WHERE scanner_id=$1",
        &[&scanner.to_string(), &other],
    ).await.unwrap();
    assert!(matches!(
        apply_task(&fixture.pool, scanner, &token(scanner), PEPPER).await,
        Err(ApplyTaskError::NoTask),
    ));
    assert!(matches!(
        recover_scanner_task(
            &fixture.pool,
            scanner,
            Some(selected),
            None,
            &token(scanner),
            PEPPER
        )
        .await,
        Err(ApplyTaskError::NoTask),
    ));
    connection
        .execute(
            "UPDATE scanner_info SET dispatch_owner_id=$2 WHERE scanner_id=$1",
            &[&scanner.to_string(), &fixture.owner],
        )
        .await
        .unwrap();
    assert_eq!(
        apply_task(&fixture.pool, scanner, &token(scanner), PEPPER)
            .await
            .unwrap()
            .task_id,
        selected,
    );
    drop(connection);
    fixture.finish().await;
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL; isolated schema"]
async fn global_routing_excludes_opted_out_nodes_and_releases_stale_preferences() {
    let f = Fixture::new().await;
    let disabled = f.scanner().await;
    let custom = f.scanner().await;
    let accepting = f.scanner().await;
    let c = f.pool.get().await.unwrap();
    c.execute(
        "INSERT INTO scanner_generation_binding(scanner_id,mode) VALUES($1,'disabled')",
        &[&disabled.to_string()],
    )
    .await
    .unwrap();
    // A real custom policy is required by the binding CHECK constraint.
    let policy = Uuid::new_v4();
    c.execute(
        "INSERT INTO task_generation_policy(id,owner_id,name) VALUES($1,$2,'routing test')",
        &[&policy, &f.owner],
    )
    .await
    .unwrap();
    c.execute("INSERT INTO task_generation_policy_revision(policy_id,revision,document,changed_by) VALUES($1,1,'{}',$2)", &[&policy,&f.owner]).await.unwrap();
    c.execute("INSERT INTO scanner_generation_binding(scanner_id,mode,policy_id,policy_revision,accept_global) VALUES($1,'custom',$2,1,false)", &[&custom.to_string(),&policy]).await.unwrap();
    let geo = MaxMindState::from_directory("/tmp/nm-no-routing-mmdb");
    let plan = crate::scan_control::creation::build_scan_plan("port_only").unwrap();
    let cfg = RoutingConfig::default();
    let nodes = candidates(
        &c,
        &geo,
        &["192.0.2.1".into()],
        "ipv4",
        "port_only",
        "443",
        f.owner,
        &json!([]),
        &json!([]),
        &plan,
        "automatic",
        &cfg,
    )
    .await
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].scanner_id, accepting.to_string());
    let manual = candidates(
        &c,
        &geo,
        &["192.0.2.1".into()],
        "ipv4",
        "port_only",
        "443",
        f.owner,
        &json!([]),
        &json!([]),
        &plan,
        "manual",
        &cfg,
    )
    .await
    .unwrap();
    assert_eq!(manual.len(), 3);
    c.execute(
        "UPDATE scanner_generation_binding SET accept_global=true WHERE scanner_id=$1",
        &[&custom.to_string()],
    )
    .await
    .unwrap();
    assert_eq!(
        candidates(
            &c,
            &geo,
            &["192.0.2.1".into()],
            "ipv4",
            "port_only",
            "443",
            f.owner,
            &json!([]),
            &json!([]),
            &plan,
            "automatic",
            &cfg
        )
        .await
        .unwrap()
        .len(),
        2
    );
    c.execute(
        "UPDATE scanner_generation_binding SET accept_global=false WHERE scanner_id=$1",
        &[&custom.to_string()],
    )
    .await
    .unwrap();
    drop(c);
    let (task, _, _) = f.task("automatic", None).await;
    f.pool
        .get()
        .await
        .unwrap()
        .execute(
            "UPDATE scan_task SET task_source='automatic' WHERE id=$1",
            &[&task],
        )
        .await
        .unwrap();
    for preferred in [disabled, custom] {
        f.preference(task, preferred, crate::clock::get_unix_epoch_ms() + 60000)
            .await;
        let c = f.pool.get().await.unwrap();
        let sql = format!(
            "SELECT {} FROM scan_task t WHERE t.id=$1",
            claim_guard("$2")
        );
        assert!(
            c.query_one(&sql, &[&task, &accepting.to_string()])
                .await
                .unwrap()
                .get::<_, bool>(0)
        );
    }
    plan_queue(&f.pool, &geo).await.unwrap();
    let preferred: String = f
        .pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT preferred_scanner_id FROM scan_task_routing WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(preferred, accepting.to_string());
    assert!(
        apply_task(&f.pool, accepting, &token(accepting), PEPPER)
            .await
            .is_ok()
    );
    f.finish().await;
}
