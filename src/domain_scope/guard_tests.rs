//! Real heartbeat requests against an isolated database and a large scope.
use actix_web::{App, test, web};
use serde_json::{Value, json};
use std::time::Instant;
use uuid::Uuid;

#[actix_web::test]
#[ignore = "requires disposable HEALTH_TEST_DATABASE_URL; compares heartbeat request latency"]
async fn large_scope_heartbeat_preserves_presence_and_revokes_after_policy_change() {
    let (pool, schema) = crate::monitor::policy_tests::isolated_pool().await;
    crate::db::init_database_table(
        &pool,
        concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql"),
    )
    .await
    .unwrap();
    let scanner = Uuid::now_v7();
    let scope = Uuid::now_v7();
    let task = Uuid::now_v7();
    let pepper = "isolated-heartbeat-fixture-pepper-32";
    let hash = crate::identity::hash_scanner_token("fixture-token", pepper).unwrap();
    let config = json!({"mode":"resolve", "network_domains":false, "excluded_domains":[],
            "suffixes": (0..6540).map(|i| format!("root{i:05}.example.test")).collect::<Vec<_>>()});
    let targets = (6290..6540)
        .map(|i| format!("www.root{i:05}.example.test"))
        .collect::<Vec<_>>();
    let client = pool.get().await.unwrap();
    client.execute("INSERT INTO scanner_info(scanner_id,create_user,is_enable,runtime_token_hash,runtime_state,last_seen_at,dispatch_scope)
            VALUES($1,1,true,$2,'idle',NOW(),'shared')", &[&scanner.to_string(), &hash]).await.unwrap();
    client
        .execute(
            "INSERT INTO domain_scope(id,name,owner_id,config) VALUES($1,'large fixture',1,$2)",
            &[&scope, &config],
        )
        .await
        .unwrap();
    let id: i32 = client.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,
            task_kind,dns_targets,scan_profile,generation_strategy,generation_metadata,task_status)
            VALUES(1,$1,'system',ARRAY[]::INET[],'dns',$2,'dns_records','domain_scope',$3,'running') RETURNING id",
            &[&task.to_string(),&targets,&json!({"domain_scope":{"scope_id":scope,"revision":"1"}})]
        ).await.unwrap().get(0);
    client.execute("INSERT INTO scan_task_execution(execution_id,task_id,execution_status,assigned_scanner_id,lease_expires_at)
            VALUES($1,$2,'running',$3,(extract(epoch FROM NOW())*1000)::BIGINT+90000)",
            &[&Uuid::now_v7().to_string(),&id,&scanner.to_string()]).await.unwrap();
    // Only the former membership algorithm changes between the two runs;
    // authentication, pool, transactions, lease update and serialization stay real.
    client.batch_execute("CREATE FUNCTION legacy_scope_name(config JSONB, candidate TEXT) RETURNS BOOLEAN
            LANGUAGE SQL STABLE AS $$ SELECT (EXISTS(SELECT 1 FROM jsonb_array_elements_text(config->'suffixes') s
            WHERE candidate=s OR right(candidate,length(s)+1)='.'||s)
            OR COALESCE((config->>'network_domains')::BOOLEAN,FALSE)) AND NOT dns_domain_excluded(candidate)
            AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(config->'excluded_domains') s
            WHERE candidate=s OR right(candidate,length(s)+1)='.'||s) $$").await.unwrap();
    let migration = include_str!("../../source/database/migrate_domain_scope.sql");
    let guard = format!(
        "CREATE OR REPLACE FUNCTION domain_scope_task_enabled{}",
        migration
            .split("CREATE OR REPLACE FUNCTION domain_scope_task_enabled")
            .nth(1)
            .unwrap()
            .split("-- Retired automatic-domain tasks")
            .next()
            .unwrap()
    );
    let legacy = guard.replace("domain_scope_names_allowed(s.config, task.dns_targets)",
            "NOT EXISTS(SELECT 1 FROM unnest(task.dns_targets) d WHERE NOT legacy_scope_name(s.config,d))");
    let maintenance = crate::system_maintenance::SystemMaintenanceState::from_database(&pool)
        .await
        .unwrap();
    let (history, _receiver) = crate::scanner_latency::ScannerLatencyHistory::channel();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(crate::config::SecurityConfig {
                scanner_token_pepper: pepper.into(),
            }))
            .app_data(web::Data::new(history))
            .app_data(web::Data::new(maintenance))
            .service(crate::handlers::task::scanner_heartbeat_handler),
    )
    .await;
    let body = json!({"scanner_id":scanner,"state":"scanning","active_task_id":task,"scanner_version":"fixture",
            "system":{"os_name":"fixture","os_version":"1","cpu_model":"fixture","cpu_cores":1,"ram_total_mb":512,"uptime_seconds":1}});
    for (label, definition) in [("legacy", &legacy), ("batched", &guard)] {
        client.batch_execute(definition).await.unwrap();
        let mut times = Vec::new();
        for _ in 0..3 {
            let request = test::TestRequest::post()
                .uri("/api/scanner/heartbeat")
                .insert_header(("Authorization", "Bearer fixture-token"))
                .set_json(&body)
                .to_request();
            let started = Instant::now();
            let response = test::call_service(&app, request).await;
            assert!(
                response.status().is_success(),
                "{label}: {}",
                response.status()
            );
            let response: Value = test::read_body_json(response).await;
            assert_eq!(response["lease"]["status"], "renewed", "{response}");
            times.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        eprintln!("heartbeat request {label} ms (first, warm, warm): {times:?}");
    }
    // No cached permission may survive a committed scope revision change.
    client
        .execute(
            "UPDATE domain_scope SET revision=revision+1 WHERE id=$1",
            &[&scope],
        )
        .await
        .unwrap();
    let response: Value = test::call_and_read_body_json(
        &app,
        test::TestRequest::post()
            .uri("/api/scanner/heartbeat")
            .insert_header(("Authorization", "Bearer fixture-token"))
            .set_json(&body)
            .to_request(),
    )
    .await;
    assert_eq!(response["command"]["type"], "cancel_task");
    let row = client.query_one("SELECT runtime_state,last_seen_at>NOW()-INTERVAL '5 seconds' AS recent FROM scanner_info WHERE scanner_id=$1", &[&scanner.to_string()]).await.unwrap();
    assert_eq!(row.get::<_, String>("runtime_state"), "scanning");
    assert!(row.get::<_, bool>("recent"));
    crate::monitor::policy_tests::cleanup(&pool, &schema).await;
}
