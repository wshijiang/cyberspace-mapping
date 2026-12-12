use super::{rules, worker};
use crate::admin::UserBaseI;
use crate::audit::AuditContext;
use crate::config::ElasticsearchConfig;
use crate::elasticsearch::ElasticsearchService;
use crate::runtime_config::{RuntimeSettings, RuntimeSettingsBootstrap};
use deadpool_postgres::{Manager, Pool};
use serde_json::json;
use tokio_postgres::NoTls;
use uuid::Uuid;

// The startup fixture removes these complete blocks from init.sql. Keep this
// contract in the regular test suite too, without requiring PostgreSQL.
#[test]
fn init_embeds_complete_inbox_and_monitor_migrations() {
    let init = include_str!("../../source/database/init.sql");
    for migration in [
        include_str!("../../source/database/migrate_notification_inbox.sql"),
        include_str!("../../source/database/migrate_target_monitor.sql"),
    ] {
        assert!(init.contains(migration));
    }
}

async fn database() -> (Pool, String) {
    let mut config: tokio_postgres::Config = std::env::var("NOTIFICATION_TEST_DATABASE_URL")
        .expect("NOTIFICATION_TEST_DATABASE_URL must point to a disposable database")
        .parse()
        .unwrap();
    let schema = format!("target_monitor_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema} -c timezone=UTC"));
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(8)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    c.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    c.batch_execute(include_str!("../../source/database/init.sql"))
        .await
        .unwrap();
    // Startup applies the access/task schema through the Open API migration.
    // Task creation now records user_access_version even for legacy owners.
    c.batch_execute(include_str!("../../source/database/migrate_open_api.sql"))
        .await
        .unwrap();
    for _ in 0..2 {
        c.batch_execute(include_str!(
            "../../source/database/migrate_notifications.sql"
        ))
        .await
        .unwrap();
        c.batch_execute(include_str!(
            "../../source/database/migrate_notification_inbox.sql"
        ))
        .await
        .unwrap();
        c.batch_execute(include_str!(
            "../../source/database/migrate_target_monitor.sql"
        ))
        .await
        .unwrap();
    }
    c.batch_execute("INSERT INTO users(id,username,password,role) VALUES(1,'admin','test',1),(2,'member','test',2)")
        .await
        .unwrap();
    drop(c);
    (pool, schema)
}

async fn cleanup(pool: Pool, schema: String) {
    pool.get()
        .await
        .unwrap()
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

fn user(id: i32, role: i32) -> UserBaseI {
    UserBaseI {
        id,
        username: if role == 1 {
            "admin".into()
        } else {
            "member".into()
        },
        role,
        email: None,
        limit_login: false,
        enable_2fa: false,
    }
}

async fn settings(pool: &Pool) -> RuntimeSettings {
    let mut bootstrap = RuntimeSettingsBootstrap {
        requests: Default::default(),
        monitor: Default::default(),
        automatic_target: Default::default(),
        dns_follow_up: Default::default(),
        dns_resolvers: Default::default(),
        analytics_snapshot: Default::default(),
        report_mail: Default::default(),
    };
    bootstrap.automatic_target.authorized_cidrs = vec!["192.0.2.0/24".into()];
    RuntimeSettings::load(pool, bootstrap).await.unwrap()
}

fn input(value: serde_json::Value) -> rules::RuleInput {
    serde_json::from_value(value).unwrap()
}

fn ip_input(targets: &[&str]) -> rules::RuleInput {
    input(json!({"name": "测试规则", "targets": targets, "interval_seconds": 3600}))
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn monitor_accepts_large_recipient_lists() {
    let (pool, schema) = database().await;
    pool.get()
        .await
        .unwrap()
        .batch_execute(
            "INSERT INTO users(id,username,password,role)
         SELECT i,'member'||i,'test',2 FROM generate_series(3,4000) AS i",
        )
        .await
        .unwrap();
    use actix_web::{App, HttpMessage, dev::Service, test, web};
    let ids: Vec<i32> = (1..=4000).collect();
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(pool.clone()))
            .app_data(web::Data::new(settings(&pool).await))
            .wrap_fn(|req, srv| {
                req.extensions_mut().insert(user(1, 1));
                srv.call(req)
            })
            .configure(super::routes::configure),
    )
    .await;
    let payload = json!({"name":"large list","targets":["192.0.2.1"],"interval_seconds":3600,"recipient_ids":ids});
    assert!(serde_json::to_vec(&payload).unwrap().len() > 16384);
    let result: serde_json::Value = test::call_and_read_body_json(
        &app,
        test::TestRequest::post()
            .uri("/api/target-monitor/rules")
            .set_json(payload)
            .to_request(),
    )
    .await;
    assert_eq!(result["data"]["recipient_ids"], json!(ids));
    let mut client = pool.get().await.unwrap();
    let tx = client.transaction().await.unwrap();
    crate::notification::enqueue_with_context(
        &tx,
        "monitor.change",
        "warning",
        "monitor:large",
        "monitor",
        "test",
        None,
        json!({"recipient_ids":ids}),
    )
    .await
    .unwrap();
    let count: i64 = tx
        .query_one(
            "SELECT COUNT(DISTINCT user_id) FROM notification_inbox WHERE category='monitor'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, ids.len() as i64);
    tx.commit().await.unwrap();
    drop(client);
    cleanup(pool, schema).await;
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn rule_permissions_validation_and_revision_conflicts() {
    let (pool, schema) = database().await;
    let settings = settings(&pool).await;
    let audit = AuditContext::cli("target-monitor-test");
    let admin = user(1, 1);
    let member = user(2, 2);

    let admin_rule = rules::create(
        &pool,
        &admin,
        &settings,
        ip_input(&["192.0.2.0/24"]),
        &audit,
    )
    .await
    .unwrap();
    let admin_id: Uuid = serde_json::from_value(admin_rule["id"].clone()).unwrap();

    // 功能未开放时普通用户不能创建。
    let error = rules::create(&pool, &member, &settings, ip_input(&["192.0.2.1"]), &audit)
        .await
        .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::FORBIDDEN);

    pool.get().await.unwrap().execute(
        "INSERT INTO setting(item_type,key,value) VALUES('notification','monitor_user_enabled','true')",
        &[],
    ).await.unwrap();

    // 开放后用户可创建授权范围内规则，收件人固定本人。
    let own = rules::create(&pool, &member, &settings, ip_input(&["192.0.2.1"]), &audit)
        .await
        .unwrap();
    assert_eq!(own["recipient_ids"], json!([2]));
    let own_id: Uuid = serde_json::from_value(own["id"].clone()).unwrap();

    // 授权范围外拒绝；域名规则允许。
    let error = rules::create(
        &pool,
        &member,
        &settings,
        ip_input(&["198.51.100.1"]),
        &audit,
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::FORBIDDEN);
    let domain = rules::create(
        &pool, &member, &settings,
        input(json!({"name": "域名监控", "target_type": "domain", "targets": ["example.com"], "interval_seconds": 3600})),
        &audit,
    ).await.unwrap();
    assert_eq!(domain["scan_profile"], "dns_records");
    assert_eq!(domain["ports"], "53");

    // 用户不能管理他人规则；版本冲突返回 409。
    let error = rules::remove(&pool, &member, admin_id, 1, &audit)
        .await
        .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::FORBIDDEN);
    let mut edit = ip_input(&["192.0.2.2"]);
    edit.expected_revision = Some(99);
    let error = rules::update(&pool, &member, &settings, own_id, edit, &audit)
        .await
        .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::CONFLICT);

    // 非法输入：混合地址族、过短周期。
    let error = rules::create(
        &pool,
        &admin,
        &settings,
        ip_input(&["192.0.2.1", "2001:db8::1"]),
        &audit,
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::BAD_REQUEST);
    let error = rules::create(
        &pool,
        &admin,
        &settings,
        input(json!({"name": "x", "targets": ["192.0.2.1"], "interval_seconds": 60})),
        &audit,
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, actix_web::http::StatusCode::BAD_REQUEST);

    // 列表权限与收件人候选。
    let member_list = rules::list(&pool, &member).await.unwrap();
    assert_eq!(member_list["items"].as_array().unwrap().len(), 2);
    assert_eq!(member_list["monitor_user_enabled"], true);
    let admin_list = rules::list(&pool, &admin).await.unwrap();
    assert_eq!(admin_list["items"].as_array().unwrap().len(), 3);
    assert!(rules::recipients(&pool, &member).await.is_err());
    assert_eq!(
        rules::recipients(&pool, &admin)
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // 立即执行排队与删除。
    rules::run_now(&pool, &member, own_id, &audit)
        .await
        .unwrap();
    rules::remove(&pool, &member, own_id, 1, &audit)
        .await
        .unwrap();
    cleanup(pool, schema).await;
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn dispatch_skips_without_scanner_then_creates_monitor_task_and_degrades_without_es() {
    let (pool, schema) = database().await;
    let settings = settings(&pool).await;
    let audit = AuditContext::cli("target-monitor-test");
    let admin = user(1, 1);
    let rule = rules::create(
        &pool,
        &admin,
        &settings,
        ip_input(&["192.0.2.0/24"]),
        &audit,
    )
    .await
    .unwrap();
    let rule_id: Uuid = serde_json::from_value(rule["id"].clone()).unwrap();
    let es = ElasticsearchService::new(
        serde_json::from_value::<ElasticsearchConfig>(json!({"enabled": false})).unwrap(),
    )
    .unwrap();
    assert!(!es.enabled());

    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE target_monitor_rule SET next_run_at=NOW()-INTERVAL '1 second' WHERE id=$1",
            &[&rule_id],
        )
        .await
        .unwrap();

    // 无扫描器：运行跳过并产生站内提示。
    worker::dispatch_due(&pool).await.unwrap();
    let row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT status,skip_reason FROM target_monitor_run WHERE rule_id=$1",
            &[&rule_id],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "skipped");
    assert_eq!(row.get::<_, String>(1), "no_scanner");
    let inbox: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM notification_inbox WHERE user_id=1 AND category='monitor'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(inbox, 1);

    // 有扫描器：创建 task_source=monitor 的任务并关联运行。
    pool.get().await.unwrap().execute(
        "INSERT INTO scanner_info(scanner_id,create_user,runtime_token_hash,is_enable,scan_capabilities,dispatch_scope) \
         VALUES('01952f0c-0000-7000-8000-000000000001',1,'hash',true,'{\"profiles\":{\"service_inventory\":{}}}'::JSONB,'shared')",
        &[],
    ).await.unwrap();
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE target_monitor_rule SET next_run_at=NOW()-INTERVAL '1 second' WHERE id=$1",
            &[&rule_id],
        )
        .await
        .unwrap();
    worker::dispatch_due(&pool).await.unwrap();
    let run = pool.get().await.unwrap().query_one(
        "SELECT id,task_id,status,target_type,targets,baseline FROM target_monitor_run WHERE rule_id=$1 ORDER BY id DESC LIMIT 1",
        &[&rule_id],
    ).await.unwrap();
    assert_eq!(run.get::<_, String>(2), "running");
    // 派发时冻结规则配置，运行期间编辑规则不会改变本次运行的比对输入。
    assert_eq!(run.get::<_, String>(3), "ip");
    assert_eq!(
        run.get::<_, Vec<String>>(4),
        vec!["192.0.2.0/24".to_string()]
    );
    assert!(run.get::<_, Option<serde_json::Value>>(5).is_none());
    let task_id: String = run.get(1);
    let task = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT id,task_source,generation_metadata FROM scan_task WHERE task_id=$1",
            &[&task_id],
        )
        .await
        .unwrap();
    assert_eq!(task.get::<_, String>(1), "monitor");
    assert_eq!(
        task.get::<_, serde_json::Value>(2)["target_monitor"]["rule_id"],
        json!(rule_id.to_string())
    );

    // 模拟任务成功：ES 不可用时降级收尾，不更新基线。
    let task_db_id: i32 = task.get(0);
    let mut c = pool.get().await.unwrap();
    c.execute(
        "UPDATE scan_task_execution SET execution_status='succeeded',task_start_time=1000,task_end_time=2000 WHERE task_id=$1",
        &[&task_db_id],
    ).await.unwrap();
    let tx = c.transaction().await.unwrap();
    crate::scan_control::dispatch::refresh_task_aggregate(&tx, task_db_id)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(c);
    worker::finalize_runs(&pool, &es).await.unwrap();
    let run = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT status,skip_reason FROM target_monitor_run WHERE id=$1",
            &[&run.get::<_, Uuid>(0)],
        )
        .await
        .unwrap();
    assert_eq!(run.get::<_, String>(0), "succeeded");
    assert_eq!(run.get::<_, String>(1), "es_unavailable");
    // 监控任务不产生任务通知（信号由 monitor.* 事件承载）。
    let task_events: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM notification_event WHERE dedup_key LIKE 'task:'||$1||'%'",
            &[&task_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(task_events, 0);
    let baseline: Option<serde_json::Value> = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT baseline FROM target_monitor_rule WHERE id=$1",
            &[&rule_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(baseline.is_none());
    // 二次收尾幂等：已终态的运行不再被认领，无重复变化行。
    worker::finalize_runs(&pool, &es).await.unwrap();
    let runs: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT COUNT(*) FROM target_monitor_run WHERE rule_id=$1",
            &[&rule_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(runs, 2);
    cleanup(pool, schema).await;
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn monitor_port_default_upgrade_preserves_existing_rules_and_is_repeatable() {
    let (pool, schema) = database().await;
    let c = pool.get().await.unwrap();
    c.batch_execute("ALTER TABLE target_monitor_rule ALTER COLUMN ports SET DEFAULT '1-65535'")
        .await
        .unwrap();
    let insert = "INSERT INTO target_monitor_rule(id,name,created_by,targets) \
        VALUES($1,$2,1,ARRAY['192.0.2.1']) RETURNING ports";
    let old_id = Uuid::new_v4();
    assert_eq!(
        c.query_one(insert, &[&old_id, &"old"])
            .await
            .unwrap()
            .get::<_, String>(0),
        "1-65535"
    );
    let custom_id = Uuid::new_v4();
    c.execute(
        "INSERT INTO target_monitor_rule(id,name,created_by,targets,ports) \
        VALUES($1,'custom',1,ARRAY['192.0.2.2'],'12345')",
        &[&custom_id],
    )
    .await
    .unwrap();
    for _ in 0..2 {
        c.batch_execute(include_str!(
            "../../source/database/migrate_target_monitor.sql"
        ))
        .await
        .unwrap();
        assert_eq!(
            c.query_one(
                "SELECT ports FROM target_monitor_rule WHERE id=$1",
                &[&old_id]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
            "1-65535"
        );
        assert_eq!(
            c.query_one(
                "SELECT ports FROM target_monitor_rule WHERE id=$1",
                &[&custom_id]
            )
            .await
            .unwrap()
            .get::<_, String>(0),
            "12345"
        );
        let fresh = c
            .query_one(insert, &[&Uuid::new_v4(), &"new"])
            .await
            .unwrap();
        assert_eq!(
            fresh.get::<_, String>(0),
            crate::scan_control::creation::DEFAULT_SCAN_PORTS
        );
    }
    drop(c);
    cleanup(pool, schema).await;
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn startup_applies_inbox_and_monitor_migrations_for_older_init_files() {
    let mut config: tokio_postgres::Config = std::env::var("NOTIFICATION_TEST_DATABASE_URL")
        .expect("NOTIFICATION_TEST_DATABASE_URL must point to a disposable database")
        .parse()
        .unwrap();
    let schema = format!("target_monitor_startup_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema} -c timezone=UTC"));
    let pool = Pool::builder(Manager::new(config, NoTls))
        .max_size(4)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    c.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    drop(c);
    // 模拟旧版自定义 init 文件：不含收件箱与目标监控 DDL。
    let current_init = include_str!("../../source/database/init.sql");
    let inbox_block = include_str!("../../source/database/migrate_notification_inbox.sql");
    let monitor_block = include_str!("../../source/database/migrate_target_monitor.sql");
    assert!(current_init.contains(inbox_block) && current_init.contains(monitor_block));
    let old_init = current_init
        .replace(inbox_block, "")
        .replace(monitor_block, "");
    let path = std::env::temp_dir().join(format!("nm-old-init-{}.sql", Uuid::new_v4().simple()));
    std::fs::write(&path, old_init).unwrap();
    crate::db::init_database_table(&pool, path.to_str().unwrap())
        .await
        .unwrap();
    let _ = std::fs::remove_file(&path);
    let c = pool.get().await.unwrap();
    let tables: i64 = c
        .query_one(
            "SELECT COUNT(*) FROM pg_class WHERE relname IN ('notification_inbox','notification_user_preference','target_monitor_rule','target_monitor_run','target_monitor_change') AND relnamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(tables, 5);
    let audit_def: String = c
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='audit_event_category_check' AND connamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(audit_def.contains("target_monitor"));
    let severity_def: String = c
        .query_one(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname='notification_channel_minimum_severity_check' AND connamespace = (SELECT oid FROM pg_namespace WHERE nspname = current_schema())",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(severity_def.contains("info"));
    drop(c);
    cleanup(pool, schema).await;
}

#[tokio::test]
#[ignore = "requires disposable NOTIFICATION_TEST_DATABASE_URL"]
async fn revoked_monitor_policy_blocks_new_dispatch_and_cancels_queued_work() {
    let (pool, schema) = database().await;
    let settings = settings(&pool).await;
    let audit = AuditContext::cli("target-monitor-revocation-test");
    let member = user(2, 2);
    let connection = pool.get().await.unwrap();
    connection.batch_execute(
        r#"INSERT INTO setting(item_type,key,value) VALUES('notification','monitor_user_enabled','true');
           INSERT INTO scanner_info(scanner_id,create_user,is_enable,scan_capabilities,dispatch_scope)
           VALUES('01952f0c-0000-7000-8000-000000000007',1,true,'{"profiles":["service_inventory"]}','shared');"#,
    ).await.unwrap();
    let first = rules::create(&pool, &member, &settings, ip_input(&["192.0.2.1"]), &audit)
        .await
        .unwrap();
    let second = rules::create(&pool, &member, &settings, ip_input(&["192.0.2.2"]), &audit)
        .await
        .unwrap();
    let first_id: Uuid = serde_json::from_value(first["id"].clone()).unwrap();
    let second_id: Uuid = serde_json::from_value(second["id"].clone()).unwrap();
    rules::run_now(&pool, &member, first_id, &audit)
        .await
        .unwrap();
    worker::dispatch_due(&pool).await.unwrap();
    assert!(
        connection
            .query_one(
                "SELECT monitor_scan_task_enabled(t) FROM scan_task t WHERE task_source='monitor'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
    );
    connection
        .batch_execute("UPDATE setting SET value='false' WHERE item_type='notification' AND key='monitor_user_enabled';")
        .await
        .unwrap();
    assert_eq!(
        rules::run_now(&pool, &user(1, 1), second_id, &audit)
            .await
            .unwrap_err()
            .status,
        actix_web::http::StatusCode::FORBIDDEN
    );
    connection
        .execute(
            "UPDATE target_monitor_rule SET next_run_at=NOW() WHERE id=$1",
            &[&second_id],
        )
        .await
        .unwrap();
    worker::dispatch_due(&pool).await.unwrap();
    let executions = connection.query(
        "SELECT e.execution_status FROM scan_task_execution e JOIN scan_task t ON t.id=e.task_id WHERE t.task_source='monitor'",
        &[],
    ).await.unwrap();
    assert_eq!(executions.len(), 1);
    assert_eq!(executions[0].get::<_, String>(0), "cancelled");
    assert_eq!(
        connection
            .query_one(
                "SELECT skip_reason FROM target_monitor_run WHERE rule_id=$1",
                &[&second_id],
            )
            .await
            .unwrap()
            .get::<_, String>(0),
        "authorization_changed"
    );
    drop(connection);
    cleanup(pool, schema).await;
}
