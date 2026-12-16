//! Explicit opt-in benchmark using existing local development assets, never an index mutation.
use super::*;
use actix_web::{App, HttpMessage, HttpServer, dev::Service};
use futures_util::FutureExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[actix_web::test]
#[ignore = "native PG/ES only; see docs/DATA_EXPORT.md benchmark procedure"]
async fn benchmark_native_export_end_to_end() {
    let _ = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .try_init();
    let config_path =
        std::env::var("NM_EXPORT_BENCH_CONFIG").expect("explicit local config required");
    let config = crate::config::Config::from_file(config_path);
    let es_url = reqwest::Url::parse(&config.elasticsearch.url).unwrap();
    assert!(matches!(
        es_url.host_str(),
        Some("127.0.0.1" | "localhost" | "::1")
    ));
    assert!(matches!(
        config.database.host.as_str(),
        "127.0.0.1" | "localhost" | "::1"
    ));
    let batch: u32 = std::env::var("NM_EXPORT_BENCH_BATCH")
        .unwrap_or("2000".into())
        .parse()
        .unwrap();
    let parallel: usize = std::env::var("NM_EXPORT_BENCH_PARALLEL")
        .unwrap_or("1".into())
        .parse()
        .unwrap();
    assert!((1..=16).contains(&parallel));
    let iterations: usize = std::env::var("NM_EXPORT_BENCH_ITERATIONS")
        .unwrap_or("1".into())
        .parse()
        .unwrap();
    assert!((1..=5).contains(&iterations));
    let field_mode = std::env::var("NM_EXPORT_BENCH_FIELDS").unwrap_or("small".into());
    let full_fields = field_mode == "all";
    let keys: Vec<String> = if field_mode == "scalar" {
        ["ip", "port", "scan_time"]
            .into_iter()
            .map(String::from)
            .collect()
    } else if full_fields {
        fields::default_keys()
    } else {
        ["ip", "port", "service", "title", "scan_time"]
            .into_iter()
            .map(String::from)
            .collect()
    };
    let query = "port = 443";
    let label = std::env::var("NM_EXPORT_BENCH_LABEL").unwrap_or("current".into());
    let mut database = tokio_postgres::Config::new();
    database
        .host(&config.database.host)
        .port(config.database.port)
        .user(&config.database.username)
        .password(&config.database.password)
        .dbname(&config.database.db_name);
    let (admin, connection) = database.connect(tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    let schema = format!("nm_export_bench_{}", Uuid::new_v4().simple());
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    database.options(format!("-c search_path={schema} -c timezone=UTC"));
    let pool = Pool::builder(deadpool_postgres::Manager::new(
        database,
        tokio_postgres::NoTls,
    ))
    .max_size(32)
    .build()
    .unwrap();
    // search_path contains only the new schema, so all migrations/claims/audits stay isolated.
    crate::db::init_database_table(
        &pool,
        concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql"),
    )
    .await
    .unwrap();
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO users(id,username,password,role) VALUES (1,'benchmark','unused',1)",
            &[],
        )
        .await
        .unwrap();
    let directory_root = std::path::PathBuf::from(
        std::env::var("NM_EXPORT_BENCH_DIRECTORY").expect("explicit disposable output directory"),
    );
    assert!(directory_root.is_absolute());
    let directory = directory_root.join(&schema);
    let export_config = DataExportConfig {
        directory: directory.clone(),
        batch_size: batch,
        ..Default::default()
    };
    settings::init(&pool, &export_config).await.unwrap();
    let es = web::Data::new(ElasticsearchService::new(config.elasticsearch).unwrap());
    es.open_api_test_ready();
    let storage = web::Data::new(Storage::new(
        crate::network_proxy::GlobalProxyState::system(),
        &config.server.encrypt_key,
    ));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (app_pool, app_es, app_storage) = (pool.clone(), es.clone(), storage.clone());
    let app_export = web::Data::new(export_config.clone());
    let server_config = web::Data::new(config.server);
    let server = HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(app_pool.clone()))
            .app_data(app_es.clone())
            .app_data(app_storage.clone())
            .app_data(app_export.clone())
            .app_data(server_config.clone())
            .wrap_fn(|req, srv| {
                req.extensions_mut().insert(crate::admin::UserBaseI {
                    id: 1,
                    username: "benchmark".into(),
                    role: 1,
                    email: None,
                    limit_login: false,
                    enable_2fa: false,
                });
                srv.call(req)
            })
            .service(crate::handlers::data_export::preview)
            .service(crate::handlers::data_export::create_task)
            .service(crate::handlers::data_export::download)
    })
    .workers(2)
    .listen(listener)
    .unwrap()
    .run();
    let handle = server.handle();
    actix_web::rt::spawn(server);
    let base = format!("http://{address}");
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    // Only timing and counters are logged; CSV contents are deleted after digest verification.
    println!("EXPORT_READY");
    let outcome = std::panic::AssertUnwindSafe(async {
        let mut expected_hash: Option<String> = None;
        for iteration in 0..iterations {
            let round_started = Instant::now();
            let jobs = (0..parallel).map(|_| async {
                let started = Instant::now();
                let phase = Instant::now();
                let preview: Value = http.post(format!("{base}/api/data-export/preview"))
                    .json(&json!({"query":query})).send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
                let preview_ms = phase.elapsed().as_secs_f64()*1000.0;
                let count = preview["data"]["matched_total"].as_i64().unwrap();
                assert!(count > 0 && count <= export_config.max_rows as i64);
                let phase = Instant::now();
                let created: Value = http.post(format!("{base}/api/data-export/tasks"))
                    .json(&json!({"query":query,"scope":"all","fields":keys}))
                    .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
                let create_ms = phase.elapsed().as_secs_f64()*1000.0;
                let id: Uuid = created["data"]["id"].as_str().unwrap().parse().unwrap();
                (id, count, started, preview_ms, create_ms)
            });
            // Include previews, task POSTs, lease claims, real worker, completion, and HTTP download.
            let created = futures_util::future::join_all(jobs).await;
            let mut claimed = Vec::new();
            for _ in 0..parallel {
                let attempt = Uuid::new_v4();
                let task = task::claim_next(&pool, attempt, 3_600_000).await.unwrap().unwrap();
                claimed.push((task, attempt));
            }
            let exports = claimed.iter().map(|(task, attempt)| async {
                let (id, count, started, preview_ms, create_ms) = created.iter().find(|(id, ..)| *id == task.id).unwrap();
                let phase = Instant::now();
                let (_sender, mut cancel) = watch::channel(false);
                execute_task(&pool, &export_config, task, *attempt, &es, "Asia/Shanghai", &storage, &mut cancel).await.unwrap();
                let worker_ms = phase.elapsed().as_secs_f64()*1000.0;
                let finished = task::get_task(&pool, *id).await.unwrap().unwrap();
                assert_eq!(finished.status, task::STATUS_COMPLETED);
                assert_eq!(finished.exported_rows, *count);
                let phase = Instant::now();
                let body = http.get(format!("{base}/api/data-export/tasks/{id}/download"))
                    .send().await.unwrap().error_for_status().unwrap().bytes().await.unwrap();
                let download_ms = phase.elapsed().as_secs_f64()*1000.0;
                let sha = hex::encode(Sha256::digest(&body));
                assert_eq!(Some(&sha), finished.sha256.as_ref());
                println!("EXPORT_BENCH {}", json!({"label":label,"iteration":iteration,"parallel":parallel,"batch":batch,
                    "fields":field_mode,"rows":count,"csv_bytes":body.len(),"sha256":sha,
                    "task_id":id,"preview_ms":preview_ms,"create_ms":create_ms,"worker_ms":worker_ms,
                    "download_ms":download_ms,"end_to_end_ms":started.elapsed().as_secs_f64()*1000.0}));
                tokio::fs::remove_file(finished.file_path.unwrap()).await.unwrap();
                sha
            });
            for sha in futures_util::future::join_all(exports).await {
                if let Some(expected) = &expected_hash { assert_eq!(&sha, expected); } else { expected_hash=Some(sha); }
            }
            println!("EXPORT_ROUND {}",json!({"label":label,"iteration":iteration,"parallel":parallel,"batch":batch,
                "fields":field_mode,"round_ms":round_started.elapsed().as_secs_f64()*1000.0}));
        }
    }).catch_unwind().await;
    handle.stop(true).await;
    pool.close();
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    if directory.exists() {
        tokio::fs::remove_dir_all(directory).await.unwrap();
    }
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
}
