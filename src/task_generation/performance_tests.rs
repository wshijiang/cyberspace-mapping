//! Opt-in local benchmarks. No scanner is contacted and no scan is executed.
use super::{Policy, selector, worker};
use crate::{config::AutomaticTargetConfig, maxmind::MaxMindState};
use std::time::{Duration, Instant};

struct CpuMark {
    start: Instant,
    ticks: Option<u64>,
    pids: Vec<u32>,
    hz: f64,
}
impl CpuMark {
    fn ticks(pids: &[u32]) -> Option<u64> {
        pids.iter().try_fold(0, |total, pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let fields = stat
                .rsplit_once(')')?
                .1
                .split_whitespace()
                .collect::<Vec<_>>();
            Some(
                total
                    + fields.get(11)?.parse::<u64>().ok()?
                    + fields.get(12)?.parse::<u64>().ok()?,
            )
        })
    }
    fn new(pids: Vec<u32>) -> Self {
        static HZ: std::sync::OnceLock<f64> = std::sync::OnceLock::new();
        let hz = *HZ.get_or_init(|| {
            std::process::Command::new("getconf")
                .arg("CLK_TCK")
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok()?.trim().parse().ok())
                .unwrap_or(100.0)
        });
        let ticks = Self::ticks(&pids);
        Self {
            start: Instant::now(),
            ticks,
            pids,
            hz,
        }
    }
    fn process() -> Self {
        Self::new(vec![std::process::id()])
    }
    fn report(&self) -> serde_json::Value {
        let wall = self.start.elapsed().as_secs_f64();
        let cpu = self
            .ticks
            .zip(Self::ticks(&self.pids))
            .map(|(a, b)| b.saturating_sub(a) as f64 / self.hz);
        serde_json::json!({"cpu_ms":cpu.map(|c|c*1000.0),"wall_ms":wall*1000.0,"tick_resolution_ms":1000.0/self.hz,"one_core_percent":cpu.filter(|_|wall>=10.0/self.hz).map(|c|100.0*c/wall)})
    }
}

fn timing(samples: &mut [Duration]) -> serde_json::Value {
    samples.sort_unstable();
    serde_json::json!({
        "samples":samples.len(),
        "p50_ms":samples[samples.len()/2].as_secs_f64()*1000.0,
        "p95_ms":samples[(samples.len()*95-1)/100].as_secs_f64()*1000.0,
        "max_ms":samples[samples.len()-1].as_secs_f64()*1000.0,
    })
}

fn resident_kib() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmRSS:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
}

#[test]
#[ignore = "local MMDB performance check; requires GENERATION_MMDB_DIRECTORY"]
fn mmdb_index_preview_and_cursor_performance() {
    let path = std::env::var("GENERATION_MMDB_DIRECTORY").unwrap();
    let maxmind = MaxMindState::from_directory(path);
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        ipv6_authorized_cidrs: vec!["::/0".into()],
        ..Default::default()
    };
    let memory_before = resident_kib();
    let cold = Instant::now();
    let first = maxmind.generation_asn_networks(&[4134], &[]).unwrap();
    assert!(!first.is_empty());
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"asn_index_cold", "elapsed_ms":cold.elapsed().as_secs_f64()*1000.0, "resident_delta_kib":memory_before.zip(resident_kib()).map(|(before,after)|after.saturating_sub(before)), "profile":if cfg!(debug_assertions) {"debug"} else {"release"}})
    );
    assert!(
        maxmind
            .generation_asn_networks(&[4134], &[4134])
            .unwrap()
            .is_empty()
    );
    assert!(
        maxmind
            .generation_asn_networks(&[u32::MAX], &[])
            .unwrap()
            .is_empty()
    );
    for (asn, country) in [
        (4134, None),
        (4809, None),
        (13335, None),
        (15169, None),
        (16509, None),
        (4134, Some("CN")),
        (15169, Some("US")),
    ] {
        let p = Policy {
            asns: vec![asn],
            locations: country
                .map(|country| super::Location {
                    country: country.into(),
                    ..Default::default()
                })
                .into_iter()
                .collect(),
            max_data_age_days: 3650,
            ..Default::default()
        };
        let mut samples = vec![];
        let mut catalogue = None;
        for _ in 0..20 {
            let start = Instant::now();
            let next = selector::compile(&p, &g, &maxmind)
                .unwrap_or_else(|error| panic!("ASN {asn}, country {country:?}: {error}"));
            samples.push(start.elapsed());
            if let Some(previous) = &catalogue {
                let previous: &selector::Catalogue = previous;
                assert_eq!(previous.snapshot, next.snapshot);
            }
            catalogue = Some(next);
        }
        let catalogue = catalogue.unwrap();
        assert!(catalogue.task_count > 0);
        if country.is_some() && maxmind.generation_database_presence()[1] {
            assert_eq!(
                catalogue.data_versions["location"]["database_type"],
                "GeoLite2-Country"
            );
        }
        // Verify both edges of every indexed result against the actual MMDB.
        for net in &catalogue.blocks {
            let ip = net.network();
            let last = match ip {
                std::net::IpAddr::V4(ip) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    u32::from(ip) + (selector::size(*net).unwrap() - 1) as u32,
                )),
                std::net::IpAddr::V6(ip) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(
                    u128::from(ip) + selector::size(*net).unwrap() - 1,
                )),
            };
            for edge in [ip, last] {
                let intel = maxmind.generation_lookup(edge, &p).unwrap();
                assert_eq!(intel.asn, Some(asn));
                if let Some(country) = country {
                    assert_eq!(intel.country.as_deref(), Some(country));
                }
            }
        }
        let start = Instant::now();
        for i in 0..10_000_u128 {
            std::hint::black_box(
                catalogue
                    .target(&p, i * catalogue.task_count / 10_000)
                    .unwrap(),
            );
        }
        let indexed_time = start.elapsed();
        let start = Instant::now();
        for i in 0..10_000_u128 {
            std::hint::black_box(
                selector::linear_target_reference(
                    &catalogue,
                    &p,
                    i * catalogue.task_count / 10_000,
                )
                .unwrap(),
            );
        }
        let linear_time = start.elapsed();
        for i in 0..128_u128 {
            let index = i * catalogue.task_count / 128;
            assert_eq!(
                catalogue.target(&p, index).unwrap(),
                selector::linear_target_reference(&catalogue, &p, index).unwrap()
            );
        }
        println!(
            "generation_benchmark {}",
            serde_json::json!({"phase":"asn_preview_warm", "asn":asn, "country":country, "timing":timing(&mut samples), "blocks":catalogue.blocks.len(), "tasks":catalogue.total_tasks, "addresses":catalogue.total_addresses, "cursor_10000_ms":indexed_time.as_secs_f64()*1000.0,"linear_cursor_10000_ms":linear_time.as_secs_f64()*1000.0,"cursor_speedup":linear_time.as_secs_f64()/indexed_time.as_secs_f64(),"rank_index_bytes":catalogue.index_bytes()})
        );
    }
}

#[test]
#[ignore = "algorithm comparison; run with Release and a single test thread"]
fn scope_intersection_algorithm_performance() {
    use ipnet::IpNet;
    let base = u32::from(std::net::Ipv4Addr::new(198, 18, 0, 0));
    let allowed = (0..512)
        .map(|i| IpNet::new(std::net::Ipv4Addr::from(base + i * 256).into(), 24).unwrap())
        .collect::<Vec<_>>();
    let candidates = (0..16384)
        .map(|i| IpNet::new(std::net::Ipv4Addr::from(base + i * 8).into(), 32).unwrap())
        .collect::<Vec<_>>();
    let mut sweep = vec![];
    let mut cartesian = vec![];
    for _ in 0..20 {
        let left = std::hint::black_box(&allowed);
        let right = std::hint::black_box(&candidates);
        let start = Instant::now();
        let fast = selector::intersect_sorted(left, right);
        sweep.push(start.elapsed());
        let start = Instant::now();
        let old = left
            .iter()
            .flat_map(|a| {
                right
                    .iter()
                    .filter_map(move |b| selector::intersect(*a, *b))
            })
            .collect::<Vec<_>>();
        cartesian.push(start.elapsed());
        assert_eq!(fast, old);
        assert_eq!(fast.len(), 16384);
    }
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"scope_intersection_algorithms","authorized_blocks":512,"candidate_blocks":16384,"sweep":timing(&mut sweep),"cartesian":timing(&mut cartesian)})
    );
}

pub(super) async fn calendar_fixture() -> deadpool_postgres::Object {
    use deadpool_postgres::{Manager, Pool};
    let config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(1)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    // Temporary tables shadow production names; all writes remain session-local.
    c.batch_execute("CREATE TEMP TABLE runtime_configuration(namespace TEXT PRIMARY KEY, document JSONB NOT NULL);
        CREATE TEMP TABLE task_generation_run(scanner_id TEXT NOT NULL,generated INTEGER NOT NULL,addresses BIGINT NOT NULL,created_at TIMESTAMPTZ NOT NULL);
        CREATE INDEX ON task_generation_run(created_at) INCLUDE(generated,addresses);
        CREATE INDEX ON task_generation_run(scanner_id,created_at);")
        .await.unwrap();
    c
}

async fn drain_due(
    pool: &deadpool_postgres::Pool,
    data: &actix_web::web::Data<MaxMindState>,
    global: &AutomaticTargetConfig,
    cache: &mut super::resources::CatalogueCache,
) -> usize {
    for rounds in 1..=200 {
        worker::tick(pool, data, global, cache).await.unwrap();
        let due:i64=pool.get().await.unwrap().query_one("SELECT COUNT(*) FROM scanner_generation_binding WHERE NOT paused AND mode='custom' AND next_run_at<=NOW()",&[]).await.unwrap().get(0);
        if due == 0 {
            return rounds;
        }
    }
    panic!("background rounds did not finish due bindings");
}

#[tokio::test]
#[ignore = "session-local database performance check; requires STORAGE_TEST_DATABASE_URL"]
async fn daily_budget_aggregation_performance() {
    let mut c = calendar_fixture().await;
    let tx = c.transaction().await.unwrap();
    let pid: i32 = tx
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    tx.execute(
        "INSERT INTO runtime_configuration VALUES('general','{\"timezone\":\"Asia/Shanghai\"}')",
        &[],
    )
    .await
    .unwrap();
    for rows in [100_000_i32, 1_000_000] {
        tx.batch_execute("TRUNCATE task_generation_run")
            .await
            .unwrap();
        tx.execute("INSERT INTO task_generation_run SELECT 'scanner-'||(n%100), 10,2560,NOW()-(n%90)*INTERVAL '1 day'-(n%3600)*INTERVAL '1 second' FROM generate_series(1,$1) n", &[&rows]).await.unwrap();
        tx.batch_execute("ANALYZE task_generation_run")
            .await
            .unwrap();
        for platform in [false, true] {
            let client_cpu = CpuMark::process();
            let database_cpu = CpuMark::new(vec![pid as u32]);
            let mut samples = vec![];
            for _ in 0..100 {
                let start = Instant::now();
                let usage = worker::daily_usage(&tx, "scanner-0", None, platform)
                    .await
                    .unwrap();
                samples.push(start.elapsed());
                assert!(usage[1] > 0);
                assert_eq!(usage[1], usage[0] * 256);
                if platform {
                    assert!(usage[3] > 0);
                    assert_eq!(usage[3], usage[2] * 256);
                }
            }
            println!(
                "generation_benchmark {}",
                serde_json::json!({"phase":"daily_budget_query", "scope":if platform {"platform"} else {"scanner"}, "history_rows":rows,"timing":timing(&mut samples),"client_cpu":client_cpu.report(),"database_cpu":database_cpu.report()})
            );
        }
    }
    tx.rollback().await.unwrap();
}

#[tokio::test]
#[ignore = "isolated schema queue benchmark; requires STORAGE_TEST_DATABASE_URL"]
async fn scanner_refill_performance() {
    use actix_web::web;
    use deadpool_postgres::{Manager, Pool};

    use uuid::Uuid;
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("generation_perf_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema}"));
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
        .max_size(4)
        .build()
        .unwrap();
    let c = pool.get().await.unwrap();
    c.batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    for sql in [
        include_str!("../../source/database/init.sql"),
        include_str!("../../source/database/migrate_scanner_diagnostics.sql"),
        include_str!("../../source/database/migrate_smart_scanning.sql"),
        include_str!("../../source/database/migrate_distributed_sharding.sql"),
        include_str!("../../source/database/migrate_open_api.sql"),
    ] {
        c.batch_execute(sql).await.unwrap();
    }
    let owner:i32 = c.query_one("INSERT INTO users(username,password,role) VALUES('generation-perf','unused',1) RETURNING id",&[]).await.unwrap().get(0);
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["192.0.2.0/24".into()],
        ..Default::default()
    };
    c.execute(
        "INSERT INTO runtime_configuration(namespace,document) VALUES('automatic_target',$1)",
        &[&serde_json::to_value(&g).unwrap()],
    )
    .await
    .unwrap();
    let mut scanners = vec![];
    for n in 1..=100 {
        let scanner = Uuid::now_v7().to_string();
        let policy_id = Uuid::now_v7();
        let document = Policy {
            cidrs: vec![format!("192.0.2.{n}/32")],
            ipv4_task_prefix: 32,
            pending_low_watermark: 1,
            pending_high_watermark: 2,
            ..Default::default()
        };
        c.execute("INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,last_seen_at,runtime_state,accepting_tasks,supports_ipv4,ipv4_ready,supports_ipv6,ipv6_ready,scan_capabilities,dispatch_scope) VALUES($1,$1,$2,true,NOW(),'idle',true,true,true,true,true,$3,'shared')", &[&scanner,&owner,&serde_json::json!({"profiles":["port_only","service_inventory"]})]).await.unwrap();
        c.execute(
            "INSERT INTO task_generation_policy(id,owner_id,name) VALUES($1,$2,'perf')",
            &[&policy_id, &owner],
        )
        .await
        .unwrap();
        c.execute("INSERT INTO task_generation_policy_revision(policy_id,revision,document,changed_by) VALUES($1,1,$2,$3)", &[&policy_id,&serde_json::to_value(&document).unwrap(),&owner]).await.unwrap();
        c.execute("INSERT INTO scanner_generation_binding(scanner_id,mode,policy_id,policy_revision) VALUES($1,'custom',$2,1)", &[&scanner,&policy_id]).await.unwrap();
        scanners.push(scanner);
    }
    let maxmind = web::Data::new(MaxMindState::from_directory(
        tempfile::tempdir().unwrap().path(),
    ));
    let mut pids = vec![
        c.query_one("SELECT pg_backend_pid()", &[])
            .await
            .unwrap()
            .get::<_, i32>(0) as u32,
    ];
    let mut connections = vec![];
    for _ in 0..3 {
        let connection = pool.get().await.unwrap();
        pids.push(
            connection
                .query_one("SELECT pg_backend_pid()", &[])
                .await
                .unwrap()
                .get::<_, i32>(0) as u32,
        );
        connections.push(connection);
    }
    drop(connections);
    for count in [10, 50, 100] {
        c.batch_execute("DELETE FROM scan_task_execution; DELETE FROM scan_task; DELETE FROM task_generation_run; DELETE FROM task_generation_state").await.unwrap();
        let active = &scanners[..count];
        c.execute("UPDATE scanner_generation_binding SET paused=NOT(scanner_id=ANY($1::TEXT[])),next_run_at=NOW()", &[&active]).await.unwrap();
        let mut cache = super::resources::CatalogueCache::default();
        let client_cpu = CpuMark::process();
        let database_cpu = CpuMark::new(pids.clone());
        let start = Instant::now();
        let cold_rounds = drain_due(&pool, &maxmind, &g, &mut cache).await;
        let cold = start.elapsed();
        let cold_client_cpu = client_cpu.report();
        let cold_database_cpu = database_cpu.report();
        let total: i64 = c
            .query_one("SELECT COUNT(*) FROM scan_task", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(total, count as i64);
        c.execute(
            "UPDATE scanner_generation_binding SET next_run_at=NOW()",
            &[],
        )
        .await
        .unwrap();
        let client_cpu = CpuMark::process();
        let database_cpu = CpuMark::new(pids.clone());
        let start = Instant::now();
        let warm_rounds = drain_due(&pool, &maxmind, &g, &mut cache).await;
        let warm = start.elapsed();
        let warm_client_cpu = client_cpu.report();
        let warm_database_cpu = database_cpu.report();
        let total: i64 = c
            .query_one("SELECT COUNT(*) FROM scan_task", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(total, count as i64, "full queues must not duplicate tasks");
        println!(
            "generation_benchmark {}",
            serde_json::json!({"phase":"scanner_refill","scanners":count,"generated":total,"cold_sweep_ms":cold.as_secs_f64()*1000.0,"full_queue_sweep_ms":warm.as_secs_f64()*1000.0,"cold_rounds":cold_rounds,"warm_rounds":warm_rounds,"catalogue_cache_entries":cache.len(),"cold_client_cpu":cold_client_cpu,"cold_database_cpu":cold_database_cpu,"warm_client_cpu":warm_client_cpu,"warm_database_cpu":warm_database_cpu})
        );
    }
    // A large shared directory with different scan plans exercises real cache
    // reuse and avoids benchmarking only trivial single-address catalogues.
    c.batch_execute("DELETE FROM scan_task_execution; DELETE FROM scan_task; DELETE FROM task_generation_run; DELETE FROM task_generation_state").await.unwrap();
    let wide = AutomaticTargetConfig {
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        ipv6_authorized_cidrs: vec!["::/0".into()],
        ..Default::default()
    };
    c.execute(
        "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
        &[&serde_json::to_value(&wide).unwrap()],
    )
    .await
    .unwrap();
    for (n, scanner) in scanners.iter().enumerate() {
        let p = Policy {
            asns: vec![15169],
            locations: vec![super::Location {
                country: "US".into(),
                ..Default::default()
            }],
            ports: (10000 + n).to_string(),
            pending_low_watermark: 1,
            pending_high_watermark: 1,
            max_data_age_days: 3650,
            ..Default::default()
        };
        c.execute("UPDATE task_generation_policy_revision r SET document=$1 FROM scanner_generation_binding b WHERE b.scanner_id=$2 AND r.policy_id=b.policy_id", &[&serde_json::to_value(&p).unwrap(),scanner]).await.unwrap();
    }
    c.execute(
        "UPDATE scanner_generation_binding SET paused=false,next_run_at=NOW()",
        &[],
    )
    .await
    .unwrap();
    let real_data = web::Data::new(MaxMindState::from_directory(
        std::env::var("GENERATION_MMDB_DIRECTORY").unwrap(),
    ));
    let mut cache = super::resources::CatalogueCache::default();
    let cold_cpu = CpuMark::process();
    let cold_database_cpu = CpuMark::new(pids.clone());
    let cold_rounds = drain_due(&pool, &real_data, &wide, &mut cache).await;
    let cold_report = cold_cpu.report();
    let cold_db_report = cold_database_cpu.report();
    let warm_cpu = CpuMark::process();
    let warm_database_cpu = CpuMark::new(pids);
    let mut samples = vec![];
    let mut rounds = 0;
    for _ in 0..5 {
        c.execute(
            "UPDATE scanner_generation_binding SET next_run_at=NOW()",
            &[],
        )
        .await
        .unwrap();
        let start = Instant::now();
        rounds += drain_due(&pool, &real_data, &wide, &mut cache).await;
        samples.push(start.elapsed());
    }
    let warm_report = warm_cpu.report();
    let warm_db_report = warm_database_cpu.report();
    let total: i64 = c
        .query_one("SELECT COUNT(*) FROM scan_task", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(total, 200);
    assert_eq!(cache.len(), 1);
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"large_shared_directory_refill","scanners":100,"generated":total,"cold_client_cpu":cold_report,"cold_database_cpu":cold_db_report,"warm_client_cpu":warm_report,"warm_database_cpu":warm_db_report,"cold_rounds":cold_rounds,"warm_rounds":rounds,"warm_sweeps":5,"warm_sweep_timing":timing(&mut samples),"cache_entries":cache.len()})
    );
    c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "CPU contention check; requires GENERATION_MMDB_DIRECTORY; run alone or single-threaded"]
async fn governed_previews_and_cached_catalogues_cpu_performance() {
    use super::resources;
    use actix_web::web;
    let maxmind = web::Data::new(MaxMindState::from_directory(
        std::env::var("GENERATION_MMDB_DIRECTORY").unwrap(),
    ));
    let global = AutomaticTargetConfig {
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        ipv6_authorized_cidrs: vec!["::/0".into()],
        ..Default::default()
    };
    let policy = Policy {
        asns: vec![15169],
        locations: vec![super::Location {
            country: "US".into(),
            ..Default::default()
        }],
        max_data_age_days: 3650,
        ..Default::default()
    };
    maxmind.generation_asn_networks(&policy.asns, &[]).unwrap();
    let cpu = CpuMark::process();
    let mut tasks = vec![];
    for _ in 0..8 {
        let (p, g, m) = (policy.clone(), global.clone(), maxmind.clone());
        tasks.push(tokio::spawn(async move {
            resources::compile(p, g, m).await.unwrap()
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap().task_count > 0);
    }
    let responses_ms = cpu.start.elapsed().as_secs_f64() * 1000.0;
    resources::wait_for_compiler_idle().await;
    let report = cpu.report();
    assert!(
        report["one_core_percent"].as_f64().is_none_or(|v| v < 65.0),
        "{report}"
    );
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"governed_concurrent_previews","requests":8,"responses_ms":responses_ms,"cpu":report})
    );

    let versions = maxmind.generation_versions(&policy).unwrap();
    let key = resources::cache_key(&policy, &global, &versions);
    let catalogue = resources::compile(policy.clone(), global.clone(), maxmind)
        .await
        .unwrap();
    let mut cache = resources::CatalogueCache::default();
    cache.insert(key, catalogue);
    let cpu = CpuMark::process();
    for n in 0..2000 {
        let mut next = policy.clone();
        next.daily_task_limit = n % 100;
        next.ports = if n % 2 == 0 { "80" } else { "443" }.into();
        let key = resources::cache_key(&next, &global, &versions);
        assert!(
            cache.get(&key).is_some(),
            "non-selection settings must not rebuild a directory"
        );
    }
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"catalogue_cache_hits","lookups":2000,"rebuilds":0,"cpu":cpu.report(),"entries":cache.len()})
    );
}

#[tokio::test]
#[ignore = "preview service latency check; requires GENERATION_MMDB_DIRECTORY"]
async fn preview_service_returns_before_its_own_cooldown() {
    use super::{resources, service};
    use actix_web::web;
    let data = web::Data::new(MaxMindState::from_directory(
        std::env::var("GENERATION_MMDB_DIRECTORY").unwrap(),
    ));
    let global = AutomaticTargetConfig {
        authorized_cidrs: vec!["0.0.0.0/0".into()],
        ipv6_authorized_cidrs: vec!["::/0".into()],
        ..Default::default()
    };
    let policy = Policy {
        asns: vec![15169],
        locations: vec![super::Location {
            country: "US".into(),
            ..Default::default()
        }],
        max_data_age_days: 3650,
        ..Default::default()
    };
    let start = Instant::now();
    let cold = service::preview(policy.clone(), global.clone(), data.clone())
        .await
        .unwrap();
    let cold_response = start.elapsed();
    let start = Instant::now();
    resources::wait_for_compiler_idle().await;
    let cold_idle = start.elapsed();
    let start = Instant::now();
    let warm = service::preview(policy, global, data).await.unwrap();
    let warm_response = start.elapsed();
    let start = Instant::now();
    resources::wait_for_compiler_idle().await;
    let warm_idle = start.elapsed();
    assert_eq!(cold, warm);
    assert!(
        warm["total_tasks"]
            .as_str()
            .unwrap()
            .parse::<u128>()
            .unwrap()
            > 0
    );
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"preview_service_response","cold_response_ms":cold_response.as_secs_f64()*1000.0,"cold_cooldown_after_response_ms":cold_idle.as_secs_f64()*1000.0,"warm_response_ms":warm_response.as_secs_f64()*1000.0,"warm_cooldown_after_response_ms":warm_idle.as_secs_f64()*1000.0,"includes":"policy validation, compilation admission, MMDB, result formatting; excludes auth middleware and network"})
    );
}

#[test]
#[ignore = "full ASN index equivalence and performance; requires GENERATION_MMDB_DIRECTORY"]
fn asn_index_matches_original_for_every_asn() {
    use maxminddb::{Reader, WithinOptions, geoip2};
    use std::collections::HashMap;
    let directory = std::env::var("GENERATION_MMDB_DIRECTORY").unwrap();
    let reader =
        Reader::open_readfile(std::path::Path::new(&directory).join("GeoLite2-ASN.mmdb")).unwrap();
    let before = resident_kib();
    let cpu = CpuMark::process();
    let mut expected = HashMap::<u32, Vec<ipnet::IpNet>>::new();
    for record in reader
        .networks(WithinOptions::default().skip_empty_values())
        .unwrap()
    {
        let record = record.unwrap();
        if let Some(asn) = record
            .decode::<geoip2::Asn>()
            .unwrap()
            .and_then(|a| a.autonomous_system_number)
        {
            expected
                .entry(asn)
                .or_default()
                .push(record.network().unwrap().to_string().parse().unwrap());
        }
    }
    for networks in expected.values_mut() {
        *networks = ipnet::IpNet::aggregate(networks);
    }
    let original = cpu.report();
    let original_memory = before.zip(resident_kib()).map(|(a, b)| b.saturating_sub(a));
    let data = MaxMindState::from_directory(&directory);
    let before = resident_kib();
    let cpu = CpuMark::process();
    data.generation_asn_networks(&[15169], &[]).unwrap();
    let optimized = cpu.report();
    let optimized_memory = before.zip(resident_kib()).map(|(a, b)| b.saturating_sub(a));
    for (&asn, networks) in &expected {
        assert_eq!(
            &data.generation_asn_networks(&[asn], &[]).unwrap(),
            networks,
            "ASN {asn}"
        );
    }
    assert!(
        data.generation_asn_networks(&[u32::MAX], &[])
            .unwrap()
            .is_empty()
    );
    assert!(
        data.generation_asn_networks(&[15169], &[15169])
            .unwrap()
            .is_empty()
    );
    println!(
        "generation_benchmark {}",
        serde_json::json!({"phase":"asn_index_equivalence", "asns":expected.len(), "original":original, "optimized":optimized, "original_resident_delta_kib":original_memory,"optimized_resident_delta_kib":optimized_memory,"memory_limitation":"sequential same-process RSS deltas include allocator reuse; not peak or retained index size"})
    );
}
