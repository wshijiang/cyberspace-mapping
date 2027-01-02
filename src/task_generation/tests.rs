use super::*;
use crate::{config::AutomaticTargetConfig, maxmind::GenerationIntel};
use serde_json::json;

fn global() -> AutomaticTargetConfig {
    AutomaticTargetConfig {
        authorized_cidrs: vec!["192.0.2.0/24".into()],
        ipv6_authorized_cidrs: vec!["2001:db8::/120".into()],
        ..Default::default()
    }
}

#[test]
fn cidrs_and_included_asns_are_optional_individually_but_require_one() {
    let mut p = Policy::default();
    assert!(p.validate().is_err());
    p.excluded_asns = vec![64513];
    p.locations = vec![Location {
        country: "CN".into(),
        ..Default::default()
    }];
    assert!(
        p.validate().is_err(),
        "exclusions or geography alone do not select a source"
    );
    p.asns = vec![64512];
    p.validate().unwrap();
    p.asns.clear();
    p.cidrs = vec!["192.0.2.0/24".into()];
    p.validate().unwrap();
    p.asns = vec![64512];
    p.validate().unwrap();
}

#[test]
fn asn_only_selection_remains_inside_authorization_and_filters_other_asns() {
    let mut g = global();
    g.ipv6_authorized_cidrs.clear();
    g.authorized_cidrs = vec!["192.0.2.0/25".into()];
    let p = Policy {
        asns: vec![64512],
        ..Default::default()
    };
    let locate = |_| {
        Ok(GenerationIntel {
            coverage: vec!["192.0.2.0/24".parse().unwrap()],
            asn: Some(64512),
            ..Default::default()
        })
    };
    let c = selector::compile_with(&p, &g, json!({}), locate).unwrap();
    assert_eq!(c.total_addresses, "128");
    assert_eq!(c.target(&p, 0).unwrap().to_string(), "192.0.2.0/25");
    let p = Policy {
        asns: vec![64513],
        ..p
    };
    assert_eq!(
        selector::compile_with(&p, &g, json!({}), locate)
            .unwrap()
            .total_addresses,
        "0"
    );
    assert!(selector::compile_with(&Policy::default(), &g, json!({}), locate).is_err());
    assert_eq!(
        selector::compile_with(&p, &AutomaticTargetConfig::default(), json!({}), locate)
            .unwrap()
            .total_addresses,
        "0"
    );
}

#[test]
fn indexed_asn_selection_does_not_traverse_unrelated_record_boundaries() {
    use ipnet::IpNet;
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["128.0.0.0/1".into()],
        ipv6_authorized_cidrs: vec!["2001:db8::/32".into()],
        ..Default::default()
    };
    let p = Policy {
        asns: vec![64512],
        excluded_cidrs: vec!["192.0.2.128/25".into()],
        ..Default::default()
    };
    // Unrelated addresses have individual records, exhausting the old traversal.
    let old = selector::compile_with(&p, &g, json!({}), |ip| {
        Ok(GenerationIntel {
            coverage: vec![IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).unwrap()],
            asn: Some(64513),
            ..Default::default()
        })
    });
    assert!(old.unwrap_err().contains("200000"));
    let candidates = ["192.0.2.0/24", "2001:db8::/120", "10.0.0.0/8"].map(|s| s.parse().unwrap());
    let mut visits = 0;
    let c =
        selector::compile_with_candidates(&p, &g, json!({}), Some(&candidates), |_, filters| {
            visits += 1;
            assert!(filters.asns.is_empty() && filters.excluded_asns.is_empty());
            Ok(GenerationIntel::default())
        })
        .unwrap();
    assert_eq!(visits, 3);
    assert_eq!(c.total_addresses, "384");
    assert_eq!(
        c.blocks,
        ["192.0.2.0/25", "2001:db8::/120"].map(|s| s.parse::<IpNet>().unwrap())
    );

    let p = Policy {
        cidrs: vec!["192.0.2.64/26".into()],
        locations: vec![Location {
            country: "CN".into(),
            ..Default::default()
        }],
        ..p
    };
    for (country, expected) in [(Some("CN"), "64"), (Some("US"), "0"), (None, "0")] {
        let c = selector::compile_with_candidates(
            &p,
            &g,
            json!({}),
            Some(&candidates),
            |_, filters| {
                assert_eq!(filters.locations, p.locations);
                Ok(GenerationIntel {
                    country: country.map(str::to_owned),
                    ..Default::default()
                })
            },
        )
        .unwrap();
        assert_eq!(c.total_addresses, expected);
    }
    let empty = selector::compile_with_candidates(&p, &g, json!({}), Some(&[]), |_, _| {
        panic!("an unknown or excluded ASN must have no candidate addresses")
    })
    .unwrap();
    assert_eq!(empty.task_count, 0);
}

#[test]
fn adjacent_authorizations_are_not_merged_into_an_undispatchable_task() {
    let g = AutomaticTargetConfig {
        authorized_cidrs: vec!["192.0.2.0/25".into(), "192.0.2.128/25".into()],
        ..Default::default()
    };
    let p = Policy {
        asns: vec![64512],
        ..Default::default()
    };
    let c = selector::compile_with_candidates(
        &p,
        &g,
        json!({}),
        Some(&["192.0.2.0/24".parse().unwrap()]),
        |_, _| Ok(GenerationIntel::default()),
    )
    .unwrap();
    assert_eq!(c.total_addresses, "256");
    assert_eq!(c.task_count, 2);
    for index in 0..c.task_count {
        let target = c.target(&p, index).unwrap();
        assert!(
            g.authorized_cidrs
                .iter()
                .any(|s| s.parse::<ipnet::IpNet>().unwrap().contains(&target))
        );
    }
}

#[test]
fn daily_budgets_default_to_unlimited_and_nonzero_caps_still_apply() {
    let mut p = Policy {
        cidrs: vec!["192.0.2.0/24".into()],
        ..Default::default()
    };
    assert_eq!((p.daily_task_limit, p.daily_address_limit), (0, 0));
    p.validate().unwrap();
    let g = AutomaticTargetConfig::default();
    assert_eq!(
        (g.scanner_daily_task_limit, g.scanner_daily_address_limit),
        (0, 0)
    );
    g.validate().unwrap();
    assert!(!worker::budget_exceeded(2_000_000, 256, 0));
    assert!(!worker::budget_exceeded(99, 1, 100));
    assert!(worker::budget_exceeded(100, 1, 100));
    assert!(!worker::budget_exceeded(256, 256, 512));
    assert!(worker::budget_exceeded(257, 256, 512));
    p.daily_task_limit = -1;
    assert!(p.validate().is_err());
    p.daily_task_limit = 0;
    p.daily_address_limit = -1;
    assert!(p.validate().is_err());
}

#[tokio::test]
#[ignore = "requires STORAGE_TEST_DATABASE_URL; writes only session-local temporary tables"]
async fn daily_budgets_use_saved_timezone_with_exact_boundaries_and_dst() {
    let mut c = performance_tests::calendar_fixture().await;
    let tx = c.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL TIME ZONE 'Pacific/Honolulu'")
        .await
        .unwrap();
    for (zone, instant, start, end) in [
        (
            "Asia/Shanghai",
            "2026-12-10T00:00:00Z",
            "2026-12-09T16:00:00Z",
            "2026-12-10T16:00:00Z",
        ),
        (
            "America/New_York",
            "2026-03-08T12:00:00Z",
            "2026-03-08T05:00:00Z",
            "2026-03-09T04:00:00Z",
        ),
        (
            "America/New_York",
            "2026-11-01T12:00:00Z",
            "2026-11-01T04:00:00Z",
            "2026-11-02T05:00:00Z",
        ),
        (
            "Asia/Kathmandu",
            "2026-12-10T12:00:00Z",
            "2026-12-09T18:15:00Z",
            "2026-12-10T18:15:00Z",
        ),
        (
            "UTC",
            "2026-12-10T12:00:00Z",
            "2026-12-10T00:00:00Z",
            "2026-12-11T00:00:00Z",
        ),
    ] {
        tx.batch_execute("TRUNCATE task_generation_run")
            .await
            .unwrap();
        tx.execute("INSERT INTO runtime_configuration VALUES('general',$1) ON CONFLICT(namespace) DO UPDATE SET document=$1", &[&json!({"timezone":zone})]).await.unwrap();
        let start: chrono::DateTime<chrono::Utc> = start.parse().unwrap();
        let end: chrono::DateTime<chrono::Utc> = end.parse().unwrap();
        for (scanner, at, generated) in [
            ("a", start - chrono::Duration::milliseconds(1), 100_i32),
            ("a", start, 1),
            ("b", start + chrono::Duration::seconds(1), 3),
            ("a", end - chrono::Duration::milliseconds(1), 1),
            ("a", end, 100),
        ] {
            tx.execute(
                "INSERT INTO task_generation_run VALUES($1,$2,$3,$4)",
                &[&scanner, &generated, &(i64::from(generated) * 256), &at],
            )
            .await
            .unwrap();
        }
        assert_eq!(
            worker::daily_usage(&tx, "a", Some(instant.parse().unwrap()), true)
                .await
                .unwrap(),
            [2, 512, 5, 1280],
            "{zone}"
        );
        assert_eq!(
            worker::daily_usage(&tx, "a", Some(instant.parse().unwrap()), false)
                .await
                .unwrap(),
            [2, 512, 0, 0],
            "scanner-only aggregation keeps timezone boundaries: {zone}"
        );
        assert_eq!(
            worker::daily_usage(&tx, "a", Some(start), true)
                .await
                .unwrap(),
            [2, 512, 5, 1280],
            "inclusive midnight: {zone}"
        );
        assert_eq!(
            worker::daily_usage(&tx, "a", Some(end), true)
                .await
                .unwrap(),
            [100, 25600, 100, 25600],
            "exclusive next midnight: {zone}"
        );
        if zone == "Asia/Shanghai" {
            tx.execute("UPDATE runtime_configuration SET document='{\"timezone\":\"UTC\"}' WHERE namespace='general'",&[]).await.unwrap();
            assert_eq!(
                worker::daily_usage(&tx, "a", Some(instant.parse().unwrap()), true)
                    .await
                    .unwrap(),
                [101, 25856, 101, 25856],
                "timezone changes must recount existing usage"
            );
            tx.execute(
                "DELETE FROM runtime_configuration WHERE namespace='general'",
                &[],
            )
            .await
            .unwrap();
            assert_eq!(
                worker::daily_usage(&tx, "a", Some(instant.parse().unwrap()), true)
                    .await
                    .unwrap(),
                [2, 512, 5, 1280],
                "missing settings use application default, not DB session timezone"
            );
        }
    }
    tx.rollback().await.unwrap();
}

#[test]
fn selection_combines_asn_locations_and_exclusions_without_unknown_fallback() {
    let mut p = Policy {
        asns: vec![64512, 64513],
        locations: vec![
            Location {
                country: "CN".into(),
                region: Some("31".into()),
                city_id: None,
            },
            Location {
                country: "CN".into(),
                region: Some("32".into()),
                city_id: None,
            },
        ],
        ..Default::default()
    };
    let mut i = GenerationIntel {
        asn: Some(64512),
        country: Some("CN".into()),
        region: Some("31".into()),
        ..Default::default()
    };
    assert!(selector::matches(&p, &i));
    i.region = Some("32".into());
    assert!(selector::matches(&p, &i));
    i.asn = Some(64514);
    assert!(!selector::matches(&p, &i));
    i.asn = Some(64512);
    p.excluded_asns = vec![64512];
    assert!(!selector::matches(&p, &i));
    p.excluded_asns.clear();
    p.excluded_locations = vec![p.locations[1].clone()];
    assert!(!selector::matches(&p, &i));
    assert!(!selector::matches(&p, &GenerationIntel::default()));
}

#[test]
fn exact_boundaries_clip_partial_matches_and_exclusions_without_expansion() {
    let p = Policy {
        cidrs: vec!["192.0.2.0/23".into(), "192.0.2.0/25".into()],
        excluded_cidrs: vec!["192.0.2.8/30".into()],
        asns: vec![64512],
        ..Default::default()
    };
    let c = selector::compile_with(&p, &global(), json!({}), |ip| {
        Ok(GenerationIntel {
            coverage: vec![
                if u32::from(match ip {
                    std::net::IpAddr::V4(a) => a,
                    _ => unreachable!(),
                }) % 256
                    < 16
                {
                    "192.0.2.0/28"
                } else {
                    "192.0.2.0/24"
                }
                .parse()
                .unwrap(),
            ],
            asn: Some(
                if ip
                    .to_string()
                    .split('.')
                    .next_back()
                    .unwrap()
                    .parse::<u32>()
                    .unwrap()
                    < 16
                {
                    64512
                } else {
                    64513
                },
            ),
            ..Default::default()
        })
    })
    .unwrap();
    assert_eq!(c.total_addresses, "12");
    assert_eq!(c.total_tasks, "2");
    assert_eq!(c.target(&p, 0).unwrap().to_string(), "192.0.2.0/29");
    assert_eq!(c.target(&p, 1).unwrap().to_string(), "192.0.2.12/30");
}

#[test]
fn ipv6_last_address_and_empty_authorization_are_bounded() {
    let p = Policy {
        cidrs: vec!["2001:db8::/120".into()],
        ipv6_task_prefix: 128,
        ..Default::default()
    };
    let c = selector::compile_with(&p, &global(), json!({}), |_| Ok(GenerationIntel::default()))
        .unwrap();
    assert_eq!(c.total_tasks, "256");
    assert_eq!(c.target(&p, 255).unwrap().to_string(), "2001:db8::ff/128");
    assert!(c.target(&p, 256).is_err());
    let c = selector::compile_with(&p, &AutomaticTargetConfig::default(), json!({}), |_| {
        Ok(GenerationIntel::default())
    })
    .unwrap();
    assert_eq!(c.total_tasks, "0");
}

#[test]
fn validation_rejects_invalid_conditions_and_unbounded_tasks() {
    let mut p = Policy {
        cidrs: vec!["192.0.2.1/24".into()],
        asns: vec![64512, 64512],
        ..Default::default()
    };
    p.validate().unwrap();
    assert_eq!(p.cidrs, vec!["192.0.2.0/24"]);
    assert_eq!(p.asns, vec![64512]);
    p.ipv6_task_prefix = 64;
    assert!(p.validate().is_err());
    p.ipv6_task_prefix = 120;
    p.scan_profile = "dns_records".into();
    assert!(p.validate().is_err());
    p.scan_profile = "port_only".into();
    p.locations = vec![Location {
        country: "CN".into(),
        region: Some("".into()),
        city_id: None,
    }];
    assert!(p.validate().is_err());
}

#[test]
fn independent_asn_and_geo_boundaries_produce_their_exact_intersection() {
    let policy = Policy {
        cidrs: vec!["192.0.2.0/24".into()],
        asns: vec![64512],
        locations: vec![Location {
            country: "CN".into(),
            region: None,
            city_id: None,
        }],
        ..Default::default()
    };
    let catalogue = selector::compile_with(
        &policy,
        &global(),
        json!({"test":"different-boundaries"}),
        |ip| {
            let std::net::IpAddr::V4(ip) = ip else {
                unreachable!()
            };
            let last = ip.octets()[3];
            let asn = if last < 128 {
                "192.0.2.0/25"
            } else {
                "192.0.2.128/25"
            };
            let geo = match last {
                0..=63 => "192.0.2.0/26",
                64..=127 => "192.0.2.64/26",
                128..=191 => "192.0.2.128/26",
                _ => "192.0.2.192/26",
            };
            Ok(GenerationIntel {
                coverage: vec![asn.parse().unwrap(), geo.parse().unwrap()],
                asn: Some(if last < 128 { 64512 } else { 64513 }),
                country: Some(
                    if (64..192).contains(&last) {
                        "CN"
                    } else {
                        "US"
                    }
                    .into(),
                ),
                ..Default::default()
            })
        },
    )
    .unwrap();
    assert_eq!(catalogue.total_addresses, "64");
    assert_eq!(
        catalogue.target(&policy, 0).unwrap().to_string(),
        "192.0.2.64/26"
    );
}

#[tokio::test]
async fn malformed_local_database_update_preserves_the_last_valid_snapshot() {
    let directory = tempfile::tempdir().unwrap();
    let initial = actix_web::web::Data::new(crate::maxmind::MaxMindState::from_directory(
        directory.path(),
    ));
    let data = GenerationData::new(directory.path(), initial.clone());
    assert!(!data.refresh().await.unwrap());
    std::fs::write(directory.path().join("GeoLite2-ASN.mmdb"), b"invalid mmdb").unwrap();
    assert!(data.refresh().await.is_err());
    assert!(std::sync::Arc::ptr_eq(
        &initial.into_inner(),
        &data.get().await.into_inner()
    ));
}

#[tokio::test]
#[ignore = "requires disposable STORAGE_TEST_DATABASE_URL; creates an isolated schema"]
async fn policies_bindings_generation_claims_revision_and_budget_are_isolated() {
    use actix_web::web;
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .try_init();
    use deadpool_postgres::{Manager, Pool};
    use uuid::Uuid;
    let mut config: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
        .unwrap()
        .parse()
        .unwrap();
    let schema = format!("generation_{}", Uuid::new_v4().simple());
    config.options(format!("-c search_path={schema}"));
    let pool = Pool::builder(Manager::new(config, tokio_postgres::NoTls))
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
    c.batch_execute(include_str!(
        "../../source/database/migrate_scanner_diagnostics.sql"
    ))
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
    c.batch_execute(include_str!("../../source/database/migrate_open_api.sql"))
        .await
        .unwrap();
    c.batch_execute(include_str!(
        "../../source/database/migrate_task_generation.sql"
    ))
    .await
    .unwrap();
    let owner:i32=c.query_one("INSERT INTO users(username,password,role) VALUES('generation-admin','unused',1) RETURNING id",&[]).await.unwrap().get(0);
    let user = crate::admin::UserBaseI {
        id: owner,
        username: "generation-admin".into(),
        role: 1,
        email: None,
        limit_login: false,
        enable_2fa: false,
    };
    let g = global();
    c.execute("INSERT INTO runtime_configuration(namespace,document) VALUES('automatic_target',$1) ON CONFLICT(namespace) DO UPDATE SET document=$1", &[&serde_json::to_value(&g).unwrap()]).await.unwrap();
    let a = Uuid::now_v7();
    let b = Uuid::now_v7();
    for id in [a, b] {
        c.execute("INSERT INTO scanner_info(scanner_id,name,create_user,is_enable,runtime_token_hash,last_seen_at,runtime_state,accepting_tasks,supports_ipv4,ipv4_ready,supports_ipv6,ipv6_ready,scan_capabilities,dispatch_scope) VALUES($1,$1,$2,true,$3,NOW(),'idle',true,true,true,true,true,$4,'shared')", &[&id.to_string(),&owner,&crate::identity::hash_scanner_token(&format!("generation-token-{id}"),"pepper").unwrap(),&json!({"profiles":["port_only","service_inventory"]})]).await.unwrap();
    }
    drop(c);
    let context = crate::audit::AuditContext::cli("generation-test");
    let document = Policy {
        cidrs: vec!["192.0.2.0/24".into()],
        ipv4_task_prefix: 32,
        pending_low_watermark: 1,
        pending_high_watermark: 2,
        daily_task_limit: 2,
        ..Default::default()
    };
    let saved = service::save(
        &pool,
        &user,
        None,
        service::PolicyInput {
            name: "inventory".into(),
            document: document.clone(),
            expected_revision: 0,
            apply_to_bindings: false,
        },
        &context,
    )
    .await
    .unwrap();
    let id: Uuid = serde_json::from_value(saved["id"].clone()).unwrap();
    for scanner in [a, b] {
        service::bind(
            &pool,
            &user,
            scanner,
            service::BindingInput {
                mode: "custom".into(),
                policy_id: Some(id),
                policy_revision: Some(1),
                paused: false,
                accept_global: false,
                expected_revision: 0,
            },
            &context,
        )
        .await
        .unwrap();
    }
    let maxmind = web::Data::new(crate::maxmind::MaxMindState::from_directory(
        "/tmp/nm-no-generation-mmdb",
    ));
    let mut cache = resources::CatalogueCache::default();
    let mut other_cache = resources::CatalogueCache::default();
    let (first, second) = tokio::join!(
        worker::tick(&pool, &maxmind, &g, &mut cache),
        worker::tick(&pool, &maxmind, &g, &mut other_cache)
    );
    first.unwrap();
    second.unwrap();
    let c = pool.get().await.unwrap();
    let count: i64 = c
        .query_one(
            "SELECT COUNT(*) FROM scan_task WHERE generation_policy_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 4);
    let distinct: i64 = c
        .query_one(
            "SELECT COUNT(DISTINCT task_target) FROM scan_task WHERE generation_policy_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(distinct, 4);
    let task: i32 = c
        .query_one(
            "SELECT id FROM scan_task WHERE generation_binding_id=$1 ORDER BY id LIMIT 1",
            &[&a.to_string()],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        !c.query_one(
            "SELECT generation_scan_task_enabled(t,$2) FROM scan_task t WHERE id=$1",
            &[&task, &b.to_string()]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    assert!(
        c.query_one(
            "SELECT generation_scan_task_enabled(t,$2) FROM scan_task t WHERE id=$1",
            &[&task, &a.to_string()]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    // Scanner-bound background inventory must not jump compatible manual work
    // with equal or higher priority merely because it has a requested scanner.
    let manual_id = uuid::Uuid::now_v7().to_string();
    let manual:i32=c.query_one("INSERT INTO scan_task(user_id,task_id,task_initiator,task_target,task_port,task_level,scan_profile,scan_plan) VALUES($1,$2,'manual',ARRAY['192.0.2.200'::INET],'443',4,'port_only',$3) RETURNING id", &[&owner,&manual_id,&document.plan().unwrap()]).await.unwrap().get(0);
    c.execute(
        "INSERT INTO scan_task_execution(execution_id,task_id) VALUES($1,$2)",
        &[&uuid::Uuid::now_v7().to_string(), &manual],
    )
    .await
    .unwrap();
    drop(c);
    let first = crate::scan_control::dispatch::apply_task(
        &pool,
        a,
        &format!("generation-token-{a}"),
        "pepper",
    )
    .await
    .unwrap();
    assert_eq!(first.task_id.to_string(), manual_id);
    let c = pool.get().await.unwrap();
    c.execute("UPDATE scan_task_execution SET execution_status='succeeded',lease_expires_at=NULL WHERE task_id=$1", &[&manual]).await.unwrap();
    c.execute(
        "UPDATE scan_task SET task_status='succeeded' WHERE id=$1",
        &[&manual],
    )
    .await
    .unwrap();
    drop(c);
    let assigned = crate::scan_control::dispatch::apply_task(
        &pool,
        a,
        &format!("generation-token-{a}"),
        "pepper",
    )
    .await
    .unwrap();
    assert_eq!(assigned.task_target.len(), 1);
    let binding = service::binding(&pool, &user, a).await.unwrap();
    // Pause preserves eligibility and the task generation epoch.
    service::bind(
        &pool,
        &user,
        a,
        service::BindingInput {
            mode: "custom".into(),
            policy_id: Some(id),
            policy_revision: Some(1),
            paused: true,
            accept_global: false,
            expected_revision: binding["binding"]["revision"].as_i64().unwrap(),
        },
        &context,
    )
    .await
    .unwrap();
    let mut updated_document = document.clone();
    updated_document.repeat_after_seconds = 30;
    service::save(
        &pool,
        &user,
        Some(id),
        service::PolicyInput {
            name: "inventory".into(),
            document: updated_document,
            expected_revision: 1,
            apply_to_bindings: true,
        },
        &context,
    )
    .await
    .unwrap();
    let c = pool.get().await.unwrap();
    assert_eq!(
        c.query_one(
            "SELECT COUNT(*) FROM scan_task_execution WHERE execution_status='pending'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        0
    );
    assert_eq!(
        c.query_one(
            "SELECT COUNT(*) FROM scan_task_execution WHERE execution_status='running'",
            &[]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    let mut nonadmin = user.clone();
    nonadmin.role = 2;
    assert!(service::list(&pool, &nonadmin).await.is_err());
    // Current authorization is rechecked even for a running, pinned task.
    let mut revoked = g.clone();
    revoked.authorized_cidrs.clear();
    c.execute(
        "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
        &[&serde_json::to_value(&revoked).unwrap()],
    )
    .await
    .unwrap();
    assert!(
        !c.query_one(
            "SELECT generation_scan_task_enabled(t,$2) FROM scan_task t WHERE id=$1",
            &[&task, &a.to_string()]
        )
        .await
        .unwrap()
        .get::<_, bool>(0)
    );
    c.execute(
        "UPDATE runtime_configuration SET document=$1 WHERE namespace='automatic_target'",
        &[&serde_json::to_value(&g).unwrap()],
    )
    .await
    .unwrap();
    // A later policy revision must not change completion accounting for v1.
    let now = crate::clock::get_unix_epoch_ms();
    c.execute("UPDATE scan_task_execution SET execution_status='succeeded',task_end_time=$2 WHERE task_id=$1", &[&task,&now]).await.unwrap();
    c.execute(
        "UPDATE scan_task SET task_status='succeeded',task_end_time=$2 WHERE id=$1",
        &[&task, &now],
    )
    .await
    .unwrap();
    drop(c);
    let mut c = pool.get().await.unwrap();
    let tx = c.transaction().await.unwrap();
    worker::record_result(&tx, task).await.unwrap();
    worker::record_result(&tx, task).await.unwrap();
    assert_eq!(
        tx.query_one(
            "SELECT next_refresh_at-last_success_at FROM task_generation_history WHERE owner_id=$1",
            &[&owner]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        604_800_000
    );
    assert_eq!(
        tx.query_one("SELECT COUNT(*) FROM task_generation_outcome", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    tx.execute("DELETE FROM scan_task WHERE id=$1", &[&task])
        .await
        .unwrap();
    tx.commit().await.unwrap();
    drop(c);
    // Cancelling superseded work and changing policy revisions cannot reset budgets.
    worker::tick(&pool, &maxmind, &g, &mut cache).await.unwrap();
    let c = pool.get().await.unwrap();
    assert_eq!(c.query_one("SELECT status FROM task_generation_state WHERE scanner_id=$1 AND address_family='ipv4'", &[&b.to_string()]).await.unwrap().get::<_,String>(0),"budget_exhausted");
    assert_eq!(
        c.query_one("SELECT COUNT(*) FROM task_generation_history", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    drop(c);
    let mut unlimited_document = document.clone();
    unlimited_document.daily_task_limit = 0;
    unlimited_document.daily_address_limit = 0;
    service::save(
        &pool,
        &user,
        Some(id),
        service::PolicyInput {
            name: "unlimited inventory".into(),
            document: unlimited_document,
            expected_revision: 2,
            apply_to_bindings: true,
        },
        &context,
    )
    .await
    .unwrap();
    worker::tick(&pool, &maxmind, &g, &mut cache).await.unwrap();
    let c = pool.get().await.unwrap();
    assert!(
        c.query_one(
            "SELECT SUM(generated)::BIGINT FROM task_generation_run WHERE scanner_id=$1",
            &[&b.to_string()]
        )
        .await
        .unwrap()
        .get::<_, i64>(0)
            > 2,
        "zero budgets must allow generation beyond the previous daily cap"
    );
    c.batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
}

#[test]
fn policies_support_manual_ip_profiles_and_reject_domain_and_retired_profiles() {
    for profile in [
        "port_only",
        "service_inventory",
        "vulnerability_scan",
        "udp_inventory",
    ] {
        let mut policy = Policy {
            cidrs: vec!["192.0.2.0/24".into()],
            scan_profile: profile.into(),
            ..Default::default()
        };
        policy.validate().unwrap();
        assert_eq!(
            policy.plan().unwrap(),
            crate::scan_control::creation::build_service_scan_plan(profile, &[]).unwrap()
        );
    }
    for profile in ["dns_records", "legacy", "udp_passive", "unknown"] {
        let mut policy = Policy {
            cidrs: vec!["192.0.2.0/24".into()],
            scan_profile: profile.into(),
            ..Default::default()
        };
        assert!(policy.validate().is_err());
    }
    let mut policy = Policy {
        cidrs: vec!["224.0.0.0/24".into()],
        scan_profile: "udp_inventory".into(),
        ..Default::default()
    };
    assert!(policy.validate().is_err());
}
