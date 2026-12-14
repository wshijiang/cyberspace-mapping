//! `domain.change` notifications: one summary per scope and window of new
//! domains and of domains that stopped resolving (plan P3).
use crate::elasticsearch::ElasticsearchService;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use deadpool_postgres::Pool;
use serde_json::{Value, json};
use uuid::Uuid;

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Minimum spacing between two notifications of one scope.
const WINDOW_MINUTES: i64 = 60;
/// A scope's first discovery would announce every seed-derived name; the
/// watermark only advances during this warm-up.
const WARMUP_HOURS: i64 = 24;
/// Documents become searchable about a second after indexing.
const SETTLE_SECONDS: i64 = 60;
const SAMPLE: usize = 20;
const SCOPES_PER_TICK: i64 = 10;

pub(crate) const NEW_LABEL: &str = "新增域名";
pub(crate) const GONE_LABEL: &str = "域名失联";

pub(crate) async fn run(pool: &Pool, es: &ElasticsearchService) -> Result<(), Error> {
    run_at(pool, es, Utc::now()).await
}

async fn run_at(pool: &Pool, es: &ElasticsearchService, now: DateTime<Utc>) -> Result<(), Error> {
    let due = pool
        .get()
        .await?
        .query(
            "SELECT id, name, owner_id, created_at, change_notified_at FROM domain_scope
             WHERE enabled AND deleted_at IS NULL AND purged_at IS NULL
               AND change_notified_at <= NOW() - make_interval(mins => $1::int)
             ORDER BY change_notified_at LIMIT $2",
            &[&(WINDOW_MINUTES as i32), &SCOPES_PER_TICK],
        )
        .await?;
    let until = now - ChronoDuration::seconds(SETTLE_SECONDS);
    for row in due {
        let id: Uuid = row.get("id");
        let name: String = row.get("name");
        let owner: i32 = row.get("owner_id");
        let created: DateTime<Utc> = row.get("created_at");
        let since: DateTime<Utc> = row.get("change_notified_at");
        if until <= since {
            continue;
        }
        let mut changes = Default::default();
        if now - created > ChronoDuration::hours(WARMUP_HOURS) {
            match es.domain_changes(id, since, until, SAMPLE).await {
                Ok(found) => changes = found,
                Err(error) => {
                    tracing::warn!(event = "DomainChangeQueryFailed", scope = %id, %error);
                    continue;
                }
            }
        }
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let advanced = tx
            .execute(
                "UPDATE domain_scope SET change_notified_at=$2 WHERE id=$1 AND change_notified_at=$3",
                &[&id, &until, &since],
            )
            .await?;
        if advanced == 1 && (changes.0.0 > 0 || changes.1.0 > 0) {
            let (new, gone) = (&changes.0, &changes.1);
            let event = event(id, &name, owner, until, new, gone);
            crate::notification::enqueue_with_context(
                &tx,
                "domain.change",
                "info",
                &event.dedup,
                &event.title,
                &event.body,
                None,
                event.context,
            )
            .await?;
        }
        tx.commit().await?;
    }
    Ok(())
}

pub(crate) struct Event {
    pub dedup: String,
    pub title: String,
    pub body: String,
    pub context: Value,
}

/// Builds the event for one window; `new` / `gone` are `(total, sample)`.
pub(crate) fn event(
    scope: Uuid,
    name: &str,
    owner: i32,
    until: DateTime<Utc>,
    new: &(u64, Vec<String>),
    gone: &(u64, Vec<String>),
) -> Event {
    let mut parts = Vec::new();
    if new.0 > 0 {
        parts.push(format!("新增 {} 个域名", new.0));
    }
    if gone.0 > 0 {
        parts.push(format!("{} 个域名失联", gone.0));
    }
    let title = format!("域名发现：{name} {}", parts.join("，"));
    let rows: Vec<Value> = new
        .1
        .iter()
        .map(|domain| (NEW_LABEL, "domain_new", domain))
        .chain(
            gone.1
                .iter()
                .map(|domain| (GONE_LABEL, "domain_gone", domain)),
        )
        .take(SAMPLE)
        .map(|(label, kind, domain)| {
            json!({"kind": kind, "kind_label": label, "severity": "info",
                   "target": domain, "port": null, "detail": {}})
        })
        .collect();
    let mut body = format!("范围：{name}\n{}", parts.join("\n"));
    for row in &rows {
        body.push_str(&format!(
            "\n{} {}",
            row["kind_label"].as_str().unwrap_or_default(),
            row["target"].as_str().unwrap_or_default()
        ));
    }
    let shown = rows.len() as u64;
    if new.0 + gone.0 > shown {
        body.push_str(&format!("\n……另有 {} 个未列出", new.0 + gone.0 - shown));
    }
    let label = match (new.0 > 0, gone.0 > 0) {
        (true, true) => "新增与失联域名",
        (true, false) => NEW_LABEL,
        _ => GONE_LABEL,
    };
    let detail_path = format!("/domain-discovery/scopes/{scope}?tab=changes");
    let context = json!({
        "scope_id": scope.to_string(), "scope_name": name, "recipient_ids": [owner],
        "new_count": new.0, "gone_count": gone.0,
        "mail_template": crate::mail_template::MONITOR_ALERT_TEMPLATE_KEY,
        "mail_context": {
            "system_name": "Cyberspace Mapping", "rule_name": name, "event_label": label,
            "severity": "info", "change_count": new.0 + gone.0, "changes": rows,
            "occurred_at": crate::system_time::format_now(), "detail_path": detail_path,
        },
    });
    Event {
        dedup: format!("domain-scope:{scope}:{}", until.timestamp_millis()),
        title,
        body,
        context,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn event_summarizes_counts_samples_and_overflow() {
        let scope = Uuid::nil();
        let new = (45, (0..20).map(|n| format!("n{n}.example.com")).collect());
        let gone = (1, vec!["old.example.com".to_owned()]);
        let event = event(scope, "主站", 7, Utc::now(), &new, &gone);
        assert_eq!(event.title, "域名发现：主站 新增 45 个域名，1 个域名失联");
        assert!(event.body.contains("新增域名 n0.example.com"));
        assert!(
            !event.body.contains("old.example.com"),
            "sample is capped at 20 rows"
        );
        assert!(event.body.ends_with("……另有 26 个未列出"));
        assert_eq!(event.context["recipient_ids"], json!([7]));
        assert_eq!(event.context["mail_context"]["change_count"], 46);
        assert_eq!(
            event.context["mail_context"]["event_label"],
            "新增与失联域名"
        );
    }

    #[test]
    fn only_gone_domains_use_the_gone_label() {
        let event = event(
            Uuid::nil(),
            "s",
            1,
            Utc::now(),
            &(0, vec![]),
            &(2, vec!["a.b.c".into(), "d.b.c".into()]),
        );
        assert_eq!(event.context["mail_context"]["event_label"], GONE_LABEL);
        assert!(!event.body.contains("未列出"));
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_DATABASE_URL and STORAGE_TEST_CONFIG_PATH (isolated schema + ES indices)"]
    async fn live_notifications_follow_windows_warmup_and_dedup() {
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task.await.unwrap() });
        let schema = format!("domain_notify_{}", Uuid::new_v4().simple());
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        connection.options(format!("-c search_path={schema}"));
        let pool = Pool::builder(deadpool_postgres::Manager::new(
            connection,
            tokio_postgres::NoTls,
        ))
        .max_size(3)
        .build()
        .unwrap();
        let mut es_config =
            crate::config::Config::from_file(std::env::var("STORAGE_TEST_CONFIG_PATH").unwrap())
                .elasticsearch;
        es_config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let es = ElasticsearchService::new(es_config).unwrap();
        let init = concat!(env!("CARGO_MANIFEST_DIR"), "/source/database/init.sql");
        let (pool_task, es_task) = (pool.clone(), es.clone());
        let result = async move {
            let (pool, es) = (pool_task, es_task);
            crate::db::init_database_table(&pool, init).await.unwrap();
            let client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'owner','unused',2)",
                )
                .await
                .unwrap();
            let config = serde_json::to_value(
                crate::domain_scope::config::ScopeConfig {
                    domains: ["example.com".into()].into(),
                    ..Default::default()
                }
                .normalize()
                .unwrap(),
            )
            .unwrap();
            let (mature, young) = (Uuid::now_v7(), Uuid::now_v7());
            for (id, age_days) in [(mature, 3_i32), (young, 0)] {
                client
                    .execute(
                        "INSERT INTO domain_scope (id,name,owner_id,config,created_at,change_notified_at)
                         VALUES ($1,'范围',42,$2, NOW() - make_interval(days => $3), NOW() - INTERVAL '2 hours')",
                        &[&id, &config, &age_days],
                    )
                    .await
                    .unwrap();
                let assets = vec![crate::domain_scope::AssetUpsert {
                    domain: "new.example.com".into(),
                    suffix: "example.com".into(),
                    source: "seed".into(),
                    depth: 0,
                    excluded: false,
                }];
                es.upsert_domain_assets(id, 42, &assets).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            let later = Utc::now() + ChronoDuration::minutes(5);
            run_at(&pool, &es, later).await.unwrap();
            let events = client
                .query(
                    "SELECT event_type, severity, title, context FROM notification_event",
                    &[],
                )
                .await
                .unwrap();
            assert_eq!(events.len(), 1, "the young scope is only baselined");
            let context: Value = events[0].get("context");
            assert_eq!(events[0].get::<_, String>("event_type"), "domain.change");
            assert_eq!(context["scope_id"], mature.to_string());
            assert_eq!(context["new_count"], 1);
            assert!(
                events[0]
                    .get::<_, String>("title")
                    .contains("新增 1 个域名")
            );
            let advanced: i64 = client
                .query_one(
                    "SELECT COUNT(*) FROM domain_scope WHERE change_notified_at > NOW() - INTERVAL '1 hour'",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(
                advanced, 2,
                "both watermarks moved to the end of the window"
            );
            // Windows are spaced; a rerun finds nothing due and never repeats the event.
            run_at(&pool, &es, later).await.unwrap();
            let count: i64 = client
                .query_one("SELECT COUNT(*) FROM notification_event", &[])
                .await
                .unwrap()
                .get(0);
            assert_eq!(count, 1);
        };
        let outcome = tokio::spawn(result).await;
        es.drop_test_domain_asset_index().await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}
