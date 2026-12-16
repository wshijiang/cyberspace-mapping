//! 导出数据集「域名资产」：从 Elasticsearch 域名资产索引按范围可见性与查询语法后台导出 CSV。
//!
//! 与端点导出共用任务台账、租约、存储与下载；差异只在字段目录与读取方式
//! （域名资产索引按 `domain, scope_id` 做 search_after 分页，不需要 PIT）。

use std::collections::BTreeMap;
use std::path::Path;

use deadpool_postgres::Pool;
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio::time::Instant;
use uuid::Uuid;

use crate::elasticsearch::ElasticsearchService;

use super::DataExportConfig;
use super::csv::CsvWriter;
use super::fields::FormatCtx;
use super::task::{self, Result, Task};
use super::worker::CsvResult;

pub const DATASET: &str = "domain_assets";

pub(crate) struct DomainField {
    pub key: &'static str,
    pub label: &'static str,
    pub extract: fn(&Value, &FormatCtx) -> String,
}

fn text(value: &Value, key: &str) -> String {
    match &value[key] {
        Value::String(text) => text.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn list(value: &Value, key: &str) -> String {
    value[key]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(";")
        })
        .unwrap_or_default()
}

fn time(value: &Value, key: &str, ctx: &FormatCtx) -> String {
    ctx.time(
        value[key]
            .as_str()
            .and_then(|text| chrono::DateTime::parse_from_rfc3339(text).ok())
            .map(|time| time.timestamp_millis()),
    )
}

/// 目录顺序即默认列顺序。
pub(crate) static CATALOG: &[DomainField] = &[
    DomainField {
        key: "domain",
        label: "域名",
        extract: |v, _| text(v, "domain"),
    },
    DomainField {
        key: "scope_name",
        label: "发现范围",
        extract: |v, _| text(v, "scope_name"),
    },
    DomainField {
        key: "status",
        label: "状态",
        extract: |v, _| text(v, "status"),
    },
    DomainField {
        key: "sources",
        label: "来源",
        extract: |v, _| list(v, "sources"),
    },
    DomainField {
        key: "confidence",
        label: "置信度",
        extract: |v, _| text(v, "confidence"),
    },
    DomainField {
        key: "depth",
        label: "深度",
        extract: |v, _| text(v, "depth"),
    },
    DomainField {
        key: "suffix",
        label: "根域",
        extract: |v, _| text(v, "suffix"),
    },
    DomainField {
        key: "addresses",
        label: "解析地址",
        extract: |v, _| list(v, "addresses"),
    },
    DomainField {
        key: "cname",
        label: "CNAME",
        extract: |v, _| text(v, "cname"),
    },
    DomainField {
        key: "in_authorized_network",
        label: "授权网段内",
        extract: |v, _| match v["in_authorized_network"].as_bool() {
            Some(true) => "是".into(),
            Some(false) => "否".into(),
            None => String::new(),
        },
    },
    DomainField {
        key: "first_seen_at",
        label: "首次发现",
        extract: |v, c| time(v, "first_seen_at", c),
    },
    DomainField {
        key: "last_seen_at",
        label: "最近发现",
        extract: |v, c| time(v, "last_seen_at", c),
    },
    DomainField {
        key: "last_resolved_at",
        label: "最近解析",
        extract: |v, c| time(v, "last_resolved_at", c),
    },
];

pub fn default_keys() -> Vec<String> {
    CATALOG.iter().map(|field| field.key.to_owned()).collect()
}

pub(crate) fn resolve_keys(
    keys: &[String],
) -> std::result::Result<Vec<&'static DomainField>, String> {
    if keys.is_empty() {
        return Err("至少选择一个导出字段".into());
    }
    let mut resolved: Vec<&'static DomainField> = Vec::new();
    for key in keys {
        let field = CATALOG
            .iter()
            .find(|field| field.key == key)
            .ok_or_else(|| format!("未知的导出字段：{key}"))?;
        if resolved.iter().any(|f| f.key == field.key) {
            return Err(format!("导出字段重复：{key}"));
        }
        resolved.push(field);
    }
    Ok(resolved)
}

pub(crate) fn catalog_json() -> Value {
    Value::Array(
        CATALOG
            .iter()
            .map(|field| json!({"key": field.key, "label": field.label, "group": "域名资产"}))
            .collect(),
    )
}

/// 范围名称快照：导出文件里的「发现范围」列。
async fn scope_names(pool: &Pool, ids: &[Uuid]) -> Result<BTreeMap<String, String>> {
    let rows = pool
        .get()
        .await?
        .query(
            "SELECT id, name FROM domain_scope WHERE id = ANY($1)",
            &[&ids],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|row| {
            (
                row.get::<_, Uuid>("id").to_string(),
                row.get::<_, String>("name"),
            )
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_export(
    pool: &Pool,
    config: &DataExportConfig,
    task: &Task,
    attempt: Uuid,
    elasticsearch: &ElasticsearchService,
    fields: &[&DomainField],
    ctx: &FormatCtx,
    path: &Path,
    batch_size: u32,
    cancel: &watch::Receiver<bool>,
) -> Result<Option<CsvResult>> {
    // The task filter is `{"bool":{"filter":[{"terms":{"scope_id":[…]}}, query]}}`.
    let ids: Vec<Uuid> = task
        .filter
        .pointer("/bool/filter/0/terms/scope_id")
        .and_then(Value::as_array)
        .map(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .filter_map(|id| id.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    let names = scope_names(pool, &ids).await?;
    let mut writer =
        CsvWriter::create_with_labels(path, fields.iter().map(|field| field.label)).await?;
    let mut exported: i64 = 0;
    let mut total: Option<i64> = None;
    let mut query_ms = 0;
    let mut after: Option<Value> = None;
    let mut batch = super::worker::ReadBatch::new(batch_size);
    loop {
        if *cancel.borrow() {
            return Ok(None);
        }
        let size = batch.next_size();
        let mut body = json!({
            "size": size, "track_total_hits": total.is_none(),
            "query": task.filter.clone(),
            "sort": [{"domain": "asc"}, {"scope_id": "asc"}],
            "_source": {"excludes": ["domain_reversed", "labels", "tenant_id"]}
        });
        if let Some(after) = after.take() {
            body["search_after"] = after;
        }
        let started = Instant::now();
        let result = elasticsearch.domain_asset_search(&body).await?;
        query_ms += started.elapsed().as_millis() as u64;
        if total.is_none() {
            let matched = result
                .pointer("/hits/total/value")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if matched > config.max_rows as i64 {
                return Err(format!(
                    "匹配 {matched} 条，超过单任务导出上限 {} 条，请缩小查询范围",
                    config.max_rows
                )
                .into());
            }
            total = Some(matched);
        }
        let hits = result
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for hit in &hits {
            let mut source = hit["_source"].clone();
            if let Some(name) = source["scope_id"].as_str().and_then(|id| names.get(id)) {
                source["scope_name"] = json!(name);
            }
            let cells: Vec<String> = fields
                .iter()
                .map(|field| (field.extract)(&source, ctx))
                .collect();
            writer.write_cells(&cells).await?;
            exported += 1;
        }
        after = hits.last().and_then(|hit| hit.get("sort").cloned());
        let finished =
            hits.len() < size as usize || after.is_none() || exported >= config.max_rows as i64;
        if batch.advance(hits.len(), finished) {
            task::checkpoint(pool, task.id, attempt, exported, total).await?;
        }
        if finished {
            break;
        }
    }
    if *cancel.borrow() {
        return Ok(None);
    }
    let (size, sha256) = writer.finish().await?;
    Ok(Some(CsvResult {
        size,
        sha256,
        rows: exported,
        total,
        query_ms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_unique_and_resolves_in_order() {
        let mut keys: Vec<&str> = CATALOG.iter().map(|f| f.key).collect();
        keys.sort_unstable();
        let before = keys.len();
        keys.dedup();
        assert_eq!(before, keys.len());
        assert_eq!(default_keys().len(), CATALOG.len());
        assert!(resolve_keys(&[]).is_err());
        assert!(resolve_keys(&["ip".into()]).is_err());
        assert!(resolve_keys(&["domain".into(), "domain".into()]).is_err());
        let resolved = resolve_keys(&["status".into(), "domain".into()]).unwrap();
        assert_eq!((resolved[0].key, resolved[1].key), ("status", "domain"));
    }

    #[test]
    fn extractors_flatten_lists_booleans_and_times() {
        let ctx = FormatCtx::new("Asia/Shanghai");
        let value = json!({
            "domain": "www.example.com", "sources": ["ct_crtsh", "seed"], "confidence": 70,
            "in_authorized_network": true, "addresses": ["203.0.113.5", "2001:db8::1"],
            "first_seen_at": "2026-11-17T00:00:00Z", "scope_name": "主站", "cname": "edge.example.net"
        });
        let cell = |key: &str| {
            let field = CATALOG.iter().find(|f| f.key == key).unwrap();
            (field.extract)(&value, &ctx)
        };
        assert_eq!(cell("domain"), "www.example.com");
        assert_eq!(cell("sources"), "ct_crtsh;seed");
        assert_eq!(cell("confidence"), "70");
        assert_eq!(cell("in_authorized_network"), "是");
        assert_eq!(cell("addresses"), "203.0.113.5;2001:db8::1");
        assert_eq!(cell("first_seen_at"), "2026-11-17 08:00:00");
        assert_eq!(cell("last_resolved_at"), "");
        assert_eq!(cell("cname"), "edge.example.net");
        assert_eq!(cell("scope_name"), "主站");
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_DATABASE_URL and STORAGE_TEST_CONFIG_PATH (isolated schema + ES indices)"]
    async fn live_export_is_limited_to_visible_scopes_and_the_query() {
        use crate::domain_scope::{AssetUpsert, Viewer, export_filter};
        let mut connection: tokio_postgres::Config = std::env::var("STORAGE_TEST_DATABASE_URL")
            .unwrap()
            .parse()
            .unwrap();
        let (admin, task_handle) = connection.connect(tokio_postgres::NoTls).await.unwrap();
        tokio::spawn(async move { task_handle.await.unwrap() });
        let schema = format!("domain_export_{}", Uuid::new_v4().simple());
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
        let outcome = tokio::spawn(async move {
            let (pool, es) = (pool_task, es_task);
            crate::db::init_database_table(&pool, init).await.unwrap();
            let client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "INSERT INTO users(id,username,password,role) VALUES (42,'owner','unused',2),(43,'other','unused',2)",
                )
                .await
                .unwrap();
            let config = serde_json::to_value(
                crate::domain_scope::ScopeConfig {
                    domains: ["example.com".into()].into(),
                    ..Default::default()
                }
                .normalize()
                .unwrap(),
            )
            .unwrap();
            let (mine, theirs) = (Uuid::now_v7(), Uuid::now_v7());
            for (id, owner, name) in [(mine, 42, "我的范围"), (theirs, 43, "别人的范围")] {
                client
                    .execute(
                        "INSERT INTO domain_scope (id,name,owner_id,config) VALUES ($1,$2,$3,$4)",
                        &[&id, &name, &owner, &config],
                    )
                    .await
                    .unwrap();
                let assets: Vec<AssetUpsert> = ["www.example.com", "=evil.example.com"]
                    .iter()
                    .map(|domain| AssetUpsert {
                        domain: (*domain).into(),
                        suffix: "example.com".into(),
                        source: "seed".into(),
                        depth: 0,
                        excluded: false,
                    })
                    .collect();
                es.upsert_domain_assets(id, owner, &assets).await.unwrap();
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            let viewer = |user_id: i32, admin: bool| Viewer {
                user_id,
                admin,
                search_all: false,
                read_all_assets: false,
                can_manage: true,
            };
            assert!(
                export_filter(&pool, &viewer(99, false), "").await.unwrap().is_none(),
                "a user without visible scopes exports nothing"
            );
            assert!(export_filter(&pool, &viewer(42, false), "status =").await.is_err());
            let filter = export_filter(&pool, &viewer(42, false), "domain = www.example.com")
                .await
                .unwrap()
                .unwrap();
            let admin_filter = export_filter(&pool, &viewer(1, true), "").await.unwrap().unwrap();
            assert_eq!(admin_filter["bool"]["filter"][0]["terms"]["scope_id"].as_array().unwrap().len(), 2);

            let directory = std::env::temp_dir().join(format!("nm-domain-export-{}", Uuid::new_v4()));
            tokio::fs::create_dir_all(&directory).await.unwrap();
            let export = |filter: Value| {
                let (pool, es, directory) = (pool.clone(), es.clone(), directory.clone());
                async move {
                    let id = Uuid::now_v7();
                    let keys = default_keys();
                    let new_task = task::NewTask {
                        id,
                        created_by: 42,
                        scope_type: "user",
                        scope_id: 42,
                        dataset: DATASET,
                        query: "",
                        filter,
                        scope: "all",
                        page_offset: None,
                        page_limit: None,
                        sort_field: "last_seen",
                        sort_order: "desc",
                        fields: json!(keys),
                        matched_total: None,
                        storage_plan: crate::data_export::settings::Plan {
                            revision: 0,
                            local: true,
                            s3: None,
                            batch_size: 1,
                            upload_concurrency: 1,
                        },
                    };
                    let created = task::create_task(&pool, new_task).await.unwrap();
                    let fields = resolve_keys(&keys).unwrap();
                    let path = directory.join(format!("{id}.csv"));
                    let (_cancel_tx, cancel) = watch::channel(false);
                    let result = run_export(
                        &pool,
                        &DataExportConfig::default(),
                        &created,
                        Uuid::new_v4(),
                        &es,
                        &fields,
                        &FormatCtx::new("Asia/Shanghai"),
                        &path,
                        1,
                        &cancel,
                    )
                    .await
                    .unwrap()
                    .unwrap();
                    (result, tokio::fs::read_to_string(&path).await.unwrap())
                }
            };
            let (result, csv) = export(filter).await;
            assert_eq!(result.rows, 1, "only the viewer's scope and the query match");
            assert!(csv.starts_with("\u{feff}\"域名\",\"发现范围\""));
            assert!(csv.contains("\"www.example.com\",\"我的范围\",\"candidate\""));
            assert!(!csv.contains("别人的范围"));
            // Paging with batch size 1 keeps every row, and formulas are neutralized.
            let (result, csv) = export(admin_filter).await;
            assert_eq!(result.rows, 4);
            assert_eq!(csv.matches("\"'=evil.example.com\"").count(), 2);
            let _ = tokio::fs::remove_dir_all(&directory).await;
        })
        .await;
        es.drop_test_domain_asset_index().await;
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        outcome.unwrap();
    }
}
