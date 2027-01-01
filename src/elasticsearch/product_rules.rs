//! Bounded projection replay: independent worker, PIT pages, batched evidence and fenced jobs.
use super::*;
use crate::service_products::RuleSet;
use std::collections::HashMap;

const SLICES: u32 = 32;
const EVIDENCE_BATCH: usize = 64;
const MAX_BACKFILL_ATTEMPTS: i32 = 5;
const RAW_FIELDS: &[&str] = &[
    "data",
    "kind",
    "observed_at",
    "user_id",
    "ip_address",
    "port",
    "protocol",
];

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Cursor {
    phase: u8,
    slice: u32,
    pit: Option<String>,
    after: Option<Value>,
    index: Option<String>,
}
struct Job {
    revision: i32,
    token: Uuid,
    run_id: Uuid,
    mode: String,
    page_size: usize,
    delay_ms: u64,
    attempts: i32,
    start_at: Option<DateTime<Utc>>,
    end_at: Option<DateTime<Utc>>,
    cursor: Cursor,
}
#[derive(Default)]
struct Progress {
    processed: i64,
    updated: i64,
    skipped: i64,
}

const UPDATE_PRODUCTS: &str = r#"
    boolean matches = ctx._source.service_observation_ref != null &&
        ctx._source.service_observation_ref.id == params.reference.id &&
        ctx._source.service_observed_at_ms == params.observed_at;
    boolean legacy = params.allow_legacy &&
        (ctx._source.service_observation_ref == null || ctx._source.service_observation_ref.observed_at != ctx._source.service_observed_at_ms) &&
        ctx._source.user_id == params.user_id && ctx._source.service_observed_at_ms == params.observed_at &&
        ctx._source.service == params.service && ctx._source.banner == params.banner;
    if (params.stamp != null && ctx._source.product_rules_stamp == params.stamp) { ctx.op='noop'; return; }
    def old = ctx._source.product_identification;
    boolean newer = old == null || old.ruleset_revision == null ||
        (old.evaluator_revision == null || old.evaluator_revision <= params.identification.evaluator_revision) &&
        old.ruleset_revision <= params.identification.ruleset_revision;
    if (!(matches || legacy) || !newer) { ctx.op = 'noop'; return; }
    def products = new ArrayList();
    for (def product : params.products) { if (product.category != 'mining_software') products.add(product); }
    if (ctx._source.products != null) {
        for (def product : ctx._source.products) { if (product.category == 'mining_software') products.add(product); }
    }
    def identification = new HashMap(params.identification);
    if (old != null && old.xmrig_attempt != null) identification.xmrig_attempt = old.xmrig_attempt;
    boolean suspected = false;
    for (def product : products) { if (product.assessment == 'suspected') suspected = true; }
    if (!products.isEmpty()) identification.status = suspected ? 'suspected' : 'identified';
    ctx._source.products = products;
    ctx._source.product_identification = identification;
    ctx._source.product_rules_stamp = params.stamp;
    ctx._source.jarm = identification.jarm == null ? null : identification.jarm.fingerprint;
    ctx._source.ja3s = identification.ja3s;
"#;

fn build_product_backfill_query(job: &Job, stamp: &str) -> Value {
    let mut filter = vec![json!({"exists": {"field": "service_observed_at_ms"}})];
    if job.start_at.is_some() || job.end_at.is_some() {
        let mut bounds = serde_json::Map::new();
        if let Some(start) = job.start_at {
            bounds.insert("gte".into(), json!(start.timestamp_millis()));
        }
        if let Some(end) = job.end_at {
            bounds.insert("lt".into(), json!(end.timestamp_millis()));
        }
        filter.push(json!({"range": {"service_observed_at_ms": Value::Object(bounds)}}));
    }
    let mut query = json!({
        "size": job.page_size,
        "track_total_hits": false,
        "pit": {"id": job.cursor.pit, "keep_alive": "5m"},
        "slice": {"field": "service_observed_at_ms", "id": job.cursor.slice, "max": SLICES},
        "sort": ["_shard_doc"],
        "_source": ["service_observation_ref", "service_observed_at_ms", "user_id", "ip", "port", "protocol", "service", "banner"],
        "query": {
            "bool": {
                "filter": filter,
                "must_not": [{"term": {"product_rules_stamp": stamp}}]
            }
        }
    });
    if let Some(after) = &job.cursor.after {
        query["search_after"] = after.clone();
    }
    query
}

pub(crate) async fn run(service: ElasticsearchService, pool: Pool) {
    loop {
        let delay = if service.can_read() {
            match service.process_product_rule_backfill(&pool).await {
                Ok(Some(ms)) => ms,
                Ok(None) => 2000,
                Err(error) => {
                    warn!(event="ProductRuleBackfillFailed",%error);
                    2000
                }
            }
        } else {
            2000
        };
        sleep(Duration::from_millis(delay)).await;
    }
}

impl ElasticsearchService {
    async fn claim_product_job(&self, pool: &Pool) -> Result<Option<Job>, String> {
        let token = Uuid::new_v4();
        let row=pool.get().await.map_err(|e|e.to_string())?.query_opt(
            "UPDATE product_rule_backfill SET status='running',claim_token=$1,lease_expires_at=clock_timestamp()+INTERVAL '120 seconds' \
             WHERE revision=(SELECT active_revision FROM product_rule_library WHERE singleton) AND status IN ('queued','running') \
             AND (lease_expires_at IS NULL OR lease_expires_at<clock_timestamp()) RETURNING *",&[&token]).await.map_err(|e|e.to_string())?;
        row.map(|r| {
            Ok(Job {
                revision: r.get("revision"),
                token,
                run_id: r.get("run_id"),
                mode: r.get("mode"),
                page_size: r.get::<_, i32>("page_size") as usize,
                delay_ms: r.get::<_, i32>("delay_ms") as u64,
                attempts: r.get("attempts"),
                start_at: r.get("start_at"),
                end_at: r.get("end_at"),
                cursor: r
                    .get::<_, Option<Value>>("cursor")
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| format!("invalid replay checkpoint: {e}"))?
                    .unwrap_or_default(),
            })
        })
        .transpose()
    }
    async fn process_product_rule_backfill(&self, pool: &Pool) -> Result<Option<u64>, String> {
        let Some(mut job) = self.claim_product_job(pool).await? else {
            return Ok(None);
        };
        let snapshot = crate::service_products::rules_snapshot();
        if snapshot.stamp.revision != job.revision as u32 {
            self.release_product_job(pool, &job, None).await?;
            return Ok(Some(2000));
        }
        let (revision, run_id, token) = (job.revision, job.run_id, job.token);
        let outcome = {
            let work = self.refresh_product_page(&mut job, &snapshot);
            tokio::pin!(work);
            let mut heartbeat = interval(Duration::from_secs(20));
            heartbeat.tick().await;
            loop {
                tokio::select! {
                    result=&mut work=>break result,
                    _=heartbeat.tick()=>{
                        let count=pool.get().await.map_err(|e|e.to_string())?.execute("UPDATE product_rule_backfill SET lease_expires_at=clock_timestamp()+INTERVAL '120 seconds' WHERE revision=$1 AND run_id=$2 AND claim_token=$3 AND status='running' AND lease_expires_at>clock_timestamp()",&[&revision,&run_id,&token]).await.map_err(|e|e.to_string())?;
                        if count!=1 {return Ok(Some(2000));}
                    }
                }
            }
        };
        match outcome {
            Ok(progress) => {
                let done = job.cursor.phase >= if job.mode == "all" { 2 } else { 1 };
                let cursor = serde_json::to_value(&job.cursor).map_err(|e| e.to_string())?;
                let count=pool.get().await.map_err(|e|e.to_string())?.execute("UPDATE product_rule_backfill SET cursor=$4,processed=processed+$5,skipped=skipped+$6,updated_count=updated_count+$7,completed=$8,completed_at=CASE WHEN $8 THEN clock_timestamp() ELSE completed_at END,status=CASE WHEN $8 THEN 'completed' ELSE 'queued' END,attempts=0,failed_at=NULL,claim_token=NULL,lease_expires_at=CASE WHEN $8 THEN NULL ELSE clock_timestamp()+(delay_ms*INTERVAL '1 millisecond') END,last_error=NULL,updated_at=clock_timestamp() WHERE revision=$1 AND run_id=$2 AND claim_token=$3 AND status='running' AND lease_expires_at>clock_timestamp()",&[&job.revision,&job.run_id,&job.token,&cursor,&progress.processed,&progress.skipped,&progress.updated,&done]).await.map_err(|e|e.to_string())?;
                if count != 1 {
                    return Ok(Some(2000));
                }
            }
            Err(error) => {
                self.release_product_job(pool, &job, Some(&error)).await?;
                return Err(error);
            }
        }
        Ok(Some(job.delay_ms))
    }
    async fn release_product_job(
        &self,
        pool: &Pool,
        job: &Job,
        error: Option<&str>,
    ) -> Result<(), String> {
        let client = pool.get().await.map_err(|e| e.to_string())?;
        let Some(error) = error else {
            client
                .execute(
                    "UPDATE product_rule_backfill SET status='queued',claim_token=NULL,lease_expires_at=NULL,updated_at=clock_timestamp() WHERE revision=$1 AND run_id=$2 AND claim_token=$3 AND status='running'",
                    &[&job.revision, &job.run_id, &job.token],
                )
                .await
                .map_err(|e| e.to_string())?;
            return Ok(());
        };
        let next_attempts = job.attempts.saturating_add(1);
        let terminal = error.contains("投影索引配置已变化");
        let failed = terminal || next_attempts >= MAX_BACKFILL_ATTEMPTS;
        let next_status = if failed { "failed" } else { "queued" };
        let trimmed: String = error.chars().take(1000).collect();
        client
            .execute(
                "UPDATE product_rule_backfill
                 SET status=$4,
                     attempts=$5,
                     failed_at=CASE WHEN $6 THEN clock_timestamp() ELSE NULL END,
                     claim_token=NULL,
                     lease_expires_at=CASE WHEN $6 THEN NULL ELSE clock_timestamp()+INTERVAL '10 seconds' END,
                     last_error=$7,
                     updated_at=clock_timestamp()
                 WHERE revision=$1 AND run_id=$2 AND claim_token=$3 AND status='running'",
                &[
                    &job.revision,
                    &job.run_id,
                    &job.token,
                    &next_status,
                    &next_attempts,
                    &failed,
                    &trimmed,
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    async fn open_product_pit(&self, index: &str) -> Result<String, String> {
        let result = self
            .send_json_request(
                ElasticsearchOperation::ScanQuery,
                Method::POST,
                &format!("/{index}/_pit?keep_alive=5m&allow_partial_search_results=false"),
                |r| r,
            )
            .await?;
        result["id"]
            .as_str()
            .map(str::to_owned)
            .ok_or("Product PIT missing ID".into())
    }
    async fn refresh_product_page(
        &self,
        job: &mut Job,
        snapshot: &RuleSet,
    ) -> Result<Progress, String> {
        let index = if job.cursor.phase == 0 {
            &self.inner.config.current_endpoint_index
        } else {
            &self.inner.config.execution_endpoint_index
        };
        if job
            .cursor
            .index
            .as_ref()
            .is_some_and(|previous| previous != index)
        {
            return Err("投影索引配置已变化，请取消任务后重新开始".into());
        }
        if job.cursor.pit.is_none() {
            job.cursor.pit = Some(self.open_product_pit(index).await?);
            job.cursor.index = Some(index.clone());
            job.cursor.after = None;
        }
        let stamp = snapshot.stamp.key();
        let query = build_product_backfill_query(job, &stamp);
        let result = match self.search_analytics_pit(&query).await {
            Ok(result) => result,
            Err(error)
                if error.contains("search_context_missing_exception")
                    || error.contains("resource_not_found_exception")
                    || error.contains("point in time") && error.contains("404") =>
            {
                // Numeric slicing is stable across PITs. Only the unfinished slice is retried.
                job.cursor.pit = None;
                job.cursor.after = None;
                return Ok(Progress::default());
            }
            Err(error) => return Err(error),
        };
        if let Some(pit) = result["pit_id"].as_str() {
            job.cursor.pit = Some(pit.to_owned());
        }
        let hits = result
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .ok_or("Product projection search missing hits")?;
        let mut progress = Progress {
            processed: hits.len() as i64,
            ..Default::default()
        };
        let mut cache = HashMap::new();
        let batches: Vec<_> = hits
            .chunks(EVIDENCE_BATCH)
            .map(|targets| targets.to_vec())
            .collect();
        let mut batches = stream::iter(batches)
            .map(|targets| async move {
                let observations = self.product_evidence_batch(&targets).await?;
                Ok::<_, String>((targets, observations))
            })
            .buffered(2);
        while let Some(batch) = batches.next().await {
            let (targets, observations) = batch?;
            let mut body = String::new();
            let mut actions = 0;
            for (target, observation) in targets.iter().zip(observations) {
                let Some(observation) = observation else {
                    progress.skipped += 1;
                    continue;
                };
                let source = &target["_source"];
                let raw = &observation["_source"];
                if raw["kind"] != "service"
                    || raw["observed_at"] != source["service_observed_at_ms"]
                    || raw["user_id"] != source["user_id"]
                    || raw["data"]["schema_version"] != 2
                    || !raw["data"]["evidence"].is_array()
                {
                    progress.skipped += 1;
                    continue;
                }
                let at = raw["observed_at"]
                    .as_i64()
                    .ok_or("Product observation missing time")?;
                let id = observation["_id"]
                    .as_str()
                    .ok_or("Product observation missing ID")?;
                let raw_index = observation["_index"]
                    .as_str()
                    .ok_or("Product observation missing index")?;
                let reference = json!({"id":id,"index":raw_index,"observed_at":at});
                let key = format!("{raw_index}/{id}");
                let inferred = cache.entry(key).or_insert_with(|| {
                    crate::service_products::infer_with_rules(
                        raw.get("data"),
                        at,
                        Some(reference.clone()),
                        snapshot,
                    )
                });
                let params = json!({"stamp":stamp,"reference":reference,"observed_at":at,"allow_legacy":true,"user_id":source["user_id"],"service":source["service"],"banner":source["banner"],"products":inferred.products,"identification":inferred.product_identification});
                let entry = format!(
                    "{}\n{}\n",
                    json!({"update":{"_index":target["_index"],"_id":target["_id"],"retry_on_conflict":3}}),
                    json!({"script":{"lang":"painless","source":UPDATE_PRODUCTS,"params":params}})
                );
                let limit = self.inner.config.projection_bulk_max_bytes;
                if entry.len() > limit {
                    progress.skipped += 1;
                    continue;
                }
                if !body.is_empty() && body.len() + entry.len() > limit {
                    progress.updated += self.write_product_bulk(&body, actions).await?;
                    body.clear();
                    actions = 0;
                }
                body.push_str(&entry);
                actions += 1;
            }
            if actions > 0 {
                progress.updated += self.write_product_bulk(&body, actions).await?;
            }
        }
        if let Some(last) = hits.last() {
            let after = last
                .get("sort")
                .cloned()
                .ok_or("Product PIT missing sort")?;
            if job.cursor.after.as_ref() == Some(&after) {
                return Err("Product PIT cursor did not advance".into());
            }
            job.cursor.after = Some(after);
        }
        if hits.len() < job.page_size {
            if let Some(pit) = job.cursor.pit.take() {
                self.close_analytics_pit(&pit).await;
            }
            job.cursor.after = None;
            job.cursor.slice += 1;
            if job.cursor.slice == SLICES {
                job.cursor.phase += 1;
                job.cursor.slice = 0;
                job.cursor.index = None;
            }
        }
        Ok(progress)
    }
    async fn write_product_bulk(&self, body: &str, count: usize) -> Result<i64, String> {
        let response = self
            .send_bulk_with_retry(
                &format!(
                    "/_bulk?wait_for_active_shards={}",
                    self.inner.config.write_wait_for_active_shards
                ),
                body,
                false,
            )
            .await?;
        let items = response["items"]
            .as_array()
            .ok_or("Product bulk missing items")?;
        if items.len() != count {
            return Err("Product bulk item count mismatch".into());
        }
        let mut updated = 0;
        for item in items {
            let status = item
                .pointer("/update/status")
                .and_then(Value::as_u64)
                .ok_or("Product bulk missing status")?;
            if status == 404
                && item.pointer("/update/error/type").and_then(Value::as_str)
                    == Some("document_missing_exception")
            {
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(format!("Product bulk failed: {item}"));
            }
            if item.pointer("/update/result").and_then(Value::as_str) == Some("updated") {
                updated += 1;
            }
        }
        Ok(updated)
    }
    async fn product_evidence_batch(
        &self,
        targets: &[Value],
    ) -> Result<Vec<Option<Value>>, String> {
        let mut result = vec![None; targets.len()];
        let mut known = BTreeMap::<(String, String), Vec<usize>>::new();
        let mut ids = BTreeMap::<String, Vec<usize>>::new();
        let mut legacy = Vec::new();
        for (i, target) in targets.iter().enumerate() {
            let source = &target["_source"];
            let reference = &source["service_observation_ref"];
            if reference["observed_at"] != source["service_observed_at_ms"] {
                legacy.push(i);
                continue;
            }
            if let Some(id) = reference["id"].as_str() {
                if let Some(index) = reference["index"].as_str() {
                    if !index
                        .starts_with(&format!("{}-", self.inner.config.observation_index_prefix))
                        || index.contains([',', '*', '?', '/'])
                    {
                        continue;
                    }
                    known.entry((index.into(), id.into())).or_default().push(i);
                } else {
                    ids.entry(id.into()).or_default().push(i);
                }
            } else {
                legacy.push(i);
            }
        }
        if !known.is_empty() {
            let docs: Vec<_> = known
                .keys()
                .map(|(index, id)| json!({"_index":index,"_id":id,"_source":RAW_FIELDS}))
                .collect();
            let response = self
                .send_json_request(
                    ElasticsearchOperation::ScanQuery,
                    Method::POST,
                    "/_mget",
                    |r| r.json(&json!({"docs":docs})),
                )
                .await?;
            let docs = response["docs"]
                .as_array()
                .ok_or("Product mget missing docs")?;
            if docs.len() != known.len() {
                return Err("Product mget count mismatch".into());
            }
            for ((_, positions), doc) in known.iter().zip(docs) {
                if doc.pointer("/error/type").and_then(Value::as_str)
                    == Some("index_not_found_exception")
                {
                    continue;
                }
                if doc.get("error").is_some() {
                    return Err(format!("Product evidence mget failed: {}", doc["error"]));
                }
                if doc["found"] == true {
                    for i in positions {
                        result[*i] = Some(doc.clone());
                    }
                }
            }
        }
        if !ids.is_empty() {
            let keys: Vec<_> = ids.keys().collect();
            let query = json!({"size":keys.len()*2+1,"track_total_hits":false,"_source":RAW_FIELDS,"query":{"ids":{"values":keys}}});
            let response = self
                .scan_query(ScanQueryIndex::Observations, &query)
                .await?;
            let hits = response
                .pointer("/hits/hits")
                .and_then(Value::as_array)
                .ok_or("Product ID lookup missing hits")?;
            if hits.len() > keys.len() * 2 {
                return Err("Product evidence IDs have too many ambiguous copies".into());
            }
            for (id, positions) in ids {
                let matches: Vec<_> = hits.iter().filter(|h| h["_id"] == id).collect();
                if matches.len() == 1 {
                    for i in positions {
                        result[i] = Some(matches[0].clone());
                    }
                }
            }
        }
        if !legacy.is_empty() {
            let mut body = String::new();
            for i in &legacy {
                let source = &targets[*i]["_source"];
                let transport = source["protocol"]
                    .as_str()
                    .filter(|s| matches!(*s, "tcp" | "udp"))
                    .map(|s| json!({"term":{"protocol":s}}))
                    .unwrap_or_else(
                        || json!({"bool":{"must_not":[{"terms":{"protocol":["tcp","udp"]}}]}}),
                    );
                body.push_str(
                    &json!({"index":format!("{}-*",self.inner.config.observation_index_prefix)})
                        .to_string(),
                );
                body.push('\n');
                body.push_str(&json!({"size":2,"track_total_hits":false,"_source":RAW_FIELDS,"query":{"bool":{"filter":[{"term":{"kind":"service"}},{"term":{"user_id":source["user_id"]}},{"term":{"ip_address":source["ip"]}},{"term":{"port":source["port"]}},{"term":{"observed_at":source["service_observed_at_ms"]}},transport]}}}).to_string());
                body.push('\n');
            }
            let response = self
                .send_json_request(
                    ElasticsearchOperation::ScanQuery,
                    Method::POST,
                    "/_msearch",
                    |r| r.header("Content-Type", "application/x-ndjson").body(body),
                )
                .await?;
            let responses = response["responses"]
                .as_array()
                .ok_or("Product legacy msearch missing responses")?;
            if responses.len() != legacy.len() {
                return Err("Product legacy response count mismatch".into());
            }
            for (i, response) in legacy.into_iter().zip(responses) {
                if response.get("error").is_some() {
                    return Err(format!(
                        "Product legacy lookup failed: {}",
                        response["error"]
                    ));
                }
                validate_scan_search_response(response)?;
                let hits = response
                    .pointer("/hits/hits")
                    .and_then(Value::as_array)
                    .ok_or("Product legacy missing hits")?;
                if hits.len() == 1 {
                    result[i] = Some(hits[0].clone());
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL and real OS_TEST_ELASTICSEARCH_URL"]
    async fn live_worker_checkpoints_and_enforces_delay_across_instances() {
        let (pool, schema) = super::super::storage_tests::isolated_pool_with_size(1).await;
        crate::service_products::management::initialize(&pool, None)
            .await
            .unwrap();
        let mut config = super::super::storage_tests::live_test_elasticsearch_config();
        config.current_endpoint_index = format!("nm-test-job-fence-{}", Uuid::new_v4().simple());
        let service = ElasticsearchService::new(config).unwrap();
        service.open_api_test_ready();
        let index = &service.inner.config.current_endpoint_index;
        service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::PUT,
                &format!("/{index}"),
                |r| r.json(&scan_endpoint_index_definition(0)),
            )
            .await
            .unwrap();
        let revision = crate::service_products::ruleset_stamp().revision as i32;
        assert!(
            service
                .process_product_rule_backfill(&pool)
                .await
                .unwrap()
                .is_none()
        );
        pool.get().await.unwrap().execute("INSERT INTO product_rule_backfill(revision,mode,status,run_id,delay_ms) VALUES($1,'existing','queued',$2,10000)",&[&revision,&Uuid::new_v4()]).await.unwrap();
        assert_eq!(
            service.process_product_rule_backfill(&pool).await.unwrap(),
            Some(10000)
        );
        let row=pool.get().await.unwrap().query_one("SELECT status,cursor,lease_expires_at>clock_timestamp() FROM product_rule_backfill WHERE revision=$1",&[&revision]).await.unwrap();
        assert_eq!(row.get::<_, String>(0), "queued");
        assert_eq!(row.get::<_, Value>(1)["slice"], 1);
        assert!(row.get::<_, bool>(2));
        assert!(
            service
                .process_product_rule_backfill(&pool)
                .await
                .unwrap()
                .is_none(),
            "another instance must respect the global page delay"
        );
        service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{index}"),
                |r| r,
            )
            .await
            .unwrap();
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "requires real ES via OS_TEST_ELASTICSEARCH_URL"]
    async fn live_projection_replay_batches_evidence_resumes_pit_and_separates_history() {
        let count = 4096;
        let prefix = format!("nm-test-rule-modes-{}", Uuid::new_v4().simple());
        let mut config = super::super::storage_tests::live_test_elasticsearch_config();
        config.current_endpoint_index = format!("{prefix}-current");
        config.execution_endpoint_index = format!("{prefix}-execution");
        config.observation_index_prefix = format!("{prefix}-raw");
        let raw_index = format!("{prefix}-raw-2026.12");
        let service = ElasticsearchService::new(config).unwrap();
        service.open_api_test_ready();
        let snapshot = crate::service_products::rules_snapshot();
        let current = &service.inner.config.current_endpoint_index;
        let history = &service.inner.config.execution_endpoint_index;
        let run=async {
            for index in [current,history] {
                service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::PUT,&format!("/{index}"),|r|r.json(&scan_endpoint_index_definition(0))).await?;
            }
            let template=scan_observation_template(&service.inner.config.observation_index_prefix,0);
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::PUT,&format!("/{raw_index}"),|r|r.json(&template["template"])).await?;
            let mut body=String::new();
            for i in 0..count {
                let raw=json!({"kind":"service","user_id":1,"ip_address":"192.0.2.1","port":443,"protocol":"tcp","observed_at":1000+i,"data":{"schema_version":2,"evidence":[{"module":"tls","status":"success","result":{"handshake_log":{"server_certificates":{"certificate":{"parsed":{"fingerprint_sha256":"87f2085c32b6a2cc709b365f55873e207a9caa10bffecf2fd16d3cf9d94d390c"}}}}}}]}});
                let reference=match i {
                    0 => json!({"id":format!("obs-{i}"),"observed_at":1000+i}),
                    // Legacy enrichment could leave a reference to another service time.
                    1 => json!({"id":"obs-0","index":raw_index,"observed_at":1000}),
                    2 => json!({"id":"obs-0","observed_at":1000}),
                    3 => json!({"id":"obs-0","index":raw_index}),
                    4 => Value::Null,
                    _ => json!({"id":format!("obs-{i}"),"index":raw_index,"observed_at":1000+i}),
                };
                let target=json!({"user_id":1,"ip":"192.0.2.1","port":443,"protocol":"tcp","service":"https","service_observed_at_ms":1000+i,"service_observation_ref":reference,"products":[],"product_identification":{"ruleset_revision":6,"evaluator_revision":7}});
                for (index,id,value) in [(&raw_index,format!("obs-{i}"),&raw),(current,format!("target-{i}"),&target)] {
                    body.push_str(&json!({"index":{"_index":index,"_id":id}}).to_string());body.push('\n');body.push_str(&value.to_string());body.push('\n');
                }
                if i==1 {body.push_str(&json!({"index":{"_index":history,"_id":"history-one"}}).to_string());body.push('\n');body.push_str(&target.to_string());body.push('\n');}
                if i%256==255 {let response=service.send_bulk_with_retry("/_bulk",&body,false).await?;if response["errors"]!=false{return Err(format!("seed bulk failed: {response}"));}body.clear();}
            }
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::POST,&format!("/{current},{history},{raw_index}/_refresh"),|r|r).await?;
            let mut job=Job{revision:snapshot.stamp.revision as i32,token:Uuid::new_v4(),run_id:Uuid::new_v4(),mode:"existing".into(),page_size:64,delay_ms:0,attempts:0,start_at:None,end_at:None,cursor:Cursor::default()};
            let started=Instant::now();let mut processed=0;let mut updated=0;let mut pages=0;
            while job.cursor.phase<1 {
                let progress=service.refresh_product_page(&mut job,&snapshot).await?;processed+=progress.processed;updated+=progress.updated;pages+=1;
                // Exercise persisted cursor roundtrip and forced PIT expiration on an unfinished slice.
                job.cursor=serde_json::from_value(serde_json::to_value(&job.cursor).unwrap()).unwrap();
                if pages==1 {let pit=job.cursor.pit.as_ref().expect("unfinished numeric slice");service.close_analytics_pit(pit).await;}
                if pages==2 {job.page_size=512;}
            }
            println!("projection replay: {processed} checked, {updated} updated, {pages} bounded pages, {:?}, {:.0} updates/s",started.elapsed(),updated as f64/started.elapsed().as_secs_f64());
            assert_eq!(updated,count);assert!(processed>=count);
            let history_doc=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{history}/_doc/history-one"),|r|r).await?;
            assert_eq!(history_doc["_source"]["product_identification"]["ruleset_revision"],6);
            job.mode="all".into();let mut history_updated=0;
            while job.cursor.phase<2 {history_updated+=service.refresh_product_page(&mut job,&snapshot).await?.updated;}
            assert_eq!(history_updated,1);
            let history_doc=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{history}/_doc/history-one"),|r|r).await?;
            assert_eq!(history_doc["_source"]["products"][0]["id"],"cobalt_strike");
            assert_eq!(history_doc["_source"]["product_rules_stamp"],snapshot.stamp.key());
            let missing=json!({"_source":{"service_observed_at_ms":1000,"service_observation_ref":{"id":"deleted","index":format!("{prefix}-raw-deleted"),"observed_at":1000}}});
            assert!(service.product_evidence_batch(&[missing]).await?[0].is_none());
            Ok::<_,String>(())
        }.await;
        let cleanup = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{current},{history},{raw_index}"),
                |r| r,
            )
            .await;
        run.unwrap();
        cleanup.unwrap();
    }
    #[tokio::test]
    #[ignore = "requires real ES via OS_TEST_ELASTICSEARCH_URL"]
    async fn live_product_updates_guard_identity_version_and_preserve_mining() {
        let service = ElasticsearchService::new(
            super::super::storage_tests::live_test_elasticsearch_config(),
        )
        .unwrap();
        let index = format!("nm-test-rule-publish-{}", Uuid::new_v4().simple());
        let run=async {
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::PUT,&format!("/{index}"),|r|r.json(&json!({"settings":{"number_of_replicas":0},"mappings":{"dynamic":false}}))).await?;
            let base=json!({"service_observation_ref":{"id":"obs-one"},"service_observed_at_ms":1000,
                "product_identification":{"ruleset_revision":10,"evaluator_revision":7,"xmrig_attempt":{"status":"matched"}},
                "products":[{"id":"old_c2","category":"c2"},{"id":"xmrig","category":"mining_software","assessment":"identified"}],
                "os":{"family":"linux"},"web":{"status":"identified"},"data":{"immutable":true}});
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::PUT,&format!("/{index}/_doc/endpoint"),|r|r.json(&base)).await?;
            let mut params=json!({"reference":{"id":"obs-one"},"observed_at":1000,"allow_legacy":false,"products":[{"id":"new_c2","category":"c2","assessment":"suspected"}],"identification":{"ruleset_revision":11,"evaluator_revision":7,"status":"suspected","jarm":{"fingerprint":"a".repeat(62)}}});
            let update=|params:&Value|json!({"script":{"lang":"painless","source":UPDATE_PRODUCTS,"params":params}});
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            let endpoint_path=format!("/{index}/_doc/endpoint");
            let get=||service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&endpoint_path,|r|r);
            let current=get().await?;
            assert_eq!(current["_source"]["products"][0]["id"],"new_c2");
            assert_eq!(current["_source"]["products"][1]["id"],"xmrig");
            assert_eq!(current["_source"]["product_identification"]["xmrig_attempt"]["status"],"matched");
            assert_eq!(current["_source"]["os"],base["os"]);assert_eq!(current["_source"]["web"],base["web"]);assert_eq!(current["_source"]["data"],base["data"]);
            params["identification"]["ruleset_revision"]=json!(10);
            params["products"]=json!([]);
            let result=service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            assert_eq!(result["result"],"noop");
            params["identification"]["ruleset_revision"]=json!(12);params["reference"]["id"]=json!("other-observation");
            let result=service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            assert_eq!(result["result"],"noop");
            params["reference"]["id"]=json!("obs-one");
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&format!("/{index}/_update/endpoint"),|r|r.json(&update(&params))).await?;
            let current=get().await?;
            assert_eq!(current["_source"]["products"].as_array().unwrap().len(),1);
            assert_eq!(current["_source"]["products"][0]["id"],"xmrig");
            assert_eq!(current["_source"]["product_identification"]["status"],"identified");
            Ok::<_,String>(())
        }.await;
        let cleanup = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{index}"),
                |r| r,
            )
            .await;
        run.unwrap();
        cleanup.unwrap();
    }

    #[test]
    fn product_backfill_query_includes_observation_time_range_when_configured() {
        let start = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let end = DateTime::parse_from_rfc3339("2026-12-21T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut job = Job {
            revision: 10,
            token: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            mode: "existing".into(),
            page_size: 256,
            delay_ms: 0,
            attempts: 0,
            start_at: None,
            end_at: None,
            cursor: Cursor {
                pit: Some("pit-1".into()),
                ..Default::default()
            },
        };
        let without_range = build_product_backfill_query(&job, "stamp-1");
        assert_eq!(
            without_range.pointer("/query/bool/filter"),
            Some(&json!([{"exists": {"field": "service_observed_at_ms"}}]))
        );

        job.start_at = Some(start);
        job.end_at = Some(end);
        let with_range = build_product_backfill_query(&job, "stamp-1");
        assert_eq!(
            with_range.pointer("/query/bool/filter"),
            Some(&json!([
                {"exists": {"field": "service_observed_at_ms"}},
                {"range": {"service_observed_at_ms": {"gte": start.timestamp_millis(), "lt": end.timestamp_millis()}}}
            ]))
        );
    }
}
