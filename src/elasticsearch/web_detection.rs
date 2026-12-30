//! Resumable Web enrichment. PG clients never cross Elasticsearch I/O.
use super::os_detection::service_evidence_reference;
use super::*;
use crate::web_detection::{MAX_TECHNOLOGIES, RULESET_REVISION, infer_with_excerpt_limit};
use tracing::Instrument;

struct WebJob {
    execution_id: i32,
    token: Uuid,
    attempts: i32,
    cursor: Option<Value>,
    context: ScanBatchContext,
    api_client_id: Option<i32>,
    publish_global: bool,
}

// The endpoint execution tracks the latest port observation, not necessarily
// its preserved service evidence. Legacy matches use the service clock and
// contents; a valid, different service reference must never use this fallback.
const UPDATE_WEB: &str = r#"
    boolean matches = ctx._source.service_observation_ref != null &&
        ctx._source.service_observation_ref.id == params.reference.id && ctx._source.service_observed_at_ms == params.observed_at;
    boolean legacy = params.allow_legacy && (ctx._source.service_observation_ref == null || ctx._source.service_observation_ref.observed_at != ctx._source.service_observed_at_ms) &&
        ctx._source.user_id == params.user_id &&
        ctx._source.service_observed_at_ms == params.observed_at &&
        ctx._source.service == params.service && ctx._source.banner == params.banner;
    boolean importLocked = ctx._source.web != null && ctx._source.web.inference_scope == 'csv_import';
    if (!importLocked && (matches || legacy) && (ctx._source.web == null || ctx._source.web.status == 'pending' ||
        (ctx._source.web.inference_scope == 'federation' && params.reference.task_source != 'federation')) && (ctx._source.web == null ||
        ctx._source.web.ruleset_revision == null || ctx._source.web.ruleset_revision <= params.revision)) {
        def previous = ctx._source.web;
        def web = new HashMap(params.web);
        if (previous != null && previous.technologies != null) {
            def technologies = new ArrayList(web.technologies);
            def ids = new HashSet();
            for (def technology : technologies) { ids.add(technology.id); }
            for (def technology : previous.technologies) {
                if (technology.basis != 'federation' || !ids.add(technology.id)) continue;
                if (technologies.size() >= params.max_technologies) {
                    web.truncated = true;
                    break;
                }
                technologies.add(technology);
            }
            if (!technologies.isEmpty()) {
                if (web.technologies.isEmpty()) { web.inference_scope = 'federation'; }
                web.status = web.truncated ? 'partial' : 'identified';
            }
            web.technologies = technologies;
        }
        ctx._source.web = web;
        if (params.cdn != null) { ctx._source.cdn = params.cdn; }
        ctx._source.service_observation_ref = params.reference;
    } else { ctx.op = 'noop'; }
"#;

impl ElasticsearchService {
    /// Check a bounded page together. Each bucket preserves the former exact
    /// user/endpoint/time/transport and observation-ID exclusion predicates.
    /// The outer terms only prune documents that cannot match any bucket.
    async fn web_legacy_evidence_unique(
        &self,
        user_id: i32,
        hits: &[Value],
    ) -> Result<Vec<bool>, String> {
        if hits.is_empty() {
            return Ok(Vec::new());
        }
        if hits.len() > 64 {
            return Err("Web legacy evidence page exceeds 64 observations".into());
        }
        let mut filters = Vec::with_capacity(hits.len());
        let mut ips = BTreeSet::new();
        let mut ports = BTreeSet::new();
        let mut times = BTreeSet::new();
        for hit in hits {
            let source = hit.get("_source").ok_or("Web evidence missing source")?;
            let id = hit
                .get("_id")
                .and_then(Value::as_str)
                .ok_or("Web evidence missing id")?;
            let ip = source
                .get("ip_address")
                .and_then(Value::as_str)
                .ok_or("Web evidence missing IP")?;
            let port = source
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("Web evidence invalid port")?;
            let at = source
                .get("observed_at")
                .and_then(Value::as_i64)
                .ok_or("Web evidence missing timestamp")?;
            let protocol = endpoint_protocol(source);
            let transport = if protocol == "unknown" {
                json!({"bool":{"must_not":{"terms":{"protocol":["tcp","udp"]}}}})
            } else {
                json!({"term":{"protocol":protocol}})
            };
            ips.insert(ip);
            ports.insert(port);
            times.insert(at);
            filters.push(json!({"bool": {
                "filter": [
                    {"term": {"ip_address": ip}}, {"term": {"port": port}},
                    transport, {"term": {"observed_at": at}}
                ],
                "must_not": [{"ids": {"values": [id]}}]
            }}));
        }
        let result = self
            .scan_query(
                ScanQueryIndex::Observations,
                &json!({
                    "size": 0, "track_total_hits": false,
                    "query": {"bool": {"filter": [
                        {"term": {"user_id": user_id}}, {"term": {"kind": "service"}},
                        {"terms": {"ip_address": ips}}, {"terms": {"port": ports}},
                        {"terms": {"observed_at": times}}
                    ]}},
                    "aggs": {"legacy_matches": {"filters": {"filters": filters}}}
                }),
            )
            .instrument(tracing::info_span!("web_legacy_evidence_check"))
            .await?;
        let buckets = result
            .pointer("/aggregations/legacy_matches/buckets")
            .and_then(Value::as_array)
            .filter(|buckets| buckets.len() == hits.len())
            .ok_or("Web legacy evidence uniqueness response incomplete")?;
        buckets
            .iter()
            .map(|bucket| {
                bucket
                    .get("doc_count")
                    .and_then(Value::as_u64)
                    .map(|count| count == 0)
                    .ok_or_else(|| "Web legacy evidence uniqueness count missing".to_owned())
            })
            .collect()
    }

    async fn claim_web_job(&self, pool: &Pool) -> Result<Option<WebJob>, String> {
        let token = Uuid::new_v4();
        let connection = pool.get().await.map_err(|e| e.to_string())?;
        let row = connection.query_opt(
            "WITH candidate AS (SELECT o.execution_id FROM web_detection_outbox o \
             JOIN scan_task_execution e ON e.id = o.execution_id \
             JOIN scan_projection_outbox p ON p.execution_id=o.execution_id \
             WHERE o.ruleset_revision = $1 AND o.processed_at IS NULL \
               AND o.job_source = 'live' AND e.execution_status = 'succeeded' AND p.processed_at IS NOT NULL AND o.available_at <= clock_timestamp() \
               AND (o.lease_expires_at IS NULL OR o.lease_expires_at <= clock_timestamp()) \
             ORDER BY o.available_at, o.execution_id FOR UPDATE OF o SKIP LOCKED LIMIT 1) \
             UPDATE web_detection_outbox o SET claim_token = $2, attempts = attempts + 1, \
               lease_expires_at = clock_timestamp() + ($3::BIGINT * INTERVAL '1 second'), updated_at = clock_timestamp() \
             FROM candidate WHERE o.execution_id = candidate.execution_id AND o.ruleset_revision = $1 \
             RETURNING o.execution_id, o.attempts, o.cursor",
            &[&RULESET_REVISION, &token, &(self.inner.config.projection_lease_seconds as i64)],
        ).await.map_err(|e| e.to_string())?;
        let Some(row) = row else {
            return Ok(None);
        };
        let execution_id: i32 = row.get("execution_id");
        let context = load_scan_batch_context(&connection, execution_id).await?;
        let (api_client_id, publish_global) =
            super::projection::load_projection_scopes(&connection, execution_id).await?;
        Ok(Some(WebJob {
            execution_id,
            token,
            attempts: row.get("attempts"),
            cursor: row.get("cursor"),
            context,
            api_client_id,
            publish_global,
        }))
    }

    async fn renew_web_job(&self, pool: &Pool, job: &WebJob) -> Result<(), String> {
        let connection = pool.get().await.map_err(|e| e.to_string())?;
        let count = connection.execute(
            "UPDATE web_detection_outbox SET lease_expires_at = clock_timestamp() + ($4::BIGINT * INTERVAL '1 second') \
             WHERE execution_id=$1 AND ruleset_revision=$2 AND claim_token=$3 \
               AND processed_at IS NULL AND lease_expires_at > clock_timestamp()",
            &[&job.execution_id, &RULESET_REVISION, &job.token, &(self.inner.config.projection_lease_seconds as i64)],
        ).await.map_err(|e| e.to_string())?;
        if count != 1 {
            return Err("Web detection lease lost".into());
        }
        Ok(())
    }

    pub(super) async fn process_web_detection_outbox(&self, pool: &Pool) -> Result<bool, String> {
        let Some(job) = self.claim_web_job(pool).await? else {
            return Ok(false);
        };
        let work = async {
            let connection = pool.get().await.map_err(|error| error.to_string())?;
            let excerpt_bytes = crate::limits::read(&connection)
                .await?
                .value
                .evidence_excerpt_bytes;
            drop(connection);
            self.enrich_web_page(&job, excerpt_bytes).await
        };
        tokio::pin!(work);
        let mut heartbeat = interval(Duration::from_secs(
            self.inner.config.projection_heartbeat_seconds,
        ));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        heartbeat.tick().await;
        let outcome = loop {
            tokio::select! {
                result = &mut work => break result,
                _ = heartbeat.tick() => {
                    if let Err(error) = self.renew_web_job(pool, &job).await { break Err(error); }
                }
            }
        };
        let connection = pool.get().await.map_err(|e| e.to_string())?;
        match outcome {
            Ok((cursor, done)) => {
                let updated = connection.execute(
                    "UPDATE web_detection_outbox SET cursor=$4, processed_at=CASE WHEN $5 THEN clock_timestamp() ELSE NULL END, \
                     claim_token=NULL, lease_expires_at=NULL, attempts=0, last_error=NULL, available_at=clock_timestamp(), updated_at=clock_timestamp() \
                     WHERE execution_id=$1 AND ruleset_revision=$2 AND claim_token=$3 AND lease_expires_at > clock_timestamp()",
                    &[&job.execution_id, &RULESET_REVISION, &job.token, &cursor, &done],
                ).await.map_err(|e| e.to_string())?;
                if updated != 1 {
                    return Err("Web detection lease lost before checkpoint".into());
                }
                info!(event="WebDetectionPageCompleted", execution_id=%job.context.execution_id, complete=done, ruleset_revision=RULESET_REVISION);
            }
            Err(error) => {
                let delay = i64::from(2_i32.saturating_pow(job.attempts.clamp(1, 8) as u32));
                let message: String = error.chars().take(2000).collect();
                connection.execute(
                    "UPDATE web_detection_outbox SET claim_token=NULL, lease_expires_at=NULL, last_error=$4, \
                     available_at=clock_timestamp()+($5::BIGINT*INTERVAL '1 second'), updated_at=clock_timestamp() \
                     WHERE execution_id=$1 AND ruleset_revision=$2 AND claim_token=$3 AND lease_expires_at > clock_timestamp()",
                    &[&job.execution_id, &RULESET_REVISION, &job.token, &message, &delay],
                ).await.map_err(|e| e.to_string())?;
                return Err(error);
            }
        }
        Ok(true)
    }

    async fn enrich_web_page(
        &self,
        job: &WebJob,
        excerpt_bytes: usize,
    ) -> Result<(Option<Value>, bool), String> {
        let size = self.inner.config.projection_page_size.clamp(1, 64);
        let mut query = json!({"size":size,"track_total_hits":false,
            "query":{"bool":{"filter":[{"term":{"execution_id":job.context.execution_id}},{"term":{"kind":"service"}}]}},
            "sort":[{"ip_address":"asc"},{"port":"asc"},{"observed_at":"asc"},{"observation_key":"asc"}]});
        if let Some(cursor) = &job.cursor {
            query["search_after"] = cursor.clone();
        }
        let result = self
            .scan_query(ScanQueryIndex::Observations, &query)
            .instrument(tracing::info_span!("web_evidence_page"))
            .await?;
        let hits = result
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .ok_or("Web evidence search missing hits")?;
        let cursor = hits
            .last()
            .map(|hit| hit.get("sort").cloned().ok_or("Web evidence missing sort"))
            .transpose()?
            .or_else(|| job.cursor.clone());
        if !hits.is_empty() && cursor == job.cursor {
            return Err("Web evidence cursor did not advance".into());
        }
        let mut body = String::new();
        let mut count = 0;
        let legacy_unique = self
            .web_legacy_evidence_unique(job.context.user_id, hits)
            .await?;
        for (hit, allow_legacy) in hits.iter().zip(legacy_unique) {
            let source = hit.get("_source").ok_or("Web evidence missing source")?;
            let id = hit
                .get("_id")
                .and_then(Value::as_str)
                .ok_or("Web evidence missing id")?;
            let index = hit
                .get("_index")
                .and_then(Value::as_str)
                .ok_or("Web evidence missing index")?;
            let ip = source
                .get("ip_address")
                .and_then(Value::as_str)
                .ok_or("Web evidence missing IP")?;
            let port = source
                .get("port")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok())
                .ok_or("Web evidence invalid port")?;
            let at = source
                .get("observed_at")
                .and_then(Value::as_i64)
                .ok_or("Web evidence missing timestamp")?;
            let service = source.get("service").and_then(Value::as_str);
            let banner = source.get("banner").and_then(Value::as_str);
            let reference = format!("{index}/{id}");
            let web = infer_with_excerpt_limit(
                service,
                source.get("data"),
                at,
                Some(&reference),
                excerpt_bytes,
            );
            let tls_names: Vec<String> = source
                .get("tls_names")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let http_headers = crate::cdn::extract_http_headers(source.get("data"));
            let cdn = crate::cdn::infer_endpoint(
                &crate::cdn::EndpointInput {
                    ip: ip.parse().ok(),
                    asn: source.get("asn").and_then(Value::as_str),
                    tls_names: &tls_names,
                    tls_issuer: source.get("tls_issuer").and_then(Value::as_str),
                    tls_default_cert: crate::cdn::extract_tls_default_cert(source.get("data")),
                    http_headers: &http_headers,
                    web: Some(&web),
                    ip_reverse_hint: None,
                    evaluated_at: at,
                },
                &crate::cdn::active_matcher(),
            );
            let reference = service_evidence_reference(&job.context, id, at, Some(index));
            let params = json!({"reference":reference,"max_technologies":MAX_TECHNOLOGIES,"allow_legacy":allow_legacy,"execution_id":job.context.execution_id,"user_id":job.context.user_id,"observed_at":at,"service":service,"banner":banner,"revision":RULESET_REVISION,"web":web,"cdn":cdn});
            let mut targets = vec![(
                self.inner.config.execution_endpoint_index.as_str(),
                sha256_hex(
                    format!(
                        "{}\0{ip}\0{port}\0{}",
                        job.context.execution_id,
                        endpoint_protocol(source)
                    )
                    .as_bytes(),
                ),
            )];
            for (scope, id) in super::projection::asset_scopes(
                job.context.user_id,
                job.api_client_id,
                job.publish_global,
            ) {
                targets.push((
                    self.inner.config.current_endpoint_index.as_str(),
                    sha256_hex(
                        format!("{scope}\0{id}\0{ip}\0{port}\0{}", endpoint_protocol(source))
                            .as_bytes(),
                    ),
                ));
            }
            for (index, id) in targets {
                body.push_str(
                    &serde_json::to_string(
                        &json!({"update":{"_index":index,"_id":id,"retry_on_conflict":5}}),
                    )
                    .map_err(|e| e.to_string())?,
                );
                body.push('\n');
                body.push_str(
                    &serde_json::to_string(
                        &json!({"script":{"lang":"painless","source":UPDATE_WEB,"params":params}}),
                    )
                    .map_err(|e| e.to_string())?,
                );
                body.push('\n');
                count += 1;
            }
        }
        if count > 0 {
            let response = self
                .send_bulk_with_retry(
                    &format!(
                        "/_bulk?wait_for_active_shards={}",
                        self.inner.config.write_wait_for_active_shards
                    ),
                    &body,
                    false,
                )
                .await?;
            let items = response
                .get("items")
                .and_then(Value::as_array)
                .ok_or("Web bulk response missing items")?;
            if items.len() != count
                || items.iter().any(|item| {
                    let status = item.pointer("/update/status").and_then(Value::as_u64);
                    let deleted = status == Some(404)
                        && item.pointer("/update/error/type").and_then(Value::as_str)
                            == Some("document_missing_exception");
                    !deleted && status.is_none_or(|status| !(200..300).contains(&status))
                })
            {
                return Err("Web bulk update failed or incomplete".into());
            }
            // Later pages read immutable observations, not endpoint search
            // results. Leave visibility to the configured refresh interval.
        }
        Ok((cursor, hits.len() < size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn default_enrichment_does_not_claim_pre_upgrade_history() {
        let (pool, schema) = super::super::storage_tests::isolated_pool_with_size(1).await;
        super::super::storage_tests::seed_execution(&pool).await;
        let fixture = super::super::storage_tests::EsFixture::start();
        let service = fixture.service();
        {
            let client = pool.get().await.unwrap();
            client
                .batch_execute(
                    "UPDATE scan_task_execution SET execution_status='succeeded' WHERE id=1;
                INSERT INTO scan_projection_outbox(execution_id,processed_at) VALUES(1,NOW());",
                )
                .await
                .unwrap();
            for (kind, revision, sql) in [
                (
                    "web",
                    RULESET_REVISION,
                    include_str!("../../source/database/migrate_web_detection.sql"),
                ),
                (
                    "os",
                    crate::os_detection::RULESET_REVISION,
                    include_str!("../../source/database/migrate_os_detection.sql"),
                ),
            ] {
                client.execute(&format!("INSERT INTO {kind}_detection_outbox(execution_id,ruleset_revision) VALUES(1,$1)"),&[&revision]).await.unwrap();
                // Simulate the schema and pending row from an earlier server.
                client
                    .batch_execute(&format!(
                        "ALTER TABLE {kind}_detection_outbox DROP COLUMN job_source CASCADE"
                    ))
                    .await
                    .unwrap();
                client.batch_execute(sql).await.unwrap();
                client.batch_execute(sql).await.unwrap();
                let row=client.query_one(&format!("SELECT job_source,processed_at IS NULL,attempts FROM {kind}_detection_outbox"),&[]).await.unwrap();
                assert_eq!(row.get::<_, String>(0), "legacy");
                assert!(row.get::<_, bool>(1));
                assert_eq!(row.get::<_, i32>(2), 0);
            }
        }
        assert!(!service.process_web_detection_outbox(&pool).await.unwrap());
        assert!(!service.process_os_detection_outbox(&pool).await.unwrap());
        assert!(fixture.state.lock().unwrap().requests.is_empty());
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn legacy_page_rejects_incomplete_counts_and_preserves_transport_scope() {
        let fixture = super::super::storage_tests::EsFixture::start();
        let service = fixture.service();
        service.open_api_test_ready();
        let hits = vec![
            json!({"_id":"a", "_source":{"ip_address":"192.0.2.1","port":443,"protocol":"tcp","observed_at":1000}}),
            json!({"_id":"b", "_source":{"ip_address":"192.0.2.2","port":53,"observed_at":2000}}),
        ];
        assert!(
            service
                .web_legacy_evidence_unique(7, &[])
                .await
                .unwrap()
                .is_empty()
        );
        for response in [
            json!({"aggregations":{"legacy_matches":{"buckets":[{"doc_count":0}]}}}),
            json!({"aggregations":{"legacy_matches":{"buckets":[{"doc_count":0},{}]}}}),
            json!({"timed_out":true,"aggregations":{"legacy_matches":{"buckets":[{"doc_count":0},{"doc_count":0}]}}}),
            json!({"_shards":{"failed":1}}),
        ] {
            fixture
                .state
                .lock()
                .unwrap()
                .search_responses
                .push_back(response);
            assert!(service.web_legacy_evidence_unique(7, &hits).await.is_err());
        }
        fixture
            .state
            .lock()
            .unwrap()
            .search_responses
            .push_back(json!({
                "aggregations":{"legacy_matches":{"buckets":[{"doc_count":0},{"doc_count":1}]}}
            }));
        assert_eq!(
            service.web_legacy_evidence_unique(7, &hits).await.unwrap(),
            vec![true, false]
        );
        let state = fixture.state.lock().unwrap();
        let query = &state.query_bodies.last().unwrap().1;
        assert_eq!(
            query["query"]["bool"]["filter"][0],
            json!({"term":{"user_id":7}})
        );
        assert_eq!(
            query["query"]["bool"]["filter"][1],
            json!({"term":{"kind":"service"}})
        );
        let filters = &query["aggs"]["legacy_matches"]["filters"]["filters"];
        assert_eq!(
            filters[0]["bool"]["filter"][2],
            json!({"term":{"protocol":"tcp"}})
        );
        assert_eq!(
            filters[1]["bool"]["filter"][2],
            json!({"bool":{"must_not":{"terms":{"protocol":["tcp","udp"]}}}})
        );
        assert_eq!(
            filters[1]["bool"]["must_not"][0],
            json!({"ids":{"values":["b"]}})
        );
    }

    #[tokio::test]
    async fn paged_web_enrichment_does_not_force_index_refreshes() {
        let fixture = super::super::storage_tests::EsFixture::start();
        let service = ElasticsearchService::new(ElasticsearchConfig {
            url: fixture.url.clone(),
            projection_page_size: 2,
            bulk_max_retries: 0,
            ..ElasticsearchConfig::default()
        })
        .unwrap();
        service.open_api_test_ready();
        let hit = |port: u16| {
            json!({
                "_index":"network-mapping-scan-observations-2026.10", "_id":format!("service-{port}"),
                "_source":{"ip_address":"192.0.2.1", "port":port, "observed_at":1000,
                    "service":"http", "data":{"schema_version":2,"evidence":[{"module":"http","result":{"response":{"headers":{"server":"nginx/1.26.2"},"body":""}}}]}},
                "sort":["192.0.2.1",port,1000,format!("service-{port}")]
            })
        };
        fixture.state.lock().unwrap().search_responses = [
            json!({"hits":{"hits":[hit(22),hit(2222)]},"_shards":{"failed":0}}),
            json!({"aggregations":{"legacy_matches":{"buckets":[{"doc_count":0},{"doc_count":1}]}},"_shards":{"failed":0}}),
            json!({"hits":{"hits":[hit(2223)]},"_shards":{"failed":0}}),
            json!({"aggregations":{"legacy_matches":{"buckets":[{"doc_count":0}]}},"_shards":{"failed":0}}),
        ]
        .into();
        let mut job = WebJob {
            execution_id: 1,
            token: Uuid::new_v4(),
            attempts: 1,
            cursor: None,
            api_client_id: None,
            publish_global: true,
            context: ScanBatchContext {
                task_id: "task".into(),
                execution_id: "execution".into(),
                user_id: 1,
                task_source: "manual".into(),
                scanner_id: "scanner".into(),
                scanner_name: None,
                upload_id: "upload".into(),
                batch_index: 0,
                is_final: true,
            },
        };
        let (cursor, done) = service
            .enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES)
            .await
            .unwrap();
        assert!(!done);
        assert_eq!(
            cursor,
            Some(json!(["192.0.2.1", 2222, 1000, "service-2222"]))
        );
        job.cursor = cursor;
        let (_, done) = service
            .enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES)
            .await
            .unwrap();
        assert!(done);
        let state = fixture.state.lock().unwrap();
        assert_eq!(state.query_bodies.len(), 4);
        assert_eq!(state.query_bodies[2].1["search_after"], job.cursor.unwrap());
        let uniqueness = &state.query_bodies[1].1;
        assert_eq!(uniqueness["size"], 0);
        assert_eq!(
            uniqueness["query"]["bool"]["filter"][0]["term"]["user_id"],
            1
        );
        assert_eq!(
            uniqueness["aggs"]["legacy_matches"]["filters"]["filters"][0]["bool"]["must_not"][0]["ids"]
                ["values"][0],
            "service-22"
        );
        assert_eq!(
            state
                .requests
                .iter()
                .filter(|path| path.contains("/_bulk"))
                .count(),
            2
        );
        assert!(
            state
                .requests
                .iter()
                .all(|path| !path.contains("_refresh") && !path.contains("refresh="))
        );
    }

    #[tokio::test]
    #[ignore = "requires disposable STORAGE_TEST_DATABASE_URL"]
    async fn web_jobs_wait_for_publication_and_recover_expired_leases() {
        let (pool, schema) = super::super::storage_tests::isolated_pool_with_size(1).await;
        super::super::storage_tests::seed_execution(&pool).await;
        let fixture = super::super::storage_tests::EsFixture::start();
        let service = fixture.service();
        {
            let c = pool.get().await.unwrap();
            c.batch_execute("UPDATE scan_task_execution SET execution_status='succeeded' WHERE id=1;
                INSERT INTO scan_result_batch(execution_id,upload_id,batch_index,is_final,observation_count) VALUES(1,'upload',0,true,0);
                INSERT INTO scan_projection_outbox(execution_id) VALUES(1);").await.unwrap();
            let prior_revision = RULESET_REVISION - 1;
            c.execute("INSERT INTO web_detection_outbox(execution_id,ruleset_revision,processed_at) VALUES(1,$1,NOW())", &[&prior_revision]).await.unwrap();
            c.execute("INSERT INTO web_detection_backfill(ruleset_revision,last_execution_id) VALUES($1,1)", &[&prior_revision]).await.unwrap();
        }
        assert!(!service.process_web_detection_outbox(&pool).await.unwrap());
        pool.get()
            .await
            .unwrap()
            .execute(
                "INSERT INTO web_detection_outbox(execution_id,ruleset_revision) VALUES(1,$1)",
                &[&RULESET_REVISION],
            )
            .await
            .unwrap();
        assert!(service.claim_web_job(&pool).await.unwrap().is_none());
        pool.get()
            .await
            .unwrap()
            .execute(
                "UPDATE scan_projection_outbox SET processed_at=NOW() WHERE execution_id=1",
                &[],
            )
            .await
            .unwrap();
        let first = service.claim_web_job(&pool).await.unwrap().unwrap();
        assert!(service.claim_web_job(&pool).await.unwrap().is_none());
        pool.get()
            .await
            .unwrap()
            .execute(
                "UPDATE web_detection_outbox SET lease_expires_at=NOW()-INTERVAL '1 second'",
                &[],
            )
            .await
            .unwrap();
        let second = service.claim_web_job(&pool).await.unwrap().unwrap();
        assert_ne!(first.token, second.token);
        assert!(service.renew_web_job(&pool, &first).await.is_err());
        service.renew_web_job(&pool, &second).await.unwrap();
        let connection = pool.get().await.unwrap();
        assert_eq!(
            connection
                .query_one(
                    "SELECT COUNT(*) FROM web_detection_outbox WHERE ruleset_revision=$1",
                    &[&RULESET_REVISION]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            1
        );
        assert_eq!(
            connection
                .query_one(
                    "SELECT COUNT(*) FROM web_detection_backfill WHERE ruleset_revision=$1",
                    &[&RULESET_REVISION]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            0
        );
        connection
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_DATABASE_URL and real Elasticsearch STORAGE_TEST_CONFIG_PATH"]
    async fn live_web_enrichment_preserves_raw_checksums_and_newer_service_evidence() {
        let (pool, schema) = super::super::storage_tests::isolated_pool_with_size(1).await;
        super::super::storage_tests::seed_execution(&pool).await;
        let mut config = super::super::storage_tests::live_test_elasticsearch_config();
        let prefix = format!("nm-web-test-{}", Uuid::new_v4().simple());
        config.observation_index_prefix = format!("{prefix}-observations");
        config.execution_endpoint_index = format!("{prefix}-execution");
        config.current_endpoint_index = format!("{prefix}-current");
        config.dns_observation_data_stream = format!("{prefix}-dns");
        config.dns_record_index = format!("{prefix}-rr");
        config.scan_number_of_replicas = 0;
        config.projection_page_size = 1; // Force the resumable path.
        let service = ElasticsearchService::new(config).unwrap();
        let at = Utc::now().timestamp_millis();
        let test=async {
            // Existing strict indices must receive the additive mapping too.
            let mut legacy=scan_endpoint_index_definition(0);
            legacy["mappings"]["properties"].as_object_mut().unwrap().remove("web");
            legacy["mappings"]["properties"].as_object_mut().unwrap().remove("service_observation_ref");
            legacy["mappings"]["_meta"]["schema_version"]=json!("5");
            service.ensure_named_index(&service.inner.config.execution_endpoint_index,&legacy).await?;
            service.ensure_named_index(&service.inner.config.current_endpoint_index,&legacy).await?;
            service.initialize(&pool).await?;
            {
                let c=pool.get().await.map_err(|e|e.to_string())?;
                c.batch_execute("UPDATE scan_task_execution SET execution_status='succeeded',publish_global=TRUE WHERE id=1;
                    INSERT INTO scan_result_batch(execution_id,upload_id,batch_index,is_final,observation_count) VALUES(1,'upload',0,true,0);
                    INSERT INTO api_client(id,client_id,owner_user_id,name,kind,policy,requested_policy) VALUES(77,gen_random_uuid(),1,'Web fixture','personal','{}','{}');
                    UPDATE scan_task SET api_client_id=77 WHERE id=1;
                    INSERT INTO scan_projection_outbox(execution_id) VALUES(1);").await.map_err(|e|e.to_string())?;
            }
            pool.get().await.map_err(|e|e.to_string())?.execute("INSERT INTO web_detection_outbox(execution_id,ruleset_revision) VALUES(1,$1)",&[&RULESET_REVISION]).await.map_err(|e|e.to_string())?;
            let mut context={let c=pool.get().await.map_err(|e|e.to_string())?;load_scan_batch_context(&c,1).await?};
            context.is_final=false;
            let observation=json!({"observation_key":"http-1","endpoint_id":"endpoint","kind":"service","ip_address":"192.0.2.1","ip_network":"192.0.2.1/32","port":2222,"protocol":"tcp","service":"http","banner":"HTTP/1.1 200 OK","source":"zgrab2","data":{"schema_version":2,"evidence":[{"module":"http","result":{"response":{"headers":{"server":"nginx/1.26.2"},"body":"<script src=\"/jquery-3.7.1.min.js\"></script>"}}}]},"observed_at":at,"tags":[]});
            let before=scan_batch_payload_checksum(&context,std::slice::from_ref(&observation))?;
            service.persist_scan_batch_prepared(&context,std::slice::from_ref(&observation),None).await?;
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::POST,&format!("/{prefix}-*/_refresh"),|r|r).await?;
            let raw_index=scan_observation_index(&service.inner.config.observation_index_prefix,at)?;
            let raw_id=sha256_hex(format!("{}\0http-1",context.execution_id).as_bytes());
            let raw_before=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{raw_index}/_doc/{raw_id}"),|r|r).await?;
            for _ in 0..10 { if !service.process_scan_projection_outbox(&pool).await? {break;} }
            for _ in 0..5 {
                if !service.process_web_detection_outbox(&pool).await? { break; }
            }
            // Production uses normal near-real-time refresh. Make this test's
            // search visibility deterministic without refreshing each page.
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::POST,
                &format!("/{},{}/_refresh",service.inner.config.execution_endpoint_index,service.inner.config.current_endpoint_index),|r|r).await?;
            let job=WebJob { execution_id:1, token:Uuid::new_v4(),attempts:1,cursor:None,context:context.clone(),api_client_id:Some(77), publish_global: true };
            let results=service.scan_query(ScanQueryIndex::CurrentEndpoints,&json!({"size":10,"query":{"match_all":{}}})).await?;
            let hits=results.pointer("/hits/hits").and_then(Value::as_array).ok_or("missing enriched hits")?;
            assert_eq!(hits.len(),1);
            for hit in hits {assert_eq!(hit["_source"]["web"]["status"],"identified"); assert_eq!(hit["_source"]["web"]["technologies"].as_array().unwrap().len(),2);}
            // Replaying an older observation with newer rules must preserve an
            // existing conclusion, including one made by an earlier evaluator.
            let preserved_id=hits[0]["_id"].as_str().ok_or("missing endpoint ID")?;
            let mut preserved_web=hits[0]["_source"]["web"].clone();
            preserved_web["ruleset_revision"]=json!(1);
            preserved_web["technologies"][0]["name"]=json!("Preserved prior conclusion");
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::POST,
                &format!("/{}/_update/{preserved_id}",service.inner.config.current_endpoint_index),
                |r|r.json(&json!({"doc":{"web":preserved_web}}))).await?;
            service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            let preserved=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                &format!("/{}/_doc/{preserved_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(preserved["_source"]["web"],preserved_web);
            assert_eq!(before,scan_batch_payload_checksum(&context,std::slice::from_ref(&observation))?);
            let receipt=pool.get().await.map_err(|e|e.to_string())?.query_one("SELECT processed_at IS NOT NULL FROM web_detection_outbox WHERE execution_id=1",&[]).await.map_err(|e|e.to_string())?;
            assert!(receipt.get::<_,bool>(0));
            // Correlate a technology ID and version in real nested mappings.
            for (expression,expected) in [("tech = \"jquery@3.7.1\"",1),("tech = \"nginx@3.7.1\"",0)] {
                let crate::handlers::search_dsl::ElasticsearchCompilation::Supported(filter)=crate::handlers::search_dsl::parse_and_compile_elasticsearch(expression).map_err(|e|e.message)? else { return Err("unsupported technology filter".into()) };
                let result=service.scan_query(ScanQueryIndex::CurrentEndpoints,&json!({"size":10,"query":filter})).await?;
                assert_eq!(result.pointer("/hits/total/value").and_then(Value::as_i64),Some(expected));
            }
            let current_id=sha256_hex(format!("global\0{}\0{}\0{}\0tcp",0,"192.0.2.1",2222).as_bytes());
            // Re-publication of the same observation must retain enrichment.
            let event=endpoint_projection_document(&context,&observation,at);
            let mut bulk=String::new(); append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
            let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?; assert_eq!(response["errors"],false);
            let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(current["_source"]["web"]["status"],"identified");
            // Upgrade a legacy endpoint before a different port-only execution.
            // The service clock and contents survive, but the endpoint execution
            // advances and must not prevent the older service job from matching.
            let update_path=format!("/{}/_update/{current_id}",service.inner.config.current_endpoint_index);
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,|r|r.json(&json!({"script":{"source":"ctx._source.remove('service_observation_ref'); ctx._source.remove('web');"}}))).await?;
            let port=json!({"kind":"port","ip_address":"192.0.2.1","port":2222,"protocol":"tcp","observed_at":at+500,"source":"masscan"});
            let mut port_context=context.clone();
            port_context.execution_id="newer-port-only-execution".into();
            let event=endpoint_projection_document(&port_context,&port,at+500);
            let mut bulk=String::new(); append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
            service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
            let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(current["_source"]["execution_id"],port_context.execution_id);
            assert_eq!(current["_source"]["service_observed_at_ms"],at);
            assert!(current["_source"]["service_observation_ref"].is_null());
            assert!(current["_source"]["web"].is_null());
            // Removing the endpoint execution guard must not weaken evidence
            // or user matching, or replace a valid reference to another service.
            for (field,value) in [
                ("user_id",json!(2)),
                ("service",json!("ssh")),
                ("banner",json!("different banner")),
                ("service_observed_at_ms",json!(at-1)),
                ("service_observation_ref",json!({"id":"different-service","observed_at":at})),
            ] {
                let mut changed=serde_json::Map::new();changed.insert(field.into(),value);
                service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,|r|r.json(&json!({"doc":changed}))).await?;
                service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
                let unchanged=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
                assert!(unchanged["_source"]["web"].is_null(),"legacy guard failed: {field}");
                let mut restored=serde_json::Map::new();restored.insert(field.into(),current["_source"][field].clone());
                service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,|r|r.json(&json!({"doc":restored}))).await?;
            }
            service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(current["_source"]["web"]["status"],"identified");
            assert_eq!(current["_source"]["execution_id"],port_context.execution_id);
            assert_eq!(current["_source"]["service_observation_ref"]["id"],raw_id);
            assert_eq!(current["_source"]["service_observation_ref"]["observed_at"],at);
            let view=crate::web_detection::endpoint_view(serde_json::from_value(current["_source"]["web"].clone()).ok(),at+500,at+500).unwrap();
            assert!(view.stale);

            // The caller's millisecond timestamp, service and banner are not a
            // unique identity: another execution can have different HTTP data.
            let mut other_context=context.clone();
            other_context.execution_id="ambiguous-service-execution".into();
            other_context.upload_id="ambiguous-service-upload".into();
            let mut other=observation.clone();
            other["data"]=json!({"schema_version":2,"evidence":[{"module":"http","result":{"response":{"headers":{"server":"Apache/2.4.62"},"body":""}}}]});
            service.persist_scan_batch_prepared(&other_context,std::slice::from_ref(&other),None).await?;
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::POST,&format!("/{raw_index}/_refresh"),|r|r).await?;
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,|r|r.json(&json!({"script":{"source":"ctx._source.remove('service_observation_ref'); ctx._source.remove('web');"}}))).await?;
            let other_job=WebJob { execution_id:1, token:Uuid::new_v4(),attempts:1,cursor:None,context:other_context.clone(),api_client_id:Some(77), publish_global: true };
            for replay in [&other_job,&job] {
                service.enrich_web_page(replay, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
                let ambiguous=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
                assert!(ambiguous["_source"]["web"].is_null(),"ambiguous legacy response must not be selected");
                assert!(ambiguous["_source"]["service_observation_ref"].is_null());
                assert_eq!(ambiguous["_source"]["execution_id"],port_context.execution_id);
            }
            // A real observation publication supplies an exact reference, which
            // remains authoritative even when timestamps and banners collide.
            let event=endpoint_projection_document(&context,&observation,at);
            let mut bulk=String::new();append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
            service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
            service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            service.enrich_web_page(&other_job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            let exact=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(exact["_source"]["web"]["status"],"identified");
            assert_eq!(exact["_source"]["service_observation_ref"]["id"],raw_id);
            let technologies=exact["_source"]["web"]["technologies"].as_array().unwrap();
            assert!(technologies.iter().any(|technology|technology["id"]=="nginx"));
            assert!(!technologies.iter().any(|technology|technology["id"]=="apache"));

            // Federation enrichment may add technologies but must keep local OS, versions and evidence.
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,
                |r|r.json(&json!({"doc":{"os":{"status":"identified","family":"linux","ruleset_revision":1}}}))).await?;
            let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                &format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            let local_os=current["_source"]["os"].clone();
            assert_eq!(local_os["status"],"identified");
            assert_eq!(local_os["family"],"linux");
            let mut federation_context=context.clone();
            federation_context.task_source="federation".into();
            federation_context.execution_id="federation-execution".into();
            let federation_web=serde_json::to_value(crate::federation::ingest::web_inference(&[
                crate::data_import::csv::TechEntry { id:"nginx".into(), version:Some("1.99".into()) },
                crate::data_import::csv::TechEntry { id:"react".into(), version:None },
            ], at+900).unwrap()).map_err(|e|e.to_string())?;
            let mut incoming=json!({"kind":"service","ip_address":"192.0.2.1","port":2222,
                "protocol":"tcp","service":"http","banner":"federation initial","observation_key":"remote",
                "import_policy":"overwrite"});
            for stack in [Value::Null, federation_web.clone()] {
                incoming["web"]=stack.clone();
                let event=endpoint_projection_document(&federation_context,&incoming,at+900);
                let mut bulk=String::new();
                append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
                let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
                assert_eq!(response["errors"],false);
                let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                    &format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
                let projected=&current["_source"];
                assert_eq!(projected["os"],local_os);
                assert_eq!(projected["service_observation_ref"]["id"],raw_id);
                let merged=projected["web"]["technologies"].as_array().unwrap();
                assert!(technologies.iter().all(|tech|merged.contains(tech)));
                assert_eq!(merged.len(),technologies.len()+usize::from(!stack.is_null()));
                if !stack.is_null() {
                    assert!(merged.iter().any(|tech|tech["id"]=="react" && tech["basis"]=="federation"));
                }
            }

            // The projection can add provider technologies before the local Web job
            // runs. Local inference wins conflicts and every later re-run retains the
            // extra provider technology.
            let pending=crate::web_detection::WebInference::pending(at);
            service.send_json_request(ElasticsearchOperation::BulkWrite,Method::POST,&update_path,
                |r|r.json(&json!({"script":{"source":"ctx._source.web=params.web","params":{"web":pending}}}))).await?;
            let event=endpoint_projection_document(&federation_context,&incoming,at+900);
            let mut bulk=String::new();
            append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
            let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
            assert_eq!(response["errors"],false);
            let before_enrichment=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                &format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(before_enrichment["_source"]["web"]["technologies"],federation_web["technologies"]);
            for _ in 0..2 {
                service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
                let enriched=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                    &format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
                let projected=&enriched["_source"];
                assert_eq!(projected["service_observation_ref"]["id"],raw_id);
                assert_eq!(projected["service_observation_ref"]["task_source"],context.task_source);
                assert_eq!(projected["web"]["inference_scope"],exact["_source"]["web"]["inference_scope"]);
                let merged=projected["web"]["technologies"].as_array().unwrap();
                assert!(technologies.iter().all(|tech|merged.contains(tech)));
                assert_eq!(merged.len(),technologies.len()+1);
                assert_eq!(merged.last().unwrap(),&federation_web["technologies"][1]);
            }

            // A newer port or failed service observation changes the endpoint's
            // origin without supplying any replacement for the federation service.
            let first_federated=endpoint_projection_document(&federation_context,&incoming,at+900);
            incoming["observation_key"]=json!("remote-newer");
            incoming["banner"]=json!("federation refreshed");
            let next_federated=endpoint_projection_document(&federation_context,&incoming,at+1000);
            for kind in ["port","service"] {
                let no_service=json!({"kind":kind,"ip_address":"192.0.2.1","port":2222,
                    "protocol":"tcp","observation_key":"no-service"});
                let local_port=endpoint_projection_document(&port_context,&no_service,at+1200);
                assert!(local_port["service_observed_at_ms"].is_null());
                let id=format!("{current_id}-federation-then-local-{kind}");
                for (step,document) in [&first_federated,&local_port,&next_federated].into_iter().enumerate() {
                    let mut bulk=String::new();
                    append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&id,document)?;
                    let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
                    assert_eq!(response["errors"],false,"{kind} projection step {step}: {response}");
                }
                let refreshed=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                    &format!("/{}/_doc/{id}",service.inner.config.current_endpoint_index),|r|r).await?;
                let projected=&refreshed["_source"];
                assert_eq!(projected["task_source"],port_context.task_source);
                assert_eq!(projected["observed_at_ms"],at+1200);
                assert_eq!(projected["service_observed_at_ms"],at+1000);
                assert_eq!(projected["service_observation_ref"],next_federated["service_observation_ref"]);
                assert_eq!(projected["banner"],"federation refreshed");
            }

            // The same evidence can arrive in the opposite order during a rebuild.
            let reversed_id = format!("{current_id}-federation-first");
            let incoming=json!({"kind":"service","ip_address":"192.0.2.1","port":2222,
                "protocol":"tcp","service":"http","observation_key":"remote"});
            let federated=endpoint_projection_document(&federation_context,&incoming,at+900);
            let mut local=observation.clone();
            local["os"]=local_os.clone();
            local["web"]=exact["_source"]["web"].clone();
            let scanned=endpoint_projection_document(&context,&local,at);
            for document in [federated, scanned] {
                let mut bulk=String::new();
                append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&reversed_id,&document)?;
                let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?;
                assert_eq!(response["errors"],false);
            }
            let reversed=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,
                &format!("/{}/_doc/{reversed_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(reversed["_source"]["os"],local_os);
            assert_eq!(reversed["_source"]["service_observation_ref"]["id"],raw_id);
            assert_eq!(reversed["_source"]["web"],exact["_source"]["web"]);

            // A newer successful service result must invalidate the previous
            // Web conclusion, and replaying the older job must not restore it.
            let mut newer=observation.clone(); newer["observation_key"]=json!("http-2");newer["banner"]=json!("HTTP/1.1 201 Created");
            let event=endpoint_projection_document(&context,&newer,at+1000);
            let current_id=sha256_hex(format!("global\0{}\0{}\0{}\0tcp",0,"192.0.2.1",2222).as_bytes());
            let mut bulk=String::new(); append_projection_update(&mut bulk,&service.inner.config.current_endpoint_index,&current_id,&event)?;
            let response=service.send_bulk_with_retry("/_bulk",&bulk,false).await?;assert_eq!(response["errors"],false);
            service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            let current=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            assert_eq!(current["_source"]["web"]["status"],"pending");
            let raw_after=service.send_json_request(ElasticsearchOperation::ScanQuery,Method::GET,&format!("/{raw_index}/_doc/{raw_id}"),|r|r).await?;
            assert_eq!(raw_before["_source"],raw_after["_source"]);
            // Deletion must not recreate current assets or poison a replay queue.
            service.send_json_request(ElasticsearchOperation::IndexAdmin,Method::DELETE,&format!("/{}/_doc/{current_id}",service.inner.config.current_endpoint_index),|r|r).await?;
            service.enrich_web_page(&job, crate::limits::DEFAULT_EXCERPT_BYTES).await?;
            // Retrying the same raw upload after enrichment is still identical.
            service.persist_scan_batch_prepared(&context,&[observation],None).await?;
            Ok::<(),String>(())
        }.await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/_data_stream/{prefix}-dns"),
                |r| r,
            )
            .await;
        let raw_index =
            scan_observation_index(&service.inner.config.observation_index_prefix, at).unwrap();
        let mut cleanup_error = None;
        for index in [
            &service.inner.config.execution_endpoint_index,
            &service.inner.config.current_endpoint_index,
            &service.inner.config.dns_record_index,
            &raw_index,
        ] {
            if let Err(error) = service
                .send_json_request(
                    ElasticsearchOperation::IndexAdmin,
                    Method::DELETE,
                    &format!("/{index}"),
                    |r| r,
                )
                .await
            {
                cleanup_error = Some(error);
            }
        }
        for template in [
            format!("{prefix}-observations-template"),
            format!("{prefix}-dns-template"),
        ] {
            let _ = service
                .send_json_request(
                    ElasticsearchOperation::IndexAdmin,
                    Method::DELETE,
                    &format!("/_index_template/{template}"),
                    |r| r,
                )
                .await;
        }
        pool.get()
            .await
            .unwrap()
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        test.unwrap();
        assert!(cleanup_error.is_none(), "{cleanup_error:?}");
    }
}

#[cfg(test)]
mod benchmarks;
