//! Authoritative domain asset storage (domain discovery v2). One document per
//! `(scope_id, domain)`; lifecycle merges run as painless scripts inside ES so
//! concurrent discovery runs and DNS reconciliation never lose sources.
use super::*;
use crate::domain_scope::{AssetUpsert, DnsResolution, PortScanFamily, source_weights};

/// Total number of matching domains plus a newest-first sample.
pub(crate) type Changed = (u64, Vec<String>);

const ASSET_SCHEMA_VERSION: u32 = 1;
const BULK_CHUNK: usize = 1_000;

/// Recomputes confidence from sources and resolution state (plan §6.4).
const CONFIDENCE: &str = r#"
    int score = 0;
    for (def src : s.sources) { def w = params.weights.get(src); if (w != null) { score += ((Number) w).intValue(); } }
    if (s.sources.size() > 1) { score += 10 * (s.sources.size() - 1); }
    if (s.status == 'resolved') { score += 50; }
    s.confidence = score > 100 ? 100 : score;
"#;

const UPSERT_SCRIPT: &str = r#"
    def s = ctx._source;
    if (s.domain == null) {
        s.tenant_id = 'default'; s.scope_id = params.scope_id; s.owner_id = params.owner_id;
        s.domain = params.domain; s.domain_reversed = params.reversed; s.labels = params.labels;
        s.suffix = params.suffix; s.status = params.status; s.sources = new ArrayList();
        s.first_seen_at = params.now; s.depth = params.depth; s.unresolved_streak = 0;
        s.addresses = new ArrayList(); s.in_authorized_network = false;
        s.next_resolve_at = params.now; s.status_changed_at = params.now;
    }
    if (!s.sources.contains(params.source)) { s.sources.add(params.source); }
    if (params.depth < s.depth) { s.depth = params.depth; }
    if (s.suffix == '' && params.suffix != '') { s.suffix = params.suffix; }
    s.last_seen_at = params.now; s.updated_at = params.now;
"#;

const RESOLVE_SCRIPT: &str = r#"
    def s = ctx._source;
    if (s.domain == null) { ctx.op = 'noop'; return; }
    s.dns_pending_until = null;
    s.next_resolve_at = params.next_resolve_at;
    def before = s.status;
    if (params.completed) {
        s.last_checked_at = params.now;
        def nextCdn = params.cdn;
        if (nextCdn != null && (nextCdn.status == 'none' || nextCdn.status == 'unknown') && !Boolean.TRUE.equals(nextCdn.is_cdn) && nextCdn.provider == null && s.cdn != null && (Boolean.TRUE.equals(s.cdn.is_cdn) || s.cdn.status == 'confirmed' || s.cdn.status == 'likely' || s.cdn.status == 'suspected' || s.cdn.status == 'expired')) {
            def expired = new HashMap(s.cdn);
            expired.status = 'expired';
            expired.is_cdn = false;
            expired.range_revision = nextCdn.range_revision;
            expired.rule_revision = nextCdn.rule_revision;
            expired.web_ruleset_revision = nextCdn.web_ruleset_revision;
            expired.evaluated_at = nextCdn.evaluated_at;
            nextCdn = expired;
        }
        if (params.resolved) {
            if (s.status != 'excluded') { s.status = 'resolved'; }
            s.unresolved_streak = 0; s.last_resolved_at = params.now;
            s.addresses = params.addresses; s.cname = params.cname; s.cdn_cname_reversed = params.cdn_cname_reversed;
            s.in_authorized_network = params.authorized;
            if (nextCdn != null) { s.cdn = nextCdn; }
            s.cdn_fronting = params.cdn_fronting != null ? params.cdn_fronting : 'none';
            if (params.authorized && s.next_scan_at == null) { s.next_scan_at = params.now; }
        } else {
            s.unresolved_streak = s.unresolved_streak == null ? 1 : s.unresolved_streak + 1;
            s.addresses = new ArrayList(); s.cname = null; s.cdn_cname_reversed = null; s.in_authorized_network = false;
            if (nextCdn != null) { s.cdn = nextCdn; }
            s.cdn_fronting = 'none';
            if (s.unresolved_streak >= 3 && s.status != 'excluded') { s.status = 'unresolved'; }
        }
    }
    if (s.status != before) { s.status_changed_at = params.now; }
    s.updated_at = params.now;
"#;

const PORT_SCRIPT: &str = r#"
    def s = ctx._source;
    if (s.domain == null) { ctx.op = 'noop'; return; }
    s.port_pending_until = null;
    s[params.next_field] = params.next_scan_at;
    if (params.completed) { s.last_scanned_at = params.now; }
    s.updated_at = params.now;
"#;

fn mapping() -> Value {
    json!({
        "dynamic": "strict",
        "_meta": {"application": "network-mapping", "schema_version": ASSET_SCHEMA_VERSION,
                  "purpose": "domain discovery assets (authoritative)"},
        "properties": {
            "tenant_id": {"type": "keyword"}, "scope_id": {"type": "keyword"},
            "owner_id": {"type": "integer"},
            "domain": {"type": "keyword"}, "domain_reversed": {"type": "keyword"},
            "labels": {"type": "keyword"}, "suffix": {"type": "keyword"},
            "status": {"type": "keyword"}, "sources": {"type": "keyword"},
            "confidence": {"type": "short"}, "depth": {"type": "byte"},
            "first_seen_at": {"type": "date"}, "last_seen_at": {"type": "date"},
            "last_checked_at": {"type": "date"}, "last_resolved_at": {"type": "date"},
            "last_scanned_at": {"type": "date"}, "unresolved_streak": {"type": "short"},
            "addresses": {"type": "ip"}, "cname": {"type": "keyword"},
            "cdn_cname_reversed": {"type": "keyword"},
            "in_authorized_network": {"type": "boolean"},
            "cdn": crate::cdn::mapping(),
            "cdn_fronting": {"type": "keyword"},
            "dns_task_id": {"type": "keyword"}, "port_task_id": {"type": "keyword"},
            "next_resolve_at": {"type": "date"}, "dns_pending_until": {"type": "date"},
            "next_scan_at": {"type": "date"}, "port_pending_until": {"type": "date"},
            "next_scan_ipv4_at": {"type": "date"}, "next_scan_ipv6_at": {"type": "date"},
            "updated_at": {"type": "date"}, "status_changed_at": {"type": "date"}
        }
    })
}

fn port_due_field(family: PortScanFamily) -> &'static str {
    match family {
        PortScanFamily::V4 => "next_scan_ipv4_at",
        PortScanFamily::V6 => "next_scan_ipv6_at",
    }
}

pub(crate) fn reversed_domain(domain: &str) -> String {
    let mut labels: Vec<&str> = domain.split('.').collect();
    labels.reverse();
    let mut reversed = labels.join(".");
    reversed.push('.');
    reversed
}

fn asset_id(scope: Uuid, domain: &str) -> String {
    format!("{scope}:{domain}")
}

fn push_line(body: &mut String, value: &Value) {
    body.push_str(&value.to_string());
    body.push('\n');
}

/// Outcome of a bulk upsert: names that did not exist before in this scope.
#[derive(Debug, Default)]
pub(crate) struct UpsertOutcome {
    pub created: Vec<String>,
    pub updated: usize,
    pub failed: usize,
}

impl ElasticsearchService {
    pub(crate) fn domain_asset_index(&self) -> String {
        format!("{}-domain-asset-v1", self.inner.config.dns_record_index)
    }

    pub(crate) async fn ensure_domain_asset_index(&self) -> Result<(), String> {
        if !self.enabled() {
            return Err("domain asset storage unavailable".into());
        }
        if self.inner.domain_asset_index_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let index = self.domain_asset_index();
        self.ensure_named_index(
            &index,
            &json!({"settings": scan_index_settings(self.inner.config.scan_number_of_replicas),
                    "mappings": mapping()}),
        )
        .await?;
        // Additive fields for indices created by an older build.
        self.ensure_named_index_mapping(&index, &json!({"properties": mapping()["properties"]}))
            .await?;
        self.inner
            .domain_asset_index_ready
            .store(true, Ordering::Release);
        Ok(())
    }

    async fn domain_asset_bulk(&self, body: &str) -> Result<Value, String> {
        let result = self
            .send_bulk_with_retry(
                &format!("/{}/_bulk?refresh=wait_for", self.domain_asset_index()),
                body,
                false,
            )
            .await?;
        Ok(result)
    }

    /// Scripted upsert: unions sources, keeps the earliest first-seen and the
    /// smallest depth, recomputes confidence. Returns which names were new.
    pub(crate) async fn upsert_domain_assets(
        &self,
        scope: Uuid,
        owner: i32,
        assets: &[AssetUpsert],
    ) -> Result<UpsertOutcome, String> {
        self.ensure_domain_asset_index().await?;
        let now = Utc::now();
        let weights = source_weights();
        let mut outcome = UpsertOutcome::default();
        for chunk in assets.chunks(BULK_CHUNK) {
            let mut body = String::new();
            for asset in chunk {
                push_line(
                    &mut body,
                    &json!({"update": {"_id": asset_id(scope, &asset.domain), "retry_on_conflict": 5}}),
                );
                let labels: Vec<&str> = asset.domain.split('.').collect();
                push_line(
                    &mut body,
                    &json!({
                        "scripted_upsert": true,
                        "upsert": {},
                        "script": {"lang": "painless", "source": format!("{UPSERT_SCRIPT}{CONFIDENCE}"), "params": {
                            "scope_id": scope, "owner_id": owner, "domain": asset.domain,
                            "reversed": reversed_domain(&asset.domain), "labels": labels,
                            "suffix": asset.suffix, "status": if asset.excluded { "excluded" } else { "candidate" },
                            "source": asset.source, "depth": asset.depth, "now": now, "weights": weights,
                        }}
                    }),
                );
            }
            let result = self.domain_asset_bulk(&body).await?;
            for (item, asset) in result["items"].as_array().into_iter().flatten().zip(chunk) {
                match item.pointer("/update/result").and_then(Value::as_str) {
                    Some("created") => outcome.created.push(asset.domain.clone()),
                    Some(_) => outcome.updated += 1,
                    None => outcome.failed += 1,
                }
            }
        }
        if outcome.failed > 0 {
            warn!(event = "DomainAssetUpsertPartial", scope = %scope, failed = outcome.failed);
        }
        Ok(outcome)
    }

    /// Writes DNS verification outcomes. `completed=false` (task failed or was
    /// cancelled) only releases the pending marker and schedules a retry.
    pub(crate) async fn reconcile_domain_resolutions(
        &self,
        scope: Uuid,
        resolutions: &[DnsResolution],
        completed: bool,
        next_resolve_at: DateTime<Utc>,
    ) -> Result<(), String> {
        self.ensure_domain_asset_index().await?;
        let now = Utc::now();
        let weights = source_weights();
        for chunk in resolutions.chunks(BULK_CHUNK) {
            let mut body = String::new();
            for item in chunk {
                push_line(
                    &mut body,
                    &json!({"update": {"_id": asset_id(scope, &item.domain), "retry_on_conflict": 5}}),
                );
                push_line(
                    &mut body,
                    &json!({"script": {"lang": "painless", "source": format!("{RESOLVE_SCRIPT}{CONFIDENCE}"), "params": {
                        "now": now, "next_resolve_at": next_resolve_at, "completed": completed,
                        "resolved": item.resolved(), "addresses": item.addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
                        "cname": item.cname,
                        "cdn_cname_reversed": item.cname.as_deref().map(crate::cdn::reversed_cdn_name),
                        "authorized": item.authorized, "weights": weights,
                        "cdn": item.cdn, "cdn_fronting": item.cdn_fronting,
                    }}}),
                );
            }
            // Missing documents (scope deleted meanwhile) surface as item errors; ignore them.
            self.domain_asset_bulk(&body).await?;
        }
        Ok(())
    }

    pub(crate) async fn reconcile_domain_port_scans(
        &self,
        scope: Uuid,
        domains: &[String],
        family: PortScanFamily,
        completed: bool,
        next_scan_at: DateTime<Utc>,
    ) -> Result<(), String> {
        self.ensure_domain_asset_index().await?;
        let now = Utc::now();
        for chunk in domains.chunks(BULK_CHUNK) {
            let mut body = String::new();
            for domain in chunk {
                push_line(
                    &mut body,
                    &json!({"update": {"_id": asset_id(scope, domain), "retry_on_conflict": 5}}),
                );
                push_line(
                    &mut body,
                    &json!({"script": {"lang": "painless", "source": PORT_SCRIPT, "params": {
                        "now": now, "next_field": port_due_field(family), "next_scan_at": next_scan_at, "completed": completed,
                    }}}),
                );
            }
            self.domain_asset_bulk(&body).await?;
        }
        Ok(())
    }

    /// Partial update marking assets as handed to a scanner task.
    pub(crate) async fn mark_domain_assets_pending(
        &self,
        scope: Uuid,
        domains: &[String],
        family: Option<PortScanFamily>,
        task_id: &str,
        pending_until: DateTime<Utc>,
    ) -> Result<(), String> {
        let (task_field, pending_field) = match family {
            None => ("dns_task_id", "dns_pending_until"),
            Some(family) => ("port_task_id", port_due_field(family)),
        };
        let mut body = String::new();
        for domain in domains {
            push_line(
                &mut body,
                &json!({"update": {"_id": asset_id(scope, domain), "retry_on_conflict": 5}}),
            );
            push_line(
                &mut body,
                &json!({"doc": {task_field: task_id, pending_field: pending_until}}),
            );
        }
        if body.is_empty() {
            return Ok(());
        }
        self.domain_asset_bulk(&body).await.map(|_| ())
    }

    /// Makes the given assets due for DNS verification immediately.
    pub(crate) async fn requeue_domain_resolutions(
        &self,
        scope: Uuid,
        domains: &[String],
    ) -> Result<usize, String> {
        self.ensure_domain_asset_index().await?;
        let mut body = String::new();
        for domain in domains {
            push_line(
                &mut body,
                &json!({"update": {"_id": asset_id(scope, domain), "retry_on_conflict": 5}}),
            );
            push_line(
                &mut body,
                &json!({"doc": {"next_resolve_at": Utc::now(), "dns_pending_until": null}}),
            );
        }
        if body.is_empty() {
            return Ok(0);
        }
        let result = self.domain_asset_bulk(&body).await?;
        Ok(result["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|item| {
                item.pointer("/update/status")
                    .and_then(Value::as_u64)
                    .is_some_and(|status| status < 300)
            })
            .count())
    }

    /// Oldest-due assets that need DNS verification.
    pub(crate) async fn due_domain_resolutions(
        &self,
        scope: Uuid,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        self.ensure_domain_asset_index().await?;
        let result = self
            .domain_asset_search(&json!({
                "size": limit, "_source": ["domain"], "track_total_hits": false,
                "query": {"bool": {
                    "filter": [{"term": {"scope_id": scope}}, {"range": {"next_resolve_at": {"lte": "now"}}}],
                    "must_not": [{"term": {"status": "excluded"}}, {"range": {"dns_pending_until": {"gt": "now"}}}]
                }},
                "sort": [{"next_resolve_at": "asc"}, {"domain": "asc"}]
            }))
            .await?;
        Ok(hits(&result)
            .filter_map(|hit| hit.pointer("/_source/domain").and_then(Value::as_str))
            .map(str::to_owned)
            .collect())
    }

    /// Resolved assets inside authorized networks whose port scan is due.
    pub(crate) async fn due_domain_port_scans(
        &self,
        scope: Uuid,
        family: PortScanFamily,
        limit: usize,
    ) -> Result<Vec<(String, Vec<String>)>, String> {
        self.ensure_domain_asset_index().await?;
        let next_field = port_due_field(family);
        // Elasticsearch indexes IPv4 as IPv4-mapped IPv6. Filter by family before paging.
        let addresses = match family {
            PortScanFamily::V4 => json!({"term": {"addresses": "0.0.0.0/0"}}),
            PortScanFamily::V6 => json!({"bool": {"should": [
                {"range": {"addresses": {"lt": "::ffff:0:0"}}},
                {"range": {"addresses": {"gt": "::ffff:ffff:ffff"}}}
            ], "minimum_should_match": 1}}),
        };
        let result = self
            .domain_asset_search(&json!({
                "size": limit, "_source": ["domain", "addresses"], "track_total_hits": false,
                "query": {"bool": {
                    "filter": [{"term": {"scope_id": scope}}, {"term": {"status": "resolved"}},
                               {"term": {"in_authorized_network": true}},
                               addresses,
                               {"bool": {"should": [
                                   {"range": {next_field: {"lte": "now"}}},
                                   {"bool": {
                                       "filter": [{"range": {"next_scan_at": {"lte": "now"}}}],
                                       "must_not": [{"exists": {"field": next_field}}]
                                   }}
                               ], "minimum_should_match": 1}}],
                    "must_not": [{"range": {"port_pending_until": {"gt": "now"}}}]
                }},
                "sort": [{next_field: {"order": "asc", "missing": "_first"}},
                         {"next_scan_at": "asc"}, {"domain": "asc"}]
            }))
            .await?;
        Ok(hits(&result)
            .filter_map(|hit| {
                let domain = hit.pointer("/_source/domain")?.as_str()?.to_owned();
                let addresses = hit
                    .pointer("/_source/addresses")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                Some((domain, addresses))
            })
            .collect())
    }

    /// Marks assets nobody has seen for `days` and that never resolved (or
    /// stopped resolving) as `stale` (plan §6.4). Asynchronous by-query update.
    pub(crate) async fn mark_stale_assets(&self, scope: Uuid, days: u16) -> Result<(), String> {
        self.domain_asset_by_query(
            "_update_by_query",
            &json!({
                "query": {"bool": {
                    "filter": [{"term": {"scope_id": scope}},
                               {"range": {"last_seen_at": {"lt": format!("now-{days}d")}}}],
                    "must_not": [{"terms": {"status": ["resolved", "excluded", "stale"]}}]
                }},
                "script": {"lang": "painless",
                           "source": "ctx._source.status = 'stale'; ctx._source.status_changed_at = params.now; ctx._source.updated_at = params.now;",
                           "params": {"now": Utc::now()}}
            }),
        )
        .await
    }

    /// One page of stored HTTP bodies `(endpoint_key, ip, body)` of current
    /// endpoints inside `networks`, ordered by `endpoint_key`; `after` is the
    /// last key of the previous page.
    pub(crate) async fn http_bodies_in_networks(
        &self,
        networks: &[String],
        after: Option<&str>,
        size: usize,
    ) -> Result<Vec<(String, String, String)>, String> {
        if networks.is_empty() {
            return Ok(Vec::new());
        }
        let mut body = json!({
            "size": size, "track_total_hits": false,
            "query": {"bool": {"filter": [
                {"term": {"scope_type": "global"}}, {"term": {"scope_id": 0}},
                {"exists": {"field": "http_body"}},
                {"bool": {"should": networks.iter().map(|net| json!({"term": {"ip": net}})).collect::<Vec<_>>(),
                          "minimum_should_match": 1}}
            ]}},
            "sort": [{"endpoint_key": "asc"}], "_source": ["ip", "http_body", "endpoint_key"]
        });
        if let Some(after) = after {
            body["search_after"] = json!([after]);
        }
        let result = self
            .scan_query(ScanQueryIndex::CurrentEndpoints, &body)
            .await?;
        Ok(result
            .pointer("/hits/hits")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|hit| {
                let source = &hit["_source"];
                Some((
                    source["endpoint_key"].as_str()?.to_owned(),
                    source["ip"].as_str().unwrap_or_default().to_owned(),
                    source["http_body"].as_str()?.to_owned(),
                ))
            })
            .collect())
    }

    /// Domains first seen in `(since, until]` and domains that stopped
    /// resolving in the window after having resolved before, each as
    /// `(total, newest `sample` domains)`; drives change notifications.
    pub(crate) async fn domain_changes(
        &self,
        scope: Uuid,
        since: DateTime<Utc>,
        until: DateTime<Utc>,
        sample: usize,
    ) -> Result<(Changed, Changed), String> {
        let window = |field: &str| json!({"range": {field: {"gt": since, "lte": until}}});
        let new = json!({"bool": {
            "filter": [{"term": {"scope_id": scope}}, window("first_seen_at")],
            "must_not": [{"term": {"status": "excluded"}}]
        }});
        let gone = json!({"bool": {"filter": [
            {"term": {"scope_id": scope}}, window("status_changed_at"),
            {"terms": {"status": ["unresolved", "stale"]}},
            {"exists": {"field": "last_resolved_at"}},
            {"range": {"first_seen_at": {"lte": since}}}
        ]}});
        let mut sections = Vec::with_capacity(2);
        for (query, sort) in [(new, "first_seen_at"), (gone, "status_changed_at")] {
            let result = self
                .domain_asset_search(&json!({
                    "size": sample, "track_total_hits": true, "query": query,
                    "sort": [{sort: "desc"}, {"domain": "asc"}], "_source": ["domain"]
                }))
                .await?;
            let total = result
                .pointer("/hits/total/value")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let domains = result
                .pointer("/hits/hits")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|hit| hit.pointer("/_source/domain").and_then(Value::as_str))
                .map(str::to_owned)
                .collect();
            sections.push((total, domains));
        }
        let gone = sections.pop().unwrap_or_default();
        let new = sections.pop().unwrap_or_default();
        Ok((new, gone))
    }

    /// Removes the (isolated, test-only) asset index.
    #[cfg(test)]
    pub(crate) async fn drop_test_domain_asset_index(&self) {
        let _ = self
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{}", self.domain_asset_index()),
                |r| r,
            )
            .await;
    }

    pub(crate) async fn domain_asset_search(&self, body: &Value) -> Result<Value, String> {
        self.ensure_domain_asset_index().await?;
        let result = self
            .send_json_request(
                ElasticsearchOperation::AssetSearch,
                Method::POST,
                &format!("/{}/_search", self.domain_asset_index()),
                |request| request.json(body),
            )
            .await?;
        validate_scan_search_response(&result)?;
        Ok(result)
    }

    pub(crate) async fn domain_asset_get(
        &self,
        scope: Uuid,
        domain: &str,
    ) -> Result<Option<Value>, String> {
        self.ensure_domain_asset_index().await?;
        let response = self
            .send_request(
                ElasticsearchOperation::AssetSearch,
                Method::GET,
                &format!(
                    "/{}/_doc/{}",
                    self.domain_asset_index(),
                    percent_encoding::utf8_percent_encode(
                        &asset_id(scope, domain),
                        percent_encoding::NON_ALPHANUMERIC
                    )
                ),
                |request| request,
            )
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(response_error(response).await);
        }
        let mut document = response_json(response).await?;
        Ok(Some(document["_source"].take()))
    }

    /// Asynchronous `_update_by_query`/`_delete_by_query`; returns the ES task id.
    async fn domain_asset_by_query(&self, action: &str, body: &Value) -> Result<(), String> {
        self.ensure_domain_asset_index().await?;
        self.send_json_request(
            ElasticsearchOperation::BulkWrite,
            Method::POST,
            &format!(
                "/{}/{action}?conflicts=proceed&wait_for_completion=false&slices=auto",
                self.domain_asset_index()
            ),
            |request| request.json(body),
        )
        .await
        .map(|_| ())
    }

    pub(crate) async fn delete_scope_domain_assets(&self, scope: Uuid) -> Result<(), String> {
        self.domain_asset_by_query(
            "_delete_by_query",
            &json!({"query": {"term": {"scope_id": scope}}}),
        )
        .await
    }

    /// Re-evaluates exclusion after a scope edit: names matching an exclusion
    /// or whose in-scope suffix was removed (revoked related root) become
    /// `excluded`; excluded names that are allowed again restart resolution.
    pub(crate) async fn apply_domain_exclusions(
        &self,
        scope: Uuid,
        excluded: &BTreeSet<String>,
        suffixes: &BTreeSet<String>,
    ) -> Result<(), String> {
        let mut matches: Vec<Value> = excluded
            .iter()
            .flat_map(|name| {
                [
                    json!({"term": {"domain": name}}),
                    json!({"prefix": {"domain_reversed": reversed_domain(name)}}),
                ]
            })
            .collect();
        // Network-matched names have an empty suffix and stay untouched.
        let orphaned = json!({"bool": {
            "filter": [{"exists": {"field": "suffix"}}],
            "must_not": [{"term": {"suffix": ""}}, {"terms": {"suffix": suffixes}}]
        }});
        matches.push(orphaned);
        self.domain_asset_by_query("_update_by_query", &json!({
            "query": {"bool": {"filter": [{"term": {"scope_id": scope}}],
                "should": matches.clone(), "minimum_should_match": 1,
                "must_not": [{"term": {"status": "excluded"}}]}},
            "script": {"lang": "painless", "source": "ctx._source.status = 'excluded'; ctx._source.status_changed_at = params.now; ctx._source.updated_at = params.now;",
                       "params": {"now": Utc::now()}}
        }))
        .await?;
        self.domain_asset_by_query("_update_by_query", &json!({
            "query": {"bool": {"filter": [{"term": {"scope_id": scope}}, {"term": {"status": "excluded"}}],
                "must_not": matches}},
            "script": {"lang": "painless",
                       "source": "ctx._source.status = 'candidate'; ctx._source.status_changed_at = params.now; ctx._source.next_resolve_at = params.now; ctx._source.updated_at = params.now;",
                       "params": {"now": Utc::now()}}
        }))
        .await
    }

    /// Excludes (`true`) or restores (`false`) every asset whose matching
    /// suffix is exactly `root` — used when a related root is revoked/admitted.
    pub(crate) async fn set_suffix_excluded(
        &self,
        scope: Uuid,
        root: &str,
        excluded: bool,
    ) -> Result<(), String> {
        let source = if excluded {
            "ctx._source.status = 'excluded'; ctx._source.status_changed_at = params.now;"
        } else {
            "ctx._source.status = 'candidate'; ctx._source.status_changed_at = params.now; ctx._source.next_resolve_at = params.now;"
        };
        let mut must_not = vec![];
        if excluded {
            must_not.push(json!({"term": {"status": "excluded"}}));
        }
        let mut filter = vec![
            json!({"term": {"scope_id": scope}}),
            json!({"term": {"suffix": root}}),
        ];
        if !excluded {
            filter.push(json!({"term": {"status": "excluded"}}));
        }
        self.domain_asset_by_query(
            "_update_by_query",
            &json!({
                "query": {"bool": {"filter": filter, "must_not": must_not}},
                "script": {"lang": "painless",
                           "source": format!("{source} ctx._source.updated_at = params.now;"),
                           "params": {"now": Utc::now()}}
            }),
        )
        .await
    }

    /// One page of scope assets that may feed back new names: not excluded and
    /// shallower than `below_depth`. Keyset pagination by domain.
    pub(crate) async fn feedback_origins(
        &self,
        scope: Uuid,
        below_depth: u8,
        after: Option<&str>,
        size: usize,
    ) -> Result<Vec<(String, u8)>, String> {
        self.ensure_domain_asset_index().await?;
        let mut body = json!({
            "size": size, "_source": ["domain", "depth"], "track_total_hits": false,
            "query": {"bool": {"filter": [
                {"term": {"scope_id": scope}}, {"range": {"depth": {"lt": below_depth}}}
            ], "must_not": [{"term": {"status": "excluded"}}]}},
            "sort": [{"domain": "asc"}]
        });
        if let Some(after) = after {
            body["search_after"] = json!([after]);
        }
        let result = self.domain_asset_search(&body).await?;
        Ok(hits(&result)
            .filter_map(|hit| {
                Some((
                    hit.pointer("/_source/domain")?.as_str()?.to_owned(),
                    hit.pointer("/_source/depth")?.as_u64()? as u8,
                ))
            })
            .collect())
    }

    /// Reference edges (`CNAME`/`NS`/`MX`/`SRV`/`SOA`/`TXT`/`HTTPS`/`SVCB`)
    /// currently published by `domains`: (owner domain, type, target, value).
    pub(crate) async fn current_reference_records(
        &self,
        domains: &[String],
        view: &str,
    ) -> Result<Vec<(String, String, Option<String>, String)>, String> {
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        let mut edges = Vec::new();
        let mut after: Option<Value> = None;
        loop {
            let mut body = json!({
                "size": 2000, "track_total_hits": false,
                "_source": ["domain", "record_type", "target_domain", "value"],
                "query": {"bool": {"filter": [
                    {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                    {"term": {"dns_view_id": view}}, {"terms": {"domain": domains}},
                    {"terms": {"record_type": ["CNAME", "NS", "MX", "SRV", "SOA", "TXT", "HTTPS", "SVCB"]}}
                ]}},
                "sort": [{"domain": "asc"}, {"record_type": "asc"}, {"value": "asc"}]
            });
            if let Some(after) = after.take() {
                body["search_after"] = after;
            }
            let result = self
                .send_json_request(
                    ElasticsearchOperation::DomainFilter,
                    Method::POST,
                    &format!("/{}/_search", self.inner.config.dns_record_index),
                    |request| request.json(&body),
                )
                .await?;
            validate_scan_search_response(&result)?;
            let page: Vec<&Value> = hits(&result).collect();
            for hit in &page {
                let source = &hit["_source"];
                if let (Some(domain), Some(kind)) =
                    (source["domain"].as_str(), source["record_type"].as_str())
                {
                    edges.push((
                        domain.to_owned(),
                        kind.to_owned(),
                        source["target_domain"].as_str().map(str::to_owned),
                        source["value"].as_str().unwrap_or_default().to_owned(),
                    ));
                }
            }
            after = page.last().and_then(|hit| hit.get("sort").cloned());
            if page.len() < 2000 || edges.len() > 200_000 {
                break;
            }
        }
        Ok(edges)
    }

    /// A/AAAA addresses currently known for exact `names`.
    pub(crate) async fn current_name_addresses(
        &self,
        names: &[String],
        view: &str,
    ) -> Result<BTreeMap<String, Vec<std::net::IpAddr>>, String> {
        let mut found: BTreeMap<String, Vec<std::net::IpAddr>> = BTreeMap::new();
        for chunk in names.chunks(1000) {
            let result = self
                .send_json_request(
                    ElasticsearchOperation::DomainFilter,
                    Method::POST,
                    &format!("/{}/_search", self.inner.config.dns_record_index),
                    |request| {
                        request.json(&json!({
                            "size": 10000, "track_total_hits": false, "_source": ["domain", "ip"],
                            "query": {"bool": {"filter": [
                                {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                                {"term": {"dns_view_id": view}}, {"terms": {"domain": chunk}},
                                {"terms": {"record_type": ["A", "AAAA"]}}
                            ]}}
                        }))
                    },
                )
                .await?;
            validate_scan_search_response(&result)?;
            for hit in hits(&result) {
                if let (Some(domain), Some(ip)) = (
                    hit.pointer("/_source/domain").and_then(Value::as_str),
                    hit.pointer("/_source/ip")
                        .and_then(Value::as_str)
                        .and_then(|ip| ip.parse().ok()),
                ) {
                    found.entry(domain.to_owned()).or_default().push(ip);
                }
            }
        }
        Ok(found)
    }

    /// Distinct certificate names (`tls_names`) of current endpoints inside
    /// `networks` (CIDR strings), at most `limit`; true = truncated.
    pub(crate) async fn certificate_names_in_networks(
        &self,
        networks: &[String],
        limit: usize,
    ) -> Result<(Vec<(String, String)>, bool), String> {
        if networks.is_empty() {
            return Ok((Vec::new(), false));
        }
        let network_filters: Vec<Value> = networks
            .iter()
            .map(|network| json!({"term": {"ip": network}}))
            .collect();
        self.certificate_names(
            json!({"bool": {
                "filter": [
                    {"term": {"scope_type": "global"}}, {"term": {"scope_id": 0}},
                    {"bool": {"should": network_filters, "minimum_should_match": 1}}
                ],
                "must_not": [{"term": {"cdn.is_cdn": true}}]
            }}),
            limit,
        )
        .await
    }

    /// Distinct certificate names of the current endpoints a search filter
    /// matches inside the given data scope (the scope owner's view).
    pub(crate) async fn certificate_names_for_filter(
        &self,
        scope_type: &str,
        scope_id: i32,
        filter: Value,
        limit: usize,
    ) -> Result<(Vec<(String, String)>, bool), String> {
        let mut took = 0;
        let (filter, _) = self
            .resolve_search_filter(scope_type, scope_id, filter, &mut took)
            .await?;
        self.certificate_names(scoped_asset_query(scope_type, scope_id, filter), limit)
            .await
    }

    /// `(name, sample ip)` per distinct `tls_names` value of the endpoints `query` matches.
    async fn certificate_names(
        &self,
        query: Value,
        limit: usize,
    ) -> Result<(Vec<(String, String)>, bool), String> {
        let mut names: Vec<(String, String)> = Vec::new();
        let mut after: Option<Value> = None;
        loop {
            let mut composite =
                json!({"size": 1000, "sources": [{"name": {"terms": {"field": "tls_names"}}}]});
            if let Some(after) = after.take() {
                composite["after"] = after;
            }
            let result = self
                .scan_query(
                    ScanQueryIndex::CurrentEndpoints,
                    &json!({
                        "size": 0, "track_total_hits": false, "query": query,
                        "aggs": {"names": {"composite": composite, "aggs": {
                            "sample": {"top_hits": {"size": 1, "_source": ["ip"]}}
                        }}}
                    }),
                )
                .await?;
            let buckets = result
                .pointer("/aggregations/names/buckets")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for bucket in &buckets {
                if let Some(name) = bucket.pointer("/key/name").and_then(Value::as_str) {
                    let sample = bucket
                        .pointer("/sample/hits/hits/0/_source/ip")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    names.push((name.to_owned(), sample.to_owned()));
                }
            }
            after = result.pointer("/aggregations/names/after_key").cloned();
            if buckets.len() < 1000 || after.is_none() {
                break;
            }
            if names.len() >= limit {
                names.truncate(limit);
                return Ok((names, true));
            }
        }
        Ok((names, false))
    }

    /// A/AAAA/CNAME records last written by one scanner task — the hits of an
    /// enumeration task, whose names are unknown to the server beforehand.
    pub(crate) async fn task_domain_records(
        &self,
        task_public_id: &str,
        view: &str,
    ) -> Result<Vec<Value>, String> {
        let mut records = Vec::new();
        let mut after: Option<Value> = None;
        loop {
            let mut body = json!({
                "size": 5000, "track_total_hits": false,
                "_source": ["domain", "record_type", "ip", "target_domain", "value"],
                "query": {"bool": {"filter": [
                    {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                    {"term": {"dns_view_id": view}}, {"term": {"last_task_id": task_public_id}},
                    {"terms": {"record_type": ["A", "AAAA", "CNAME", "PTR"]}}
                ]}},
                "sort": [{"domain": "asc"}, {"record_type": "asc"}, {"value": "asc"}]
            });
            if let Some(after) = after.take() {
                body["search_after"] = after;
            }
            let result = self
                .send_json_request(
                    ElasticsearchOperation::DomainFilter,
                    Method::POST,
                    &format!("/{}/_search", self.inner.config.dns_record_index),
                    |request| request.json(&body),
                )
                .await?;
            validate_scan_search_response(&result)?;
            let page: Vec<Value> = hits(&result).cloned().collect();
            let full = page.len() == 5000;
            after = page.last().and_then(|hit| hit.get("sort").cloned());
            records.extend(page.into_iter().map(|mut hit| hit["_source"].take()));
            if !full || records.len() >= 500_000 {
                break;
            }
        }
        Ok(records)
    }

    /// Current A/AAAA/CNAME records for `domains` seen at or after `since_ms`.
    pub(crate) async fn current_domain_records(
        &self,
        domains: &[String],
        view: &str,
        since_ms: i64,
    ) -> Result<Vec<Value>, String> {
        if domains.is_empty() {
            return Ok(Vec::new());
        }
        let mut records = Vec::new();
        let mut after: Option<Value> = None;
        loop {
            let mut body = json!({
                "size": 5000, "track_total_hits": false,
                "_source": ["domain", "record_type", "ip", "target_domain"],
                "query": {"bool": {"filter": [
                    {"term": {"tenant_id": "default"}}, {"term": {"state": "active"}},
                    {"term": {"dns_view_id": view}}, {"terms": {"domain": domains}},
                    {"terms": {"record_type": ["A", "AAAA", "CNAME"]}},
                    {"range": {"last_seen_ms": {"gte": since_ms}}}
                ]}},
                "sort": [{"domain": "asc"}, {"record_type": "asc"}, {"value": "asc"}]
            });
            if let Some(after) = after.take() {
                body["search_after"] = after;
            }
            let result = self
                .send_json_request(
                    ElasticsearchOperation::DomainFilter,
                    Method::POST,
                    &format!("/{}/_search", self.inner.config.dns_record_index),
                    |request| request.json(&body),
                )
                .await?;
            validate_scan_search_response(&result)?;
            let page: Vec<Value> = hits(&result).cloned().collect();
            let full = page.len() == 5000;
            after = page.last().and_then(|hit| hit.get("sort").cloned());
            records.extend(page.into_iter().map(|mut hit| hit["_source"].take()));
            if !full || records.len() > 200_000 {
                break;
            }
        }
        Ok(records)
    }
}

fn hits(result: &Value) -> impl Iterator<Item = &Value> {
    result
        .pointer("/hits/hits")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reversed_domains_support_suffix_prefix_queries() {
        assert_eq!(reversed_domain("a.b.example.com"), "com.example.b.a.");
        let suffix = reversed_domain("example.com");
        assert!(reversed_domain("x.example.com").starts_with(&suffix));
        assert!(!reversed_domain("badexample.com").starts_with(&suffix));
    }

    #[test]
    fn mapping_is_strict_and_covers_scheduler_fields() {
        let mapping = mapping();
        assert_eq!(mapping["dynamic"], "strict");
        for field in [
            "next_resolve_at",
            "dns_pending_until",
            "next_scan_at",
            "next_scan_ipv4_at",
            "next_scan_ipv6_at",
            "port_pending_until",
            "domain_reversed",
            "cdn",
            "cdn_fronting",
        ] {
            assert!(mapping["properties"].get(field).is_some(), "{field}");
        }
    }

    async fn refresh(service: &ElasticsearchService, index: &str) {
        service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::POST,
                &format!("/{index}/_refresh"),
                |r| r,
            )
            .await
            .unwrap();
    }

    async fn status_of(service: &ElasticsearchService, scope: Uuid, domain: &str) -> Value {
        service
            .domain_asset_get(scope, domain)
            .await
            .unwrap()
            .unwrap()
    }

    async fn search_count(service: &ElasticsearchService, scope: Uuid, query: &str) -> u64 {
        let filter = crate::domain_scope::query::compile(query).unwrap();
        let result = service
            .domain_asset_search(&json!({"size": 0, "track_total_hits": true,
                "query": {"bool": {"filter": [{"term": {"scope_id": scope}}, filter]}}}))
            .await
            .unwrap();
        result
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap()
    }

    /// Polls asynchronous by-query updates until `check` holds (max ~15s).
    async fn eventually<F, Fut>(mut check: F)
    where
        F: FnMut() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        for _ in 0..30 {
            if check().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("condition not reached");
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_domain_asset_lifecycle_scripts_and_queries() {
        use crate::domain_scope::{AssetUpsert, DnsResolution};
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let record_index = config.dns_record_index.clone();
        let service = ElasticsearchService::new(config).unwrap();
        let asset_index = service.domain_asset_index();
        let scope = Uuid::now_v7();
        let asset = |domain: &str, source: &str, excluded: bool| AssetUpsert {
            domain: domain.into(),
            suffix: "example.com".into(),
            source: source.into(),
            depth: 1,
            excluded,
        };
        let outcome = async {
            // Upsert creates, then merges sources/depth and recomputes confidence.
            let first = service
                .upsert_domain_assets(
                    scope,
                    7,
                    &[
                        asset("a.example.com", "ct_crtsh", false),
                        asset("b.example.com", "ct_crtsh", false),
                        asset("c.example.com", "ct_crtsh", true),
                    ],
                )
                .await
                .unwrap();
            assert_eq!(first.created.len(), 3);
            let mut seed = asset("a.example.com", "seed", false);
            seed.depth = 0;
            let second = service
                .upsert_domain_assets(scope, 7, &[seed])
                .await
                .unwrap();
            assert!(second.created.is_empty() && second.updated == 1);
            let a = status_of(&service, scope, "a.example.com").await;
            assert_eq!(a["sources"], json!(["ct_crtsh", "seed"]));
            assert_eq!(a["depth"], 0);
            assert_eq!(a["confidence"], 100);
            assert_eq!(a["domain_reversed"], "com.example.a.");
            assert_eq!(
                status_of(&service, scope, "c.example.com").await["status"],
                "excluded"
            );

            // DNS scheduling: excluded names are never due; pending names are skipped.
            let mut due = service.due_domain_resolutions(scope, 10).await.unwrap();
            due.sort();
            assert_eq!(due, vec!["a.example.com", "b.example.com"]);
            service
                .mark_domain_assets_pending(
                    scope,
                    &["a.example.com".into()],
                    None,
                    "task-1",
                    Utc::now() + chrono::Duration::hours(1),
                )
                .await
                .unwrap();
            assert_eq!(
                service.due_domain_resolutions(scope, 10).await.unwrap(),
                vec!["b.example.com"]
            );

            // Real DNS records feed reconciliation.
            service
                .ensure_named_index(&record_index, &dns_record_index_definition(0))
                .await
                .unwrap();
            let now_ms = Utc::now().timestamp_millis();
            for (id, domain, kind, ip, target) in [
                ("1", "a.example.com", "A", Some("203.0.113.5"), None),
                (
                    "2",
                    "a.example.com",
                    "CNAME",
                    None,
                    Some("edge.example.net"),
                ),
                ("3", "zzz.example.com", "A", Some("203.0.113.6"), None),
                ("4", "a.example.com", "AAAA", Some("2001:db8::1"), None),
            ] {
                let mut doc = json!({"tenant_id": "default", "dns_view_id": "system", "domain": domain, "record_type": kind,
                    "value": ip.or(target).unwrap(), "state": "active", "last_seen_ms": now_ms});
                if let Some(ip) = ip {
                    doc["ip"] = json!(ip);
                }
                if let Some(target) = target {
                    doc["target_domain"] = json!(target);
                }
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{record_index}/_doc/{id}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            let domains = vec!["a.example.com".to_owned(), "b.example.com".to_owned()];
            let records = service
                .current_domain_records(&domains, "system", now_ms - 1000)
                .await
                .unwrap();
            assert_eq!(records.len(), 3);
            let scope_config = crate::domain_scope::ScopeConfig {
                domains: ["example.com".into()].into(),
                authorized_cidrs: vec![
                    "203.0.113.0/24".parse().unwrap(),
                    "2001:db8::/32".parse().unwrap(),
                ],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let resolutions: Vec<DnsResolution> =
                crate::domain_scope::scheduler::resolutions(&scope_config, &domains, &records);
            let next = Utc::now() + chrono::Duration::hours(24);
            service
                .reconcile_domain_resolutions(scope, &resolutions, true, next)
                .await
                .unwrap();
            let a = status_of(&service, scope, "a.example.com").await;
            assert_eq!(a["status"], "resolved");
            assert_eq!(a["addresses"], json!(["203.0.113.5", "2001:db8::1"]));
            assert_eq!(a["cname"], "edge.example.net");
            assert_eq!(a["in_authorized_network"], true);
            assert!(a["dns_pending_until"].is_null() && a["next_scan_at"].is_string());
            let b = status_of(&service, scope, "b.example.com").await;
            assert_eq!(
                (b["status"].as_str(), b["unresolved_streak"].as_i64()),
                (Some("candidate"), Some(1))
            );
            assert!(
                service
                    .due_domain_resolutions(scope, 10)
                    .await
                    .unwrap()
                    .is_empty(),
                "next window is in the future"
            );

            // Port scheduling and reconciliation.
            let name = "a.example.com".to_owned();
            for family in [PortScanFamily::V4, PortScanFamily::V6] {
                let ports = service
                    .due_domain_port_scans(scope, family, 10)
                    .await
                    .unwrap();
                assert_eq!(ports[0].0, name);
            }
            service
                .reconcile_domain_port_scans(
                    scope,
                    std::slice::from_ref(&name),
                    PortScanFamily::V4,
                    true,
                    next,
                )
                .await
                .unwrap();
            assert!(
                service
                    .due_domain_port_scans(scope, PortScanFamily::V4, 10)
                    .await
                    .unwrap()
                    .is_empty()
            );
            let v6 = service
                .due_domain_port_scans(scope, PortScanFamily::V6, 10)
                .await
                .unwrap();
            assert_eq!(v6[0].0, name, "IPv4 completion leaves IPv6 due");
            assert!(
                status_of(&service, scope, "a.example.com").await["last_scanned_at"].is_string()
            );

            // Query language against real mappings.
            assert_eq!(
                search_count(&service, scope, "domain = \"*.example.com\"").await,
                3
            );
            assert_eq!(
                search_count(&service, scope, "domain.suffix = example.com").await,
                3
            );
            assert_eq!(
                search_count(&service, scope, "status = resolved AND ip = 203.0.113.0/24").await,
                1
            );
            assert_eq!(
                search_count(&service, scope, "source IN (seed) OR confidence < 50").await,
                3
            );
            assert_eq!(
                search_count(&service, scope, "EXISTS(cname) AND first_seen >= now-1d").await,
                1
            );
            assert_eq!(search_count(&service, scope, "exam").await, 3);

            // Requeue makes a name due again.
            assert_eq!(
                service
                    .requeue_domain_resolutions(scope, &["a.example.com".into()])
                    .await
                    .unwrap(),
                1
            );
            assert_eq!(
                service.due_domain_resolutions(scope, 10).await.unwrap(),
                vec!["a.example.com"]
            );

            // Exclusion edits run asynchronously: b becomes excluded, c is restored.
            service
                .apply_domain_exclusions(
                    scope,
                    &["b.example.com".to_owned()].into(),
                    &["example.com".to_owned()].into(),
                )
                .await
                .unwrap();
            eventually(|| async {
                refresh(&service, &asset_index).await;
                status_of(&service, scope, "b.example.com").await["status"] == "excluded"
                    && status_of(&service, scope, "c.example.com").await["status"] == "candidate"
            })
            .await;

            // Scope purge removes every asset of the scope.
            service.delete_scope_domain_assets(scope).await.unwrap();
            eventually(|| async {
                refresh(&service, &asset_index).await;
                search_count(&service, scope, "").await == 0
            })
            .await;
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        for index in [&asset_index, &record_index] {
            let _ = service
                .send_json_request(
                    ElasticsearchOperation::IndexAdmin,
                    Method::DELETE,
                    &format!("/{index}"),
                    |r| r,
                )
                .await;
        }
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_dns_graph_follows_references_into_assets_and_roots() {
        use crate::domain_scope::{AssetUpsert, feedback};
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let record_index = config.dns_record_index.clone();
        let service = ElasticsearchService::new(config).unwrap();
        let asset_index = service.domain_asset_index();
        let scope = Uuid::now_v7();
        let outcome = async {
            service
                .ensure_named_index(&record_index, &dns_record_index_definition(0))
                .await
                .unwrap();
            let assets: Vec<AssetUpsert> = [("www.example.com", 0), ("deep.example.com", 2)]
                .iter()
                .map(|(domain, depth)| AssetUpsert {
                    domain: (*domain).into(),
                    suffix: "example.com".into(),
                    source: "seed".into(),
                    depth: *depth,
                    excluded: false,
                })
                .collect();
            service
                .upsert_domain_assets(scope, 1, &assets)
                .await
                .unwrap();
            let now_ms = Utc::now().timestamp_millis();
            let records = [
                (
                    "www.example.com",
                    "CNAME",
                    Some("origin.example.com"),
                    "origin.example.com",
                ),
                (
                    "www.example.com",
                    "MX",
                    Some("mx.partner.net"),
                    "mx.partner.net",
                ),
                (
                    "www.example.com",
                    "TXT",
                    None,
                    "v=spf1 include:spf.vendor.org -all",
                ),
                (
                    "deep.example.com",
                    "CNAME",
                    Some("never.example.com"),
                    "never.example.com",
                ),
                ("mx.partner.net", "A", None, "203.0.113.7"),
            ];
            for (i, (domain, kind, target, value)) in records.iter().enumerate() {
                let mut doc = json!({"tenant_id": "default", "dns_view_id": "system", "domain": domain,
                    "record_type": kind, "value": value, "state": "active", "last_seen_ms": now_ms});
                if let Some(target) = target {
                    doc["target_domain"] = json!(target);
                }
                if *kind == "A" {
                    doc["ip"] = json!(value);
                }
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{record_index}/_doc/{i}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            // Enumeration hits are found by the task that wrote them.
            for (i, domain, ip) in [
                (10, "hit-a.example.com", "203.0.113.20"),
                (11, "hit-b.example.com", "203.0.113.21"),
            ] {
                let doc = json!({"tenant_id": "default", "dns_view_id": "system", "domain": domain,
                    "record_type": "A", "value": ip, "ip": ip, "state": "active",
                    "last_seen_ms": now_ms, "last_task_id": if i == 10 { "task-1" } else { "task-2" }});
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{record_index}/_doc/{i}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            let hits = service
                .task_domain_records("task-1", "system")
                .await
                .unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0]["domain"], "hit-a.example.com");
            assert!(
                service
                    .task_domain_records("task-9", "system")
                    .await
                    .unwrap()
                    .is_empty()
            );
            let config = crate::domain_scope::ScopeConfig {
                domains: ["example.com".into()].into(),
                authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let output = feedback::dns_graph(&service, &config, scope, 1_000, &[])
                .await
                .unwrap();
            // Only assets shallower than max_depth (2) feed the graph.
            assert_eq!(output.scanned, 1);
            let names: Vec<(&str, u8)> = output
                .assets
                .iter()
                .map(|a| (a.domain.as_str(), a.depth))
                .collect();
            assert_eq!(names, vec![("origin.example.com", 1)]);
            let strength: BTreeMap<&str, bool> = output
                .relations
                .iter()
                .map(|r| (r.root.as_str(), r.strong))
                .collect();
            assert_eq!(
                strength,
                BTreeMap::from([("partner.net", true), ("vendor.org", false)])
            );
            let outcome = service
                .upsert_domain_assets(scope, 1, &output.assets)
                .await
                .unwrap();
            assert_eq!(outcome.created, vec!["origin.example.com"]);
            let page = service.feedback_origins(scope, 2, None, 10).await.unwrap();
            assert_eq!(page.len(), 2, "the new depth-1 asset joins the next round");
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        for index in [&asset_index, &record_index] {
            let _ = service
                .send_json_request(
                    ElasticsearchOperation::IndexAdmin,
                    Method::DELETE,
                    &format!("/{index}"),
                    |r| r,
                )
                .await;
        }
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_tls_san_reads_certificate_names_of_endpoints_in_networks() {
        use crate::domain_scope::feedback;
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.current_endpoint_index = format!("nm-test-endpoints-{}", Uuid::new_v4().simple());
        let endpoint_index = config.current_endpoint_index.clone();
        let service = ElasticsearchService::new(config).unwrap();
        service.open_api_test_ready();
        let outcome = async {
            service
                .ensure_named_index(
                    &endpoint_index,
                    &super::super::scan_endpoint_index_definition(0),
                )
                .await
                .unwrap();
            // (ip, scope, names): only global-scope endpoints inside the
            // authorized network contribute.
            let endpoints = [
                (
                    "203.0.113.5",
                    "global",
                    json!(["www.example.com", "*.example.com", "login.partner.net"]),
                ),
                (
                    "203.0.113.6",
                    "global",
                    json!(["WWW.example.com", "static.cdn-shared.net", "203.0.113.6"]),
                ),
                ("198.51.100.9", "global", json!(["outside.example.com"])),
                ("203.0.113.7", "user", json!(["private-scope.example.com"])),
            ];
            for (i, (ip, scope_type, names)) in endpoints.iter().enumerate() {
                let doc = json!({"scope_type": scope_type, "scope_id": 0, "endpoint_key": format!("{ip}:443"),
                    "ip": ip, "port": 443, "tls_names": names, "last_seen": Utc::now()});
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{endpoint_index}/_doc/{i}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            let (names, truncated) = service
                .certificate_names_in_networks(&["203.0.113.0/24".to_owned()], 1_000)
                .await
                .unwrap();
            assert!(!truncated);
            let mut names: Vec<&str> = names.iter().map(|(name, _)| name.as_str()).collect();
            names.sort_unstable();
            assert_eq!(
                names,
                vec![
                    "*.example.com",
                    "203.0.113.6",
                    "login.partner.net",
                    "static.cdn-shared.net",
                    "www.example.com"
                ],
                "names are lowercased, distinct and limited to global endpoints in the network"
            );

            let config = crate::domain_scope::ScopeConfig {
                domains: ["example.com".into()].into(),
                authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let output =
                feedback::tls_san(&service, &config, 1_000, &["cdn-shared.net".to_owned()])
                    .await
                    .unwrap();
            let assets: Vec<(&str, u8)> = output
                .assets
                .iter()
                .map(|asset| (asset.domain.as_str(), asset.depth))
                .collect();
            assert_eq!(assets, vec![("example.com", 1), ("www.example.com", 1)]);
            let roots: Vec<(&str, bool)> = output
                .relations
                .iter()
                .map(|relation| (relation.root.as_str(), relation.strong))
                .collect();
            assert_eq!(
                roots,
                vec![("partner.net", true)],
                "shared infrastructure and IP literals never become related roots"
            );
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{endpoint_index}"),
                |r| r,
            )
            .await;
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_inventory_query_reads_certificate_names_in_the_owner_scope() {
        use crate::domain_scope::feedback;
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.current_endpoint_index = format!("nm-test-endpoints-{}", Uuid::new_v4().simple());
        let endpoint_index = config.current_endpoint_index.clone();
        let service = ElasticsearchService::new(config).unwrap();
        service.open_api_test_ready();
        let outcome = async {
            service
                .ensure_named_index(
                    &endpoint_index,
                    &super::super::scan_endpoint_index_definition(0),
                )
                .await
                .unwrap();
            // (scope, ip, port, names): the global view and one user's own view.
            let endpoints = [
                (
                    "global",
                    0,
                    "198.51.100.1",
                    443,
                    json!(["www.example.com", "api.partner.net", "cdn-shared.net"]),
                ),
                (
                    "global",
                    0,
                    "198.51.100.2",
                    8443,
                    json!(["other.example.com"]),
                ),
                (
                    "global",
                    0,
                    "198.51.100.3",
                    443,
                    json!(["not-in-query.org"]),
                ),
                (
                    "user",
                    7,
                    "198.51.100.1",
                    443,
                    json!(["www.example.com", "private.example.org"]),
                ),
            ];
            for (i, (scope_type, scope_id, ip, port, names)) in endpoints.iter().enumerate() {
                let doc = json!({"scope_type": scope_type, "scope_id": scope_id, "endpoint_key": format!("{scope_type}:{ip}:{port}"),
                    "ip": ip, "port": port, "tls_names": names, "last_seen": Utc::now()});
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{endpoint_index}/_doc/{i}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            let config = crate::domain_scope::ScopeConfig {
                domains: ["example.com".into()].into(),
                inventory_queries: vec![
                    "ip IN 198.51.100.0/30 AND port IN (443, 8443) AND NOT ip = 198.51.100.3"
                        .into(),
                ],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let shared = ["cdn-shared.net".to_owned()];
            let output =
                feedback::inventory_query(&service, &config, ("global", 0), 1_000, &shared)
                    .await
                    .unwrap();
            let assets: Vec<&str> = output.assets.iter().map(|a| a.domain.as_str()).collect();
            assert_eq!(assets, vec!["other.example.com", "www.example.com"]);
            assert!(
                output
                    .assets
                    .iter()
                    .all(|a| a.depth == 0 && a.source == "inventory_query")
            );
            let roots: Vec<(&str, bool)> = output
                .relations
                .iter()
                .map(|relation| (relation.root.as_str(), relation.strong))
                .collect();
            assert_eq!(
                roots,
                vec![("partner.net", true)],
                "shared infrastructure is skipped"
            );

            // A user's own view contains only their copy of the data.
            let output = feedback::inventory_query(&service, &config, ("user", 7), 1_000, &shared)
                .await
                .unwrap();
            let assets: Vec<&str> = output.assets.iter().map(|a| a.domain.as_str()).collect();
            assert_eq!(assets, vec!["www.example.com"]);
            let roots: Vec<&str> = output.relations.iter().map(|r| r.root.as_str()).collect();
            assert_eq!(roots, vec!["example.org"]);
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{endpoint_index}"),
                |r| r,
            )
            .await;
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_web_harvest_reads_bodies_of_endpoints_in_networks() {
        use crate::domain_scope::feedback;
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.current_endpoint_index = format!("nm-test-endpoints-{}", Uuid::new_v4().simple());
        let endpoint_index = config.current_endpoint_index.clone();
        let service = ElasticsearchService::new(config).unwrap();
        service.open_api_test_ready();
        let outcome = async {
            service
                .ensure_named_index(
                    &endpoint_index,
                    &super::super::scan_endpoint_index_definition(0),
                )
                .await
                .unwrap();
            let endpoints = [
                (
                    "203.0.113.5",
                    "global",
                    "<a href=\"https://app.example.com/\">a</a> <a href=\"https://partner.net/\">p</a> https://one-off.org/",
                ),
                (
                    "203.0.113.6",
                    "global",
                    "https://partner.net/x https://cdn-shared.net/lib.js",
                ),
                ("198.51.100.9", "global", "https://outside.example.com/"),
                ("203.0.113.7", "user", "https://private-scope.example.com/"),
            ];
            for (i, (ip, scope_type, body)) in endpoints.iter().enumerate() {
                let doc = json!({"scope_type": scope_type, "scope_id": 0, "endpoint_key": format!("{ip}:80"),
                    "ip": ip, "port": 80, "http_body": body, "last_seen": Utc::now()});
                service
                    .send_json_request(
                        ElasticsearchOperation::BulkWrite,
                        Method::PUT,
                        &format!("/{endpoint_index}/_doc/{i}?refresh=true"),
                        |r| r.json(&doc),
                    )
                    .await
                    .unwrap();
            }
            let page = service
                .http_bodies_in_networks(&["203.0.113.0/24".to_owned()], None, 1)
                .await
                .unwrap();
            assert_eq!(page.len(), 1);
            let next = service
                .http_bodies_in_networks(&["203.0.113.0/24".to_owned()], Some(&page[0].0), 10)
                .await
                .unwrap();
            assert_eq!(
                next.len(),
                1,
                "search_after continues after the first endpoint"
            );
            let config = crate::domain_scope::ScopeConfig {
                domains: ["example.com".into()].into(),
                authorized_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
                ..Default::default()
            }
            .normalize()
            .unwrap();
            let output = feedback::web_harvest(&service, &config, &["cdn-shared.net".to_owned()])
                .await
                .unwrap();
            assert_eq!(output.scanned, 2);
            let assets: Vec<&str> = output.assets.iter().map(|a| a.domain.as_str()).collect();
            assert_eq!(assets, vec!["app.example.com"]);
            let roots: Vec<(&str, bool)> = output
                .relations
                .iter()
                .map(|relation| (relation.root.as_str(), relation.strong))
                .collect();
            assert_eq!(
                roots,
                vec![("partner.net", false)],
                "only roots linked from several endpoints, never as strong relations"
            );
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{endpoint_index}"),
                |r| r,
            )
            .await;
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_domain_changes_report_new_and_lost_domains_in_a_window() {
        use crate::domain_scope::{AssetUpsert, DnsResolution};
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let service = ElasticsearchService::new(config).unwrap();
        let asset_index = service.domain_asset_index();
        let scope = Uuid::now_v7();
        let outcome = async {
            let upsert = |names: &[&str]| {
                names
                    .iter()
                    .map(|domain| AssetUpsert {
                        domain: (*domain).into(),
                        suffix: "example.com".into(),
                        source: "seed".into(),
                        depth: 0,
                        excluded: false,
                    })
                    .collect::<Vec<_>>()
            };
            service
                .upsert_domain_assets(
                    scope,
                    1,
                    &upsert(&["a.example.com", "b.example.com", "c.example.com"]),
                )
                .await
                .unwrap();
            let next = Utc::now() + chrono::Duration::hours(1);
            let answer = |domain: &str, up: bool| DnsResolution {
                domain: domain.into(),
                addresses: if up {
                    vec!["203.0.113.5".parse().unwrap()]
                } else {
                    vec![]
                },
                cname: None,
                authorized: false,
                cdn: None,
                cdn_fronting: "none".to_owned(),
            };
            // a and b resolve once; c never does.
            service
                .reconcile_domain_resolutions(
                    scope,
                    &[answer("a.example.com", true), answer("b.example.com", true)],
                    true,
                    next,
                )
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            let since = Utc::now();
            tokio::time::sleep(Duration::from_millis(300)).await;
            // In the window: d is new, b stops resolving (three misses), c never resolved.
            service
                .upsert_domain_assets(scope, 1, &upsert(&["d.example.com", "e.example.com"]))
                .await
                .unwrap();
            for _ in 0..3 {
                service
                    .reconcile_domain_resolutions(
                        scope,
                        &[
                            answer("b.example.com", false),
                            answer("c.example.com", false),
                        ],
                        true,
                        next,
                    )
                    .await
                    .unwrap();
            }
            service
                .apply_domain_exclusions(
                    scope,
                    &["e.example.com".to_owned()].into(),
                    &["example.com".to_owned()].into(),
                )
                .await
                .unwrap();
            let until = Utc::now() + chrono::Duration::seconds(5);
            eventually(|| async {
                refresh(&service, &asset_index).await;
                status_of(&service, scope, "e.example.com").await["status"] == "excluded"
            })
            .await;
            let (new, gone) = service
                .domain_changes(scope, since, until, 10)
                .await
                .unwrap();
            assert_eq!(
                new.0, 1,
                "excluded and pre-window domains are not new: {new:?}"
            );
            assert_eq!(new.1, vec!["d.example.com"]);
            assert_eq!(
                gone,
                (1, vec!["b.example.com".to_owned()]),
                "c never resolved"
            );
            let (new, gone) = service
                .domain_changes(scope, until, until + chrono::Duration::hours(1), 10)
                .await
                .unwrap();
            assert_eq!((new.0, gone.0), (0, 0), "windows do not overlap");
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{asset_index}"),
                |r| r,
            )
            .await;
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    #[tokio::test]
    #[ignore = "requires STORAGE_TEST_CONFIG_PATH and creates isolated local ES resources"]
    async fn live_status_changes_are_timestamped_and_stale_assets_are_marked() {
        use crate::domain_scope::{AssetUpsert, DnsResolution};
        let config_path = std::env::var("STORAGE_TEST_CONFIG_PATH").expect("test config path");
        let mut config = crate::config::Config::from_file(config_path).elasticsearch;
        config.dns_record_index = format!("nm-test-dns-records-{}", Uuid::new_v4().simple());
        let service = ElasticsearchService::new(config).unwrap();
        let asset_index = service.domain_asset_index();
        let scope = Uuid::now_v7();
        let outcome = async {
            let assets: Vec<AssetUpsert> = ["a.example.com", "b.example.com"]
                .iter()
                .map(|domain| AssetUpsert {
                    domain: (*domain).into(),
                    suffix: "example.com".into(),
                    source: "seed".into(),
                    depth: 0,
                    excluded: false,
                })
                .collect();
            service
                .upsert_domain_assets(scope, 1, &assets)
                .await
                .unwrap();
            let created = status_of(&service, scope, "a.example.com").await;
            assert!(created["status_changed_at"].is_string());
            let before = created["status_changed_at"].as_str().unwrap().to_owned();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let resolution = DnsResolution {
                domain: "a.example.com".into(),
                addresses: vec!["203.0.113.5".parse().unwrap()],
                cname: None,
                authorized: false,
                cdn: None,
                cdn_fronting: "none".to_owned(),
            };
            let next = Utc::now() + chrono::Duration::hours(1);
            service
                .reconcile_domain_resolutions(scope, &[resolution], true, next)
                .await
                .unwrap();
            let resolved = status_of(&service, scope, "a.example.com").await;
            assert_eq!(resolved["status"], "resolved");
            assert_ne!(
                resolved["status_changed_at"].as_str().unwrap(),
                before,
                "transition is timestamped"
            );
            // A second resolution with the same outcome is not a change.
            let stamp = resolved["status_changed_at"].clone();
            let again = DnsResolution {
                domain: "a.example.com".into(),
                addresses: vec!["203.0.113.5".parse().unwrap()],
                cname: None,
                authorized: false,
                cdn: None,
                cdn_fronting: "none".to_owned(),
            };
            service
                .reconcile_domain_resolutions(scope, &[again], true, next)
                .await
                .unwrap();
            assert_eq!(
                status_of(&service, scope, "a.example.com").await["status_changed_at"],
                stamp
            );

            // Unseen, unresolved assets go stale; resolved ones never do.
            service.mark_stale_assets(scope, 0).await.unwrap();
            eventually(|| async {
                status_of(&service, scope, "b.example.com").await["status"] == "stale"
            })
            .await;
            assert_eq!(
                status_of(&service, scope, "a.example.com").await["status"],
                "resolved"
            );
        };
        let result =
            futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(outcome)).await;
        let _ = service
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::DELETE,
                &format!("/{asset_index}"),
                |r| r,
            )
            .await;
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }
}
