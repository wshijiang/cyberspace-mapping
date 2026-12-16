//! Per-export read strategy. No global cache: mapping checks and fallback stay with one PIT.
use super::*;
use std::net::IpAddr;

pub(crate) struct ExportReadPlan {
    pub(super) source_fields: Vec<&'static str>,
    pub(super) doc_values: bool,
    index_uuid: Option<String>,
}

impl ExportReadPlan {
    fn source(source_fields: Vec<&'static str>) -> Self {
        Self {
            source_fields,
            doc_values: false,
            index_uuid: None,
        }
    }

    pub(crate) fn mode_name(&self) -> &'static str {
        if self.doc_values {
            "doc_values"
        } else {
            "source"
        }
    }
}

fn compatible_settings(value: &Value, index: &str) -> Option<String> {
    let indices = value.as_object()?;
    // Aliases/data streams may carry filters/routing or roll between metadata reads.
    // Preserve their existing search semantics by keeping them on the source path.
    if indices.len() != 1 {
        return None;
    }
    let metadata = indices.get(index)?;
    let mode = metadata
        .pointer("/settings/index/mapping/source/mode")
        .or_else(|| metadata.pointer("/defaults/index/mapping/source/mode"))?
        .as_str()?;
    if !mode.eq_ignore_ascii_case("stored") {
        return None;
    }
    metadata
        .pointer("/settings/index/uuid")?
        .as_str()
        .map(str::to_owned)
}

fn compatible_mapping(value: &Value, index: &str) -> bool {
    let Some(indices) = value.as_object().filter(|indices| indices.len() == 1) else {
        return false;
    };
    let Some(mapping) = indices.get(index).and_then(|index| index.get("mappings")) else {
        return false;
    };
    if let Some(source) = mapping.get("_source") {
        let Some(source) = source.as_object() else {
            return false;
        };
        if source.iter().any(|(key, value)| match key.as_str() {
            "enabled" => value != &json!(true),
            "mode" => value
                .as_str()
                .is_none_or(|mode| !mode.eq_ignore_ascii_case("stored")),
            _ => true,
        }) {
            return false;
        }
    }
    for (name, kind) in [
        ("ip", "ip"),
        ("port", "integer"),
        ("last_seen", "date"),
        ("endpoint_key", "keyword"),
    ] {
        let Some(field) = mapping
            .get("properties")
            .and_then(|p| p.get(name))
            .and_then(Value::as_object)
        else {
            return false;
        };
        if field.get("type").and_then(Value::as_str) != Some(kind)
            || field.get("doc_values") == Some(&json!(false))
            || ["normalizer", "null_value", "script", "ignore_above"]
                .iter()
                .any(|key| field.contains_key(*key))
            || field.get("ignore_malformed") == Some(&json!(true))
            || mapping
                .get("runtime")
                .and_then(|runtime| runtime.get(name))
                .is_some()
        {
            return false;
        }
    }
    true
}

impl ElasticsearchService {
    pub(crate) async fn prepare_export_read(
        &self,
        source_fields: Vec<&'static str>,
    ) -> ExportReadPlan {
        let eligible = source_fields
            .iter()
            .all(|field| matches!(*field, "ip" | "port" | "last_seen"));
        let mut plan = ExportReadPlan::source(source_fields);
        if !eligible {
            return plan;
        }
        let index = &self.inner.config.current_endpoint_index;
        // Read UUID before the mapping and recheck after opening the PIT, so index
        // recreation cannot pair a new mapping with an older snapshot (or vice versa).
        let settings = self.send_json_request(ElasticsearchOperation::IndexAdmin, Method::GET,
            &format!("/{index}/_settings?include_defaults=true&filter_path=*.settings.index.uuid,*.settings.index.mapping.source.mode,*.defaults.index.mapping.source.mode"), |r| r).await;
        let Some(uuid) = settings
            .ok()
            .and_then(|value| compatible_settings(&value, index))
        else {
            return plan;
        };
        let mapping = self.send_json_request(ElasticsearchOperation::IndexAdmin, Method::GET,
            &format!("/{index}/_mapping?filter_path=*.mappings._source,*.mappings.runtime,*.mappings.properties.ip,*.mappings.properties.port,*.mappings.properties.last_seen,*.mappings.properties.endpoint_key"), |r| r).await;
        if mapping.is_ok_and(|value| compatible_mapping(&value, index)) {
            plan.doc_values = true;
            plan.index_uuid = Some(uuid);
        }
        plan
    }

    pub(crate) async fn verify_export_read(&self, plan: &mut ExportReadPlan) {
        if !plan.doc_values {
            return;
        }
        let index = &self.inner.config.current_endpoint_index;
        let settings = self
            .send_json_request(
                ElasticsearchOperation::IndexAdmin,
                Method::GET,
                &format!("/{index}/_settings?filter_path=*.settings.index.uuid"),
                |r| r,
            )
            .await;
        plan.doc_values = settings.ok().and_then(|value| {
            value
                .get(index)?
                .pointer("/settings/index/uuid")?
                .as_str()
                .map(str::to_owned)
        }) == plan.index_uuid;
    }
}

fn single<'a>(hit: &'a Value, field: &str) -> Option<&'a Value> {
    let values = hit.get("fields")?.get(field)?.as_array()?;
    (values.len() == 1).then(|| &values[0])
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        other => other,
    }
}

pub(super) fn parse_docvalue_hits(hits: &[Value]) -> Option<Vec<ElasticsearchSearchItem>> {
    let mut projected = Vec::with_capacity(hits.len());
    for hit in hits {
        let address: IpAddr = single(hit, "ip")?.as_str()?.parse().ok()?;
        let port = single(hit, "port")?.as_i64()?;
        if !(1..=65535).contains(&port) {
            return None;
        }
        let identity = single(hit, "endpoint_key")?.as_str()?;
        let mut parts = identity.split('|');
        let original_ip = parts.next()?;
        let identity_ip: IpAddr = original_ip.parse().ok()?;
        let identity_port: i64 = parts.next()?.parse().ok()?;
        let protocol = parts.next()?;
        if parts.next().is_some()
            || !matches!(protocol, "tcp" | "udp" | "unknown")
            || identity_port != port
            || canonical(identity_ip) != canonical(address)
        {
            return None;
        }
        // The plain keyword identity retains original IPv6 spelling, including
        // IPv4-mapped IPv6. Returning the formatted IP doc value would change CSV.
        let observed = single(hit, "last_seen")?.as_str()?;
        projected.push(json!({"_source":{"ip":original_ip,"port":port,"last_seen":observed}}));
    }
    super::parse_search_hits(&projected).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, HttpRequest, HttpResponse, HttpServer};
    use std::{collections::VecDeque, sync::Mutex};

    fn mapping() -> Value {
        json!({"fixture":{"mappings":{"properties":{
            "ip":{"type":"ip"},"port":{"type":"integer"},"last_seen":{"type":"date"},"endpoint_key":{"type":"keyword"}
        }}}})
    }

    fn settings(uuid: &str, mode: &str) -> Value {
        json!({"fixture":{"settings":{"index":{"uuid":uuid}},"defaults":{"index":{"mapping":{"source":{"mode":mode}}}}}})
    }

    fn hit(ip: &str, key: &str, date: &str) -> Value {
        json!({"fields":{"ip":[ip],"port":[443],"last_seen":[date],"endpoint_key":[key]},"sort":[date,ip,443,key,7]})
    }

    fn response(hits: Vec<Value>) -> Value {
        json!({"timed_out":false,"_shards":{"failed":0},"hits":{"total":{"value":2,"relation":"eq"},"hits":hits}})
    }

    #[test]
    fn columnar_values_preserve_raw_identity_and_timestamp_milliseconds() {
        for (raw, indexed) in [
            ("192.0.2.1", "192.0.2.1"),
            ("2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            ("::FFFF:192.0.2.1", "192.0.2.1"),
        ] {
            for date in [
                "2026-12-16T12:30:45.123456+08:00",
                "1969-12-31T23:59:59.999Z",
            ] {
                let items =
                    parse_docvalue_hits(&[hit(indexed, &format!("{raw}|443|tcp"), date)]).unwrap();
                let original =
                    parse_search_hits(&[json!({"_source":{"ip":raw,"port":443,"last_seen":date}})])
                        .unwrap();
                assert_eq!(items[0].ip_address, raw);
                for key in ["ip", "port", "scan_time", "data_origin"] {
                    let field = crate::data_export::fields::find(key).unwrap();
                    let ctx = crate::data_export::fields::FormatCtx::new("Asia/Shanghai");
                    assert_eq!(
                        (field.extract)(&items[0], &ctx),
                        (field.extract)(&original[0], &ctx)
                    );
                }
            }
        }
        assert!(parse_docvalue_hits(&[]).unwrap().is_empty());
    }

    #[test]
    fn missing_multiple_or_inconsistent_values_require_whole_page_fallback() {
        let valid = hit("192.0.2.1", "192.0.2.1|443|tcp", "2026-12-16T00:00:00Z");
        for key in ["ip", "port", "last_seen", "endpoint_key"] {
            for replacement in [json!([]), json!([null]), json!(["first", "second"])] {
                let mut invalid = valid.clone();
                invalid["fields"][key] = replacement;
                assert!(
                    parse_docvalue_hits(&[valid.clone(), invalid]).is_none(),
                    "{key}"
                );
            }
        }
        for key in [
            "legacy-key",
            "192.0.2.2|443|tcp",
            "192.0.2.1|80|tcp",
            "192.0.2.1|443|tcp|extra",
            "192.0.2.1|443|other",
        ] {
            let mut invalid = valid.clone();
            invalid["fields"]["endpoint_key"] = json!([key]);
            assert!(parse_docvalue_hits(&[invalid]).is_none());
        }
        let mut invalid = valid;
        invalid["fields"]["last_seen"] = json!(["invalid"]);
        assert!(parse_docvalue_hits(&[invalid]).is_none());
    }

    #[test]
    fn mapping_and_source_checks_are_conservative() {
        assert!(compatible_mapping(&mapping(), "fixture"));
        assert_eq!(
            compatible_settings(&settings("one", "STORED"), "fixture").as_deref(),
            Some("one")
        );
        assert!(compatible_settings(&settings("one", "synthetic"), "fixture").is_none());
        assert!(!compatible_mapping(&mapping(), "alias"));
        assert!(compatible_settings(&settings("one", "stored"), "alias").is_none());
        for (name, key, value) in [
            ("endpoint_key", "normalizer", json!("lowercase")),
            ("endpoint_key", "ignore_above", json!(10)),
            ("ip", "doc_values", json!(false)),
            ("port", "null_value", json!(443)),
            ("last_seen", "type", json!("date_nanos")),
            ("ip", "ignore_malformed", json!(true)),
        ] {
            let mut changed = mapping();
            changed["fixture"]["mappings"]["properties"][name][key] = value;
            assert!(!compatible_mapping(&changed, "fixture"));
        }
        let mut changed = mapping();
        changed["fixture"]["mappings"]["runtime"] = json!({"ip":{"type":"ip"}});
        assert!(!compatible_mapping(&changed, "fixture"));
        let mut changed = mapping();
        changed["fixture"]["mappings"]["_source"] = json!({"excludes":["ip"]});
        assert!(!compatible_mapping(&changed, "fixture"));
    }

    struct Mock {
        replies: Mutex<VecDeque<(u16, Value)>>,
        requests: Mutex<Vec<(String, Value)>>,
    }

    async fn server(
        replies: Vec<(u16, Value)>,
    ) -> (
        ElasticsearchService,
        actix_web::dev::ServerHandle,
        actix_web::web::Data<Mock>,
    ) {
        let state = actix_web::web::Data::new(Mock {
            replies: Mutex::new(replies.into()),
            requests: Mutex::new(Vec::new()),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let app_state = state.clone();
        let server = HttpServer::new(move || {
            App::new()
                .app_data(app_state.clone())
                .default_service(actix_web::web::to(
                    |request: HttpRequest,
                     body: actix_web::web::Bytes,
                     state: actix_web::web::Data<Mock>| async move {
                        let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                        state
                            .requests
                            .lock()
                            .unwrap()
                            .push((request.path().to_owned(), body));
                        let (status, reply) = state
                            .replies
                            .lock()
                            .unwrap()
                            .pop_front()
                            .expect("unexpected request");
                        HttpResponse::build(actix_web::http::StatusCode::from_u16(status).unwrap())
                            .json(reply)
                    },
                ))
        })
        .workers(1)
        .listen(listener)
        .unwrap()
        .run();
        let handle = server.handle();
        actix_web::rt::spawn(server);
        let service = ElasticsearchService::new(ElasticsearchConfig {
            url: format!("http://{address}"),
            current_endpoint_index: "fixture".into(),
            ..Default::default()
        })
        .unwrap();
        service.open_api_test_ready();
        (service, handle, state)
    }

    #[actix_web::test]
    async fn unsupported_columns_or_metadata_permissions_preserve_source_reads() {
        let (service, handle, state) = server(vec![(403, json!({"error":"forbidden"}))]).await;
        let plan = service
            .prepare_export_read(vec!["ip", "port", "last_seen", "title"])
            .await;
        assert!(!plan.doc_values);
        assert!(state.requests.lock().unwrap().is_empty());
        let plan = service
            .prepare_export_read(vec!["ip", "port", "last_seen"])
            .await;
        assert!(!plan.doc_values);
        assert_eq!(state.requests.lock().unwrap().len(), 1);
        handle.stop(true).await;
    }

    #[actix_web::test]
    async fn index_recreation_disables_a_prepared_plan() {
        let (service, handle, state) = server(vec![
            (200, settings("before", "stored")),
            (200, mapping()),
            (200, settings("after", "stored")),
        ])
        .await;
        let mut plan = service
            .prepare_export_read(vec!["ip", "port", "last_seen"])
            .await;
        assert!(plan.doc_values);
        service.verify_export_read(&mut plan).await;
        assert!(!plan.doc_values);
        assert_eq!(state.requests.lock().unwrap().len(), 3);
        handle.stop(true).await;
    }

    #[actix_web::test]
    async fn legacy_page_retries_latest_pit_same_cursor_and_stays_on_source() {
        let legacy = hit("192.0.2.1", "legacy-key", "2026-12-16T00:00:00Z");
        let mut first = response(vec![legacy]);
        first["pit_id"] = json!("rotated-pit");
        let source = json!({"_source":{"ip":"192.0.2.1","port":443,"last_seen":"2026-12-16T00:00:00Z"},"sort":["next"]});
        let (service, handle, state) = server(vec![
            (200, first),
            (200, response(vec![source.clone()])),
            (200, response(vec![source])),
        ])
        .await;
        let mut plan = ExportReadPlan {
            source_fields: vec!["ip", "port", "last_seen"],
            doc_values: true,
            index_uuid: None,
        };
        let cursor = json!(["original"]);
        let (items, total, next, pit) = service
            .search_export_page(
                "original-pit",
                "user",
                42,
                &json!({"term":{"port":443}}),
                SearchSort::default(),
                Some(&cursor),
                2000,
                true,
                &mut plan,
            )
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(total, 2);
        assert_eq!(pit, "rotated-pit");
        assert!(!plan.doc_values);
        service
            .search_export_page(
                &pit,
                "user",
                42,
                &json!({"term":{"port":443}}),
                SearchSort::default(),
                next.as_ref(),
                2000,
                false,
                &mut plan,
            )
            .await
            .unwrap();
        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 3);
        assert_eq!(requests[0].1["_source"], false);
        assert_eq!(requests[0].1["stored_fields"], "_none_");
        assert_eq!(requests[0].1["search_after"], requests[1].1["search_after"]);
        assert_eq!(requests[0].1["query"], requests[1].1["query"]);
        assert_eq!(requests[0].1["sort"], requests[1].1["sort"]);
        assert_eq!(requests[1].1["pit"]["id"], "rotated-pit");
        assert!(requests[1].1.get("docvalue_fields").is_none());
        assert!(requests[2].1.get("docvalue_fields").is_none());
        drop(requests);
        handle.stop(true).await;
    }

    #[actix_web::test]
    async fn valid_docvalues_keep_scope_sort_count_cursor_and_raw_ipv6() {
        let value = hit(
            "2001:db8::1",
            "2001:0DB8::1|443|tcp",
            "2026-12-16T00:00:00Z",
        );
        let cursor = value["sort"].clone();
        let mut reply = response(vec![value]);
        reply["pit_id"] = json!("latest-pit");
        let (service, handle, state) = server(vec![(200, reply)]).await;
        let mut plan = ExportReadPlan {
            source_fields: vec!["ip", "port", "last_seen"],
            doc_values: true,
            index_uuid: None,
        };
        let sort = SearchSort::parse(Some("first_seen"), Some("asc")).unwrap();
        let (items, total, next, pit) = service
            .search_export_page(
                "pit",
                "user",
                42,
                &json!({"term":{"port":443}}),
                sort,
                None,
                1,
                true,
                &mut plan,
            )
            .await
            .unwrap();
        assert_eq!(items[0].ip_address, "2001:0DB8::1");
        assert_eq!(total, 2);
        assert_eq!(next, Some(cursor));
        assert_eq!(pit, "latest-pit");
        assert!(plan.doc_values);
        let requests = state.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 1);
        let body = &requests[0].1;
        assert_eq!(
            body["query"]["bool"]["filter"],
            json!([{"term":{"scope_type":"user"}},{"term":{"scope_id":42}},{"term":{"port":443}}])
        );
        assert_eq!(body["sort"], json!(sort.clauses()));
        assert_eq!(body["track_total_hits"], true);
        assert_eq!(body["_source"], false);
        assert_eq!(body["stored_fields"], "_none_");
        drop(requests);
        handle.stop(true).await;
    }

    #[actix_web::test]
    async fn partial_fast_response_is_an_error_without_source_retry() {
        let mut partial = response(vec![]);
        partial["timed_out"] = json!(true);
        let (service, handle, state) = server(vec![(200, partial)]).await;
        let mut plan = ExportReadPlan {
            source_fields: vec!["ip", "port", "last_seen"],
            doc_values: true,
            index_uuid: None,
        };
        assert!(
            service
                .search_export_page(
                    "pit",
                    "global",
                    0,
                    &json!({"match_all":{}}),
                    SearchSort::default(),
                    None,
                    2000,
                    true,
                    &mut plan
                )
                .await
                .is_err()
        );
        assert_eq!(state.requests.lock().unwrap().len(), 1);
        handle.stop(true).await;
    }
}
