use super::{
    Duration, ElasticsearchOperation, ElasticsearchService, Method, Value, asset_search_scope,
    json, scoped_asset_query, validate_scan_search_response,
};
use serde::{Deserialize, Serialize};

use crate::handlers::search_dsl::{Field, es_field};

const TOP_LIMIT: usize = 10;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum SearchStatisticsGroup {
    Service,
    Port,
    Protocol,
    Country,
    Asn,
    Isp,
    Tech,
}

impl SearchStatisticsGroup {
    fn field(self) -> Field {
        match self {
            Self::Service => Field::Service,
            Self::Port => Field::Port,
            Self::Protocol => Field::Protocol,
            Self::Country => Field::Country,
            Self::Asn => Field::Asn,
            Self::Isp => Field::Isp,
            Self::Tech => Field::Technology,
        }
    }
}

#[derive(Serialize)]
pub(super) struct SearchStatisticsBucket {
    key: String,
    count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    isp: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SearchStatistics {
    total: u64,
    buckets: Vec<SearchStatisticsBucket>,
    missing_count: u64,
    count_error_upper_bound: u64,
}

impl ElasticsearchService {
    pub(crate) async fn search_statistics(
        &self,
        role: i32,
        user_id: i32,
        filter: Value,
        group_by: SearchStatisticsGroup,
    ) -> Result<(SearchStatistics, i64, Duration), String> {
        if !self.can_read() {
            return Err("Elasticsearch 搜索读路径尚未就绪".to_owned());
        }
        let (scope_type, scope_id) = asset_search_scope(role, user_id);
        let mut took_ms = 0;
        let (filter, dns_elapsed) = self
            .resolve_search_filter(scope_type, scope_id, filter, &mut took_ms)
            .await?;
        let body = request_body(scope_type, scope_id, filter, group_by);
        let index = &self.inner.config.current_endpoint_index;
        let result = self
            .send_json_request(
                ElasticsearchOperation::AssetSearch,
                Method::POST,
                &format!("{index}/_search"),
                |request| request.json(&body),
            )
            .await?;
        let statistics = parse_response(&result, group_by)?;
        took_ms += result.get("took").and_then(Value::as_i64).unwrap_or(0);
        self.mark_success();
        Ok((statistics, took_ms, dns_elapsed))
    }
}

fn request_body(
    scope_type: &str,
    scope_id: i32,
    filter: Value,
    group_by: SearchStatisticsGroup,
) -> Value {
    let field = es_field(group_by.field());
    let mut groups = json!({"terms": {"field": field, "size": TOP_LIMIT, "shard_size": 100}});
    if matches!(group_by, SearchStatisticsGroup::Asn) {
        groups["terms"]["collect_mode"] = json!("breadth_first");
        groups["aggs"] = json!({
            "isp": {"terms": {"field": es_field(Field::Isp), "size": 1, "exclude": [""]}}
        });
    }
    let missing = match group_by.field().nested_search_path() {
        Some(path) => {
            // Report parent endpoints. The indexed tech list normally has one entry per ID.
            groups["aggs"] = json!({"endpoints": {"reverse_nested": {}}});
            groups = json!({"nested": {"path": path}, "aggs": {"terms": groups}});
            json!({"filter": {"bool": {"must_not": {
                "nested": {"path": path, "query": {"exists": {"field": field}}}
            }}}})
        }
        None => json!({"missing": {"field": field}}),
    };
    json!({
        "size": 0,
        "track_total_hits": true,
        "query": scoped_asset_query(scope_type, scope_id, filter),
        "aggs": {"groups": groups, "missing": missing}
    })
}

fn parse_response(
    result: &Value,
    group_by: SearchStatisticsGroup,
) -> Result<SearchStatistics, String> {
    validate_scan_search_response(result)?;
    let invalid = || "Elasticsearch 返回了无效的搜索统计数据".to_owned();
    if result
        .pointer("/hits/total/relation")
        .and_then(Value::as_str)
        != Some("eq")
    {
        return Err(invalid());
    }
    let total = result
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let missing_count = result
        .pointer("/aggregations/missing/doc_count")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let nested = group_by.field().nested_search_path().is_some();
    let (groups, count_path) = if nested {
        (
            &result["aggregations"]["groups"]["terms"],
            "/endpoints/doc_count",
        )
    } else {
        (&result["aggregations"]["groups"], "/doc_count")
    };
    let count_error_upper_bound = groups
        .get("doc_count_error_upper_bound")
        .and_then(Value::as_u64)
        .ok_or_else(invalid)?;
    let buckets = groups
        .get("buckets")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let buckets = buckets
        .iter()
        .map(|bucket| {
            let key = match &bucket["key"] {
                Value::String(key) => key.clone(),
                Value::Number(key) if key.is_u64() => key.to_string(),
                _ => return Err(invalid()),
            };
            let count = bucket
                .pointer(count_path)
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            let isp = if matches!(group_by, SearchStatisticsGroup::Asn) {
                bucket
                    .pointer("/isp/buckets/0/key")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned)
            } else {
                None
            };
            Ok(SearchStatisticsBucket { key, count, isp })
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok(SearchStatistics {
        total,
        buckets,
        missing_count,
        count_error_upper_bound,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statistics_query_applies_scope_and_uses_only_whitelisted_aggregation_fields() {
        let filter = json!({"term": {"port": 443}});
        let body = request_body("user", 7, filter.clone(), SearchStatisticsGroup::Country);
        assert_eq!(
            body["query"]["bool"]["filter"],
            json!([
                {"term": {"scope_type": "user"}},
                {"term": {"scope_id": 7}},
                filter
            ])
        );
        assert_eq!(body["size"], 0);
        assert_eq!(body["track_total_hits"], true);
        assert_eq!(body["aggs"]["groups"]["terms"]["field"], "country_code");
        assert_eq!(body["aggs"]["groups"]["terms"]["size"], TOP_LIMIT);
        assert_eq!(body["aggs"]["missing"]["missing"]["field"], "country_code");
        for field in ["asn", "isp"] {
            let group = serde_json::from_value::<SearchStatisticsGroup>(json!(field)).unwrap();
            let body = request_body("user", 7, json!({"match_all": {}}), group);
            assert_eq!(body["aggs"]["groups"]["terms"]["field"], field);
            assert_eq!(body["aggs"]["missing"]["missing"]["field"], field);
        }
        assert!(serde_json::from_value::<SearchStatisticsGroup>(json!("banner")).is_err());
    }

    #[test]
    fn statistics_response_preserves_totals_and_rejects_partial_results() {
        let mut response = json!({
            "timed_out": false, "_shards": {"failed": 0},
            "hits": {"total": {"value": 12345, "relation": "eq"}},
            "aggregations": {
                "groups": {"doc_count_error_upper_bound": 2, "buckets": [{"key": 443, "doc_count": 11}]},
                "missing": {"doc_count": 4}
            }
        });
        let statistics =
            parse_response(&response, SearchStatisticsGroup::Port).expect("complete response");
        assert_eq!(statistics.total, 12345);
        assert_eq!(statistics.buckets[0].key, "443");
        assert_eq!(statistics.buckets[0].count, 11);
        assert_eq!(statistics.missing_count, 4);
        assert_eq!(statistics.count_error_upper_bound, 2);

        response["hits"]["total"]["relation"] = json!("gte");
        assert!(parse_response(&response, SearchStatisticsGroup::Port).is_err());
        response["hits"]["total"]["relation"] = json!("eq");
        response["_shards"]["failed"] = json!(1);
        assert!(parse_response(&response, SearchStatisticsGroup::Port).is_err());
        response["_shards"]["failed"] = json!(0);
        response["timed_out"] = json!(true);
        assert!(parse_response(&response, SearchStatisticsGroup::Port).is_err());
    }

    #[test]
    fn asn_statistics_return_isp_labels_without_changing_bucket_counts() {
        let group = SearchStatisticsGroup::Asn;
        let body = request_body("user", 7, json!({"match_all": {}}), group);
        let groups = &body["aggs"]["groups"];
        assert_eq!(groups["terms"]["collect_mode"], "breadth_first");
        assert_eq!(
            groups["aggs"]["isp"]["terms"],
            json!({"field": "isp", "size": 1, "exclude": [""]}),
        );

        let response = json!({
            "timed_out": false, "_shards": {"failed": 0},
            "hits": {"total": {"value": 8, "relation": "eq"}},
            "aggregations": {
                "groups": {"doc_count_error_upper_bound": 0, "buckets": [
                    {"key": "64512", "doc_count": 5, "isp": {"buckets": [
                        {"key": "Example ISP", "doc_count": 3}
                    ]}},
                    {"key": "64513", "doc_count": 2, "isp": {"buckets": []}}
                ]},
                "missing": {"doc_count": 1}
            }
        });
        let statistics = parse_response(&response, group).unwrap();
        assert_eq!(
            serde_json::to_value(&statistics.buckets).unwrap(),
            json!([
                {"key": "64512", "count": 5, "isp": "Example ISP"},
                {"key": "64513", "count": 2}
            ]),
        );
        assert_eq!(statistics.missing_count, 1);
    }

    #[test]
    fn technology_statistics_count_parent_endpoints_per_id() {
        let group = serde_json::from_value::<SearchStatisticsGroup>(json!("tech")).unwrap();
        let body = request_body("user", 7, json!({"match_all": {}}), group);
        assert_eq!(body["aggs"]["groups"]["nested"]["path"], "web.technologies");
        assert_eq!(
            body["aggs"]["groups"]["aggs"]["terms"]["terms"]["field"],
            "web.technologies.id",
        );
        assert_eq!(
            body["aggs"]["groups"]["aggs"]["terms"]["aggs"]["endpoints"]["reverse_nested"],
            json!({}),
        );
        assert_eq!(
            body["aggs"]["missing"]["filter"]["bool"]["must_not"]["nested"]["query"],
            json!({"exists": {"field": "web.technologies.id"}}),
        );
        let response = json!({
            "timed_out": false, "_shards": {"failed": 0},
            "hits": {"total": {"value": 4, "relation": "eq"}},
            "aggregations": {
                "groups": {"doc_count": 8, "terms": {"doc_count_error_upper_bound": 0, "buckets": [
                    {"key": "vue", "doc_count": 4, "endpoints": {"doc_count": 3}},
                    {"key": "nginx", "doc_count": 4, "endpoints": {"doc_count": 3}}
                ]}},
                "missing": {"doc_count": 1}
            }
        });
        let statistics = parse_response(&response, group).unwrap();
        assert_eq!(statistics.total, 4);
        assert_eq!(statistics.missing_count, 1);
        assert_eq!(
            statistics
                .buckets
                .iter()
                .map(|bucket| bucket.count)
                .collect::<Vec<_>>(),
            [3, 3]
        );
    }
}
