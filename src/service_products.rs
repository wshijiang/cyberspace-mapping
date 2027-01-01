//! C2 and mining attribution from stored service observations.
use crate::service_fingerprint::{self, Assessment, Status};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

mod certificate_templates;
mod detection_methods;
mod http_management;
pub(crate) mod management;
mod mining;
mod rules;
mod rules_cli;
use detection_methods::{DetectionMethod, JarmObservation};
use mining::{Attempt, Confirmation, Declaration, ProductObservation};
pub(crate) use rules::{RuleSet, Stamp as RuleStamp};
pub(crate) use rules_cli::execute as execute_rules_command;

const MAX_EVIDENCE: usize = 8;
const EVALUATOR_REVISION: u32 = 9;
pub(crate) const RETIRED_PRODUCT_IDS: [&str; 3] = ["nginx", "apache_http_server", "openssh"];

pub(crate) fn rules_snapshot() -> std::sync::Arc<rules::RuleSet> {
    rules::active()
}

pub(crate) fn ruleset_stamp() -> RuleStamp {
    rules::active().stamp.clone()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Evidence {
    #[serde(default)]
    pub detection_method: Option<String>,
    pub rule_id: String,
    pub probe: String,
    pub field_path: String,
    pub details: Vec<(String, String)>,
    pub sni: Option<String>,
    pub http_host: Option<String>,
    pub source_url: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProductCategory {
    #[default]
    C2,
    MiningSoftware,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Product {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub category: ProductCategory,
    pub component: Option<String>,
    pub version: Option<String>,
    pub assessment: String,
    pub basis: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observation: Option<ProductObservation>,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Identification {
    pub status: String,
    pub coverage: String,
    pub ruleset_revision: u32,
    #[serde(default)]
    pub evaluator_revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ruleset_sha256: Option<String>,
    pub observed_at: i64,
    pub stale: bool,
    pub observation_ref: Option<Value>,
    #[serde(default)]
    pub detection_methods: Vec<DetectionMethod>,
    #[serde(default)]
    pub jarm: Option<JarmObservation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ja3s: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmrig_attempt: Option<Attempt>,
}

impl Identification {
    pub(crate) fn is_current(&self) -> bool {
        let stamp = ruleset_stamp();
        self.evaluator_revision == stamp.evaluator_revision
            && self.ruleset_revision == stamp.revision
            && self.ruleset_sha256.as_ref() == Some(&stamp.sha256)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Products {
    pub products: Vec<Product>,
    pub product_identification: Identification,
    #[serde(skip)]
    xmrig_confirmations: BTreeMap<String, Confirmation>,
}

impl Products {
    pub(crate) fn xmrig_confirmations(&self) -> Value {
        if self.xmrig_confirmations.is_empty() {
            Value::Null
        } else {
            json!(self.xmrig_confirmations)
        }
    }
}

fn bounded(text: &str) -> String {
    text.chars().take(1024).collect()
}

fn push(products: &mut Vec<Product>, mut product: Product) {
    if let Some(previous) = products
        .iter_mut()
        .find(|item| item.id == product.id && item.version == product.version)
    {
        for evidence in product.evidence.drain(..) {
            if previous.evidence.len() < MAX_EVIDENCE {
                previous.evidence.push(evidence);
            }
        }
    } else if products.len() < 32 {
        products.push(product);
    }
}

fn first_http_response(result: &Value) -> Option<(&Value, &'static str)> {
    if let Some(first) = result["redirect_response_chain"]
        .as_array()
        .and_then(|chain| chain.first())
    {
        return Some((first, "/redirect_response_chain/0"));
    }
    result.get("response").map(|value| (value, "/response"))
}

fn corroborate_with_c2_probes(evidence: &[Value], products: &mut [Product]) {
    if products.is_empty() {
        return;
    }
    for (index, item) in evidence.iter().take(64).enumerate() {
        if item["status"] != "success" || item["truncated"] == true {
            continue;
        }
        let module = item["module"].as_str().unwrap_or_default();
        let result = &item["result"];
        let confirmation = result["confirmation"].as_str().unwrap_or_default();
        match (module, confirmation) {
            ("c2_cobalt_http", "nanohttpd_404_wire_profile") => {
                let probe_sni = result["sni"].as_str().filter(|s| !s.is_empty());
                let probe_host = result["http_host"].as_str().filter(|s| !s.is_empty());
                for product in products.iter_mut() {
                    if product.id != service_fingerprint::COBALT_STRIKE
                        || product.evidence.len() >= MAX_EVIDENCE
                        || product
                            .evidence
                            .iter()
                            .any(|e| e.rule_id == "cobalt_strike_nanohttpd_wire_corroboration")
                    {
                        continue;
                    }
                    let sni_compatible = match probe_sni {
                        Some(sni) => product
                            .evidence
                            .iter()
                            .filter_map(|e| e.sni.as_deref())
                            .all(|existing| existing.eq_ignore_ascii_case(sni)),
                        None => true,
                    };
                    let host_compatible = match probe_host {
                        Some(host) => product
                            .evidence
                            .iter()
                            .filter_map(|e| e.http_host.as_deref())
                            .all(|existing| existing.eq_ignore_ascii_case(host)),
                        None => true,
                    };
                    if !sni_compatible || !host_compatible {
                        continue;
                    }
                    product.evidence.push(Evidence {
                        detection_method: Some("c2_active_probe".into()),
                        rule_id: "cobalt_strike_nanohttpd_wire_corroboration".into(),
                        probe: module.into(),
                        field_path: format!("/evidence/{index}/result"),
                        details: vec![
                            ("confirmation".into(), confirmation.into()),
                            (
                                "header_order".into(),
                                "date,content-type,content-length".into(),
                            ),
                        ],
                        sni: probe_sni.map(bounded),
                        http_host: probe_host.map(bounded),
                        source_url: Some(
                            "https://www.recordedfuture.com/research/cobalt-strike-servers".into(),
                        ),
                    });
                }
            }
            ("c2_sliver_mtls", "mtls_empty_ca_request") => {
                let probe_sni = result["sni"].as_str().filter(|s| !s.is_empty());
                for product in products.iter_mut() {
                    if product.id != "sliver"
                        || product.evidence.len() >= MAX_EVIDENCE
                        || product
                            .evidence
                            .iter()
                            .any(|e| e.rule_id == "sliver_mtls_empty_ca_corroboration")
                    {
                        continue;
                    }
                    let sni_compatible = match probe_sni {
                        Some(sni) => product
                            .evidence
                            .iter()
                            .filter_map(|e| e.sni.as_deref())
                            .all(|existing| existing.eq_ignore_ascii_case(sni)),
                        None => true,
                    };
                    if !sni_compatible {
                        continue;
                    }
                    let mut details = vec![
                        ("confirmation".into(), confirmation.into()),
                        ("cert_authorities_count".into(), "0".into()),
                    ];
                    if let Some(ja3s) = result["ja3s"]
                        .as_str()
                        .and_then(detection_methods::valid_ja3s_hash)
                    {
                        details.push(("ja3s".into(), ja3s));
                    }
                    product.evidence.push(Evidence {
                        detection_method: Some("c2_active_probe".into()),
                        rule_id: "sliver_mtls_empty_ca_corroboration".into(),
                        probe: module.into(),
                        field_path: format!("/evidence/{index}/result"),
                        details,
                        sni: probe_sni.map(bounded),
                        http_host: None,
                        source_url: Some(
                            "https://github.com/BishopFox/sliver/blob/v1.5.42/server/transport/mtls.go"
                                .into(),
                        ),
                    });
                }
            }
            _ => {}
        }
    }
}

fn record_xmrig(
    result: &mut Products,
    host: Option<String>,
    product: Product,
    observed_at: i64,
    observation_id: &str,
) {
    let confirmation = result
        .xmrig_confirmations
        .entry(host.unwrap_or_default())
        .or_insert_with(|| Confirmation {
            observed_at,
            observation_id: observation_id.to_owned(),
            product: None,
        });
    // The dedicated summary, when present, is processed after base HTTP evidence.
    confirmation.product = Some(product.clone());
    push(&mut result.products, product);
}

#[cfg(test)]
pub(crate) fn infer(
    data: Option<&Value>,
    observed_at: i64,
    observation_ref: Option<Value>,
) -> Products {
    infer_with_rules(data, observed_at, observation_ref, &rules::active())
}

pub(crate) fn infer_with_rules(
    data: Option<&Value>,
    observed_at: i64,
    observation_ref: Option<Value>,
    rules: &rules::RuleSet,
) -> Products {
    let certificate = service_fingerprint::assess(data, observed_at, "", "");
    evaluate(data, observed_at, observation_ref, rules, &certificate)
}

pub(crate) fn infer_with_certificate(
    data: Option<&Value>,
    observed_at: i64,
    observation_ref: Option<Value>,
    certificate: &Assessment<'_>,
) -> Products {
    evaluate(
        data,
        observed_at,
        observation_ref,
        &rules::active(),
        certificate,
    )
}

fn evaluate(
    data: Option<&Value>,
    observed_at: i64,
    observation_ref: Option<Value>,
    rules: &rules::RuleSet,
    certificate: &Assessment<'_>,
) -> Products {
    let mut result = Products {
        products: Vec::new(),
        product_identification: Identification {
            status: "insufficient_evidence".into(),
            coverage: "partial".into(),
            ruleset_revision: rules.stamp.revision,
            evaluator_revision: rules.stamp.evaluator_revision,
            ruleset_sha256: Some(rules.stamp.sha256.clone()),
            observed_at,
            stale: false,
            observation_ref,
            detection_methods: Vec::new(),
            jarm: None,
            ja3s: None,
            xmrig_attempt: None,
        },
        xmrig_confirmations: BTreeMap::new(),
    };
    let Some(evidence) = data
        .filter(|data| data["schema_version"] == 2)
        .and_then(|data| data["evidence"].as_array())
    else {
        return result;
    };

    result.product_identification.detection_methods = detection_methods::catalog(evidence);
    let mut jarm = detection_methods::jarm(evidence);
    let custom_jarm = jarm
        .as_ref()
        .and_then(|observation| rules.jarm_rule(observation.fingerprint.as_deref()?));
    if let (Some(observation), Some(rule)) = (&mut jarm, custom_jarm) {
        observation.reference_sample = Some(rule.reference());
    }
    result.product_identification.jarm = jarm;
    result.product_identification.ja3s = detection_methods::ja3s(evidence);

    let historical_matches = certificate_templates::matches(data);
    for hit in certificate.matches.iter().chain(&historical_matches) {
        let Some(native) = rules.native_rule(hit.rule_id) else {
            continue;
        };
        let (name, component) = match hit.family {
            service_fingerprint::COBALT_STRIKE => ("Cobalt Strike", Some("Team Server")),
            service_fingerprint::ASYNCRAT_FAMILY => ("AsyncRAT / DcRAT", None),
            certificate_templates::QAKBOT => ("QakBot", None),
            _ => continue,
        };
        push(
            &mut result.products,
            Product {
                id: hit.family.into(),
                name: name.into(),
                category: ProductCategory::C2,
                component: component.map(str::to_owned),
                version: None,
                assessment: "suspected".into(),
                basis: if hit.family == certificate_templates::QAKBOT {
                    "historical_certificate_heuristic"
                } else {
                    "certificate_template"
                }
                .into(),
                observation: None,
                evidence: vec![Evidence {
                    detection_method: Some("tls_certificate".into()),
                    rule_id: hit.rule_id.into(),
                    probe: hit.probe.into(),
                    field_path: hit.evidence_path.clone(),
                    details: hit
                        .evidence
                        .iter()
                        .map(|(key, value)| ((*key).into(), bounded(value)))
                        .collect(),
                    sni: hit.sni.map(bounded),
                    http_host: hit.http_host.map(bounded),
                    source_url: native.references.first().cloned(),
                }],
            },
        );
    }
    let observation_id = result
        .product_identification
        .observation_ref
        .as_ref()
        .and_then(|reference| reference["id"].as_str())
        .unwrap_or_default()
        .to_owned();
    let probe_status = mining::probe_status(data);
    let mut active_declaration = None;
    let mut inspected = false;
    let mut incomplete = data.is_some_and(|data| data["product_evidence_truncated"] == true);
    incomplete |= evidence.len() > 64;
    incomplete |= evidence
        .iter()
        .any(|item| matches!(item["module"].as_str(), Some("tls" | "https")))
        && certificate.status == Status::InsufficientEvidence;
    for (index, item) in evidence.iter().take(64).enumerate() {
        let module = item["module"].as_str().unwrap_or_default();
        if module == "web_assets" {
            if let Some(response) = item.pointer("/result/xmrig_summary") {
                inspected = true;
                incomplete |= mining::incomplete_summary(item, response);
                let host = mining::host(&response["request"]["host"]);
                if probe_status.is_some_and(|(probe, status)| {
                    status != "success" || mining::host(&probe["host"]) != host
                }) {
                    continue;
                }
                match mining::declaration(
                    item,
                    response,
                    (module, "/xmrig_summary", index),
                    observed_at,
                    &observation_id,
                ) {
                    Some(Declaration::Xmrig(product)) => {
                        record_xmrig(&mut result, host, product, observed_at, &observation_id);
                        active_declaration = Some("matched");
                    }
                    Some(Declaration::OtherMiner) => {
                        // Only a completed dedicated probe can supply a definite
                        // nonmatch. A root page may describe a different service.
                        if probe_status.is_some() {
                            result
                                .xmrig_confirmations
                                .entry(host.unwrap_or_default())
                                .or_insert_with(|| Confirmation {
                                    observed_at,
                                    observation_id: observation_id.clone(),
                                    product: None,
                                });
                            active_declaration = Some("not_matched");
                        }
                    }
                    None => {}
                }
            }
            continue;
        }
        if module == "banner" {
            incomplete |= item["truncated"] == true;
            if item["status"] == "success" && item["truncated"] != true {
                inspected = true;
                let field_path = format!("/evidence/{index}/result/banner");
                let context = rules::Context {
                    probe: module,
                    field_path: &field_path,
                    sni: None,
                    http_host: None,
                };
                for product in rules.banner_products(&item["result"], &context) {
                    push(&mut result.products, product);
                }
            }
            continue;
        }
        if item["role"] == "c2_active_probe" || module.starts_with("c2_") {
            incomplete |= item["truncated"] == true;
            if item["status"] == "success" && item["truncated"] != true {
                inspected = true;
                let field_path = format!("/evidence/{index}/result");
                let context = rules::Context {
                    probe: module,
                    field_path: &field_path,
                    sni: item["result"]["sni"].as_str(),
                    http_host: item["result"]["http_host"].as_str(),
                };
                for product in rules.c2_probe_products(module, &item["result"], &context) {
                    push(&mut result.products, product);
                }
            }
            continue;
        }
        if !matches!(module, "http" | "https" | "tls") {
            continue;
        }
        inspected = true;
        incomplete |=
            item["truncated"] == true || item["status"].as_str().is_some_and(|s| s != "success");
        if matches!(module, "tls" | "https") {
            for product in certificate_templates::candidates(
                item,
                module,
                index,
                rules,
                result.product_identification.jarm.as_ref(),
            ) {
                push(&mut result.products, product);
            }
        }
        if matches!(module, "http" | "https")
            && let Some((response, path)) = first_http_response(&item["result"])
        {
            incomplete |= response["body_truncated"] == true;
            if let Some(Declaration::Xmrig(product)) = mining::declaration(
                item,
                response,
                (module, path, index),
                observed_at,
                &observation_id,
            ) {
                let host = mining::host(&response["request"]["host"]);
                record_xmrig(&mut result, host, product, observed_at, &observation_id);
            }
            let (candidates, body_incomplete) =
                http_management::candidate(evidence, index, module, response, path, rules);
            incomplete |= body_incomplete;
            for product in candidates {
                push(&mut result.products, product);
            }
        }
    }
    if let Some(jarm) = &result.product_identification.jarm {
        for product in &mut result.products {
            if product.evidence.len() < MAX_EVIDENCE
                && let Some(support) = product.evidence.iter().find_map(|evidence| {
                    jarm.corroborate(&product.id, evidence.sni.as_deref(), custom_jarm)
                })
            {
                product.evidence.push(support);
            }
        }
    }
    corroborate_with_c2_probes(evidence, &mut result.products);

    let attempt_status = match probe_status {
        Some((_, "success")) => active_declaration.or(Some("invalid_response")),
        Some((_, status)) => Some(status),
        None => active_declaration
            .filter(|status| *status == "matched")
            .or_else(|| {
                result
                    .products
                    .iter()
                    .any(|product| product.id == "xmrig")
                    .then_some("matched")
            }),
    };
    if let Some(status) = attempt_status {
        inspected = true;
        incomplete |= !matches!(status, "matched" | "not_matched");
        let probe = probe_status.map(|(probe, _)| probe);
        result.product_identification.xmrig_attempt = Some(Attempt {
            status: status.into(),
            status_code: probe.and_then(|probe| probe["status_code"].as_u64()?.try_into().ok()),
            host: probe.and_then(|probe| mining::host(&probe["host"])),
            observed_at,
            observation_id,
        });
    }
    result.product_identification.status = if result
        .products
        .iter()
        .any(|product| product.assessment == "suspected")
    {
        "suspected"
    } else if !result.products.is_empty() {
        "identified"
    } else if inspected && !incomplete {
        "not_matched"
    } else {
        "insufficient_evidence"
    }
    .into();
    result.product_identification.coverage = if inspected && !incomplete {
        "complete"
    } else {
        "partial"
    }
    .into();
    result
}

/// Hide retired software declarations while pre-upgrade projections are being rebuilt.
pub(crate) fn remove_retired_products(
    products: &mut Vec<Product>,
    identification: Option<&mut Identification>,
) {
    products.retain(|product| !RETIRED_PRODUCT_IDS.contains(&product.id.as_str()));
    if let Some(identification) = identification
        && products.is_empty()
        && identification.status == "identified"
    {
        identification.status = "insufficient_evidence".into();
        identification.coverage = "partial".into();
    }
}

pub(crate) fn mark_xmrig_freshness(
    products: &mut [Product],
    identification: Option<&Identification>,
    observed_at: i64,
) {
    let Some(identification) = identification else {
        return;
    };
    let attempt = identification.xmrig_attempt.as_ref();
    for product in products.iter_mut().filter(|product| product.id == "xmrig") {
        let observation = product
            .observation
            .get_or_insert_with(|| ProductObservation {
                observed_at: identification.observed_at,
                observation_id: String::new(),
                stale: false,
            });
        observation.stale = !identification.is_current()
            || observation.observed_at < observed_at
            || attempt.is_some_and(|attempt| {
                (attempt.observed_at, attempt.observation_id.as_str())
                    > (observation.observed_at, observation.observation_id.as_str())
            });
    }
}

/// Raw fallback is allowed only when it belongs to this exact service observation.
pub(crate) fn view(source: &Value, observed_at: i64, use_raw_data: bool) -> Products {
    let identification = source
        .get("product_identification")
        .cloned()
        .and_then(|value| serde_json::from_value::<Identification>(value).ok());
    // Recomputing the latest raw response cannot recover a previous confirmation.
    // Keep the indexed mining result until the endpoint projection is rebuilt.
    let retain_indexed_xmrig = use_raw_data
        && source["xmrig_confirmations"].is_object()
        && identification
            .as_ref()
            .is_some_and(|value| !value.is_current());
    let indexed_xmrig_attempt = identification
        .as_ref()
        .filter(|_| retain_indexed_xmrig)
        .and_then(|value| value.xmrig_attempt.clone());
    // Publication modes govern persisted results. Reading a page never upgrades them.
    let mut result = if let Some(identification) = identification {
        Products {
            products: source
                .get("products")
                .cloned()
                .and_then(|value| serde_json::from_value(value).ok())
                .unwrap_or_default(),
            product_identification: identification,
            xmrig_confirmations: BTreeMap::new(),
        }
    } else {
        infer_with_rules(
            source.get("data").filter(|_| use_raw_data),
            observed_at,
            source.get("service_observation_ref").cloned(),
            rules::default_rules(),
        )
    };
    if retain_indexed_xmrig {
        let indexed: Vec<Product> = source["products"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|product| product["id"] == "xmrig")
            .filter_map(|product| serde_json::from_value(product.clone()).ok())
            .collect();
        result.products.retain(|product| product.id != "xmrig");
        result.products.extend(indexed);
        result.product_identification.xmrig_attempt = indexed_xmrig_attempt;
    }
    remove_retired_products(
        &mut result.products,
        Some(&mut result.product_identification),
    );
    result.product_identification.stale = result.product_identification.observed_at < observed_at
        || !result.product_identification.is_current();
    mark_xmrig_freshness(
        &mut result.products,
        Some(&result.product_identification),
        observed_at,
    );
    if retain_indexed_xmrig {
        for observation in result
            .products
            .iter_mut()
            .filter(|product| product.id == "xmrig")
            .filter_map(|product| product.observation.as_mut())
        {
            observation.stale = true;
        }
    }
    result
}

pub(crate) fn mapping() -> Value {
    json!({"type":"nested", "dynamic":"strict", "properties": {
        "id":{"type":"keyword"}, "name":{"type":"keyword"}, "component":{"type":"keyword"},
        "category":{"type":"keyword"},
        "version":{"type":"keyword"}, "assessment":{"type":"keyword"}, "basis":{"type":"keyword"},
        "evidence":{"type":"object", "enabled":false},
        "observation":{"type":"object", "enabled":false}
    }})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_sliver_leaf() -> Value {
        json!({"fingerprint_sha256":"a".repeat(64), "subject_dn":"CN=multiplayer", "issuer_dn":"CN=operators",
            "signature":{"self_signed":false,"signature_algorithm":{"name":"ECDSA-SHA256"}}})
    }

    fn synthetic_qakbot_leaf() -> Value {
        // Anonymized DN fields shaped like the historical research examples.
        json!({"fingerprint_sha256":"b".repeat(64),
            "subject_dn":"C=US, OU=Random Research Fixture, CN=sampletest.invalid",
            "issuer_dn":"C=US, ST=CA, L=Samplecity, O=Example Research LLC., CN=sampletest.invalid",
            "signature":{"self_signed":false,"signature_algorithm":{"name":"SHA256-RSA"}}})
    }

    fn tls_observation(leaf: Value) -> Value {
        json!({"schema_version":2,"evidence":[{"module":"tls","status":"success","result":{
            "handshake_log":{"server_certificates":{"certificate":{"parsed":leaf}}}
        }}]})
    }

    #[test]
    fn historical_jarm_corroborates_an_existing_certificate_candidate_at_the_same_sni() {
        for (id, leaf, fingerprint, rule_id) in [
            (
                "cobalt_strike",
                json!({"fingerprint_sha256":"87f2085c32b6a2cc709b365f55873e207a9caa10bffecf2fd16d3cf9d94d390c"}),
                "07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1",
                "cobalt_strike_historical_jarm_profile",
            ),
            (
                "asyncrat_family",
                json!({"subject_dn":"CN=AsyncRAT Server", "issuer_dn":"CN=AsyncRAT Server",
                    "signature":{"self_signed":true,"signature_algorithm":{"name":"SHA512-RSA"}},
                    "validity":{"end":"9999-12-31T23:59:59Z"}}),
                "1dd40d40d00040d1dc1dd40d1dd40d3df2d6a0c2caaa0dc59908f0d3602943",
                "asyncrat_historical_jarm_profile",
            ),
        ] {
            let mut data = tls_observation(leaf);
            data["evidence"][0]["result"]["handshake_log"]["client_hello"] =
                json!({"server_name":"Inventory.example"});
            let certificate = data["evidence"][0].clone();
            let jarm = json!({"module":"jarm","status":"success","result":{
                "profile":"salesforce-jarm","active_probe":true,"expected_probes":10,
                "attempted_probes":10,"completed_probes":10,"probe_statuses":vec!["server_hello";10],
                "fingerprint":fingerprint,"sni":"inventory.example"
            }});
            data["evidence"] = json!([certificate, certificate, jarm]);
            let identified = infer(Some(&data), 1000, None);
            assert_eq!(identified.products.len(), 1);
            let product = &identified.products[0];
            assert_eq!(product.id, id);
            assert_eq!(product.assessment, "suspected");
            let supporting: Vec<_> = product
                .evidence
                .iter()
                .filter(|item| item.detection_method.as_deref() == Some("jarm"))
                .collect();
            assert_eq!(supporting.len(), 1);
            assert_eq!(supporting[0].rule_id, rule_id);
            assert_eq!(supporting[0].field_path, "/evidence/2/result/fingerprint");
            assert_eq!(supporting[0].sni.as_deref(), Some("inventory.example"));

            for sni in [Value::Null, json!("other.example")] {
                data["evidence"][2]["result"]["sni"] = sni;
                let result = infer(Some(&data), 1000, None);
                assert_eq!(result.products[0].id, id);
                assert!(
                    result.products[0]
                        .evidence
                        .iter()
                        .all(|item| item.probe != "jarm")
                );
            }

            let jarm_only = json!({"schema_version":2,"evidence":[jarm]});
            let result = infer(Some(&jarm_only), 1000, None);
            assert_eq!(
                result
                    .product_identification
                    .jarm
                    .unwrap()
                    .fingerprint
                    .as_deref(),
                Some(fingerprint)
            );
            assert!(result.products.is_empty());
        }
    }

    #[test]
    fn old_rule_results_remain_unchanged_when_details_include_raw_data() {
        let data = tls_observation(synthetic_sliver_leaf());
        let mut stored = json!(infer(Some(&data), 1234, None));
        stored["products"] = json!([]);
        stored["product_identification"]["ruleset_sha256"] = json!("0".repeat(64));
        stored["data"] = data;

        let stale = view(&stored, 1234, false);
        assert!(stale.product_identification.stale);
        assert!(stale.products.is_empty());
        let refreshed = view(&stored, 1234, true);
        assert!(refreshed.product_identification.stale);
        assert!(refreshed.products.is_empty());
        assert_eq!(refreshed.product_identification.observed_at, 1234);
    }

    #[test]
    fn sliver_and_qakbot_are_scoped_candidates_from_the_same_protocol_product_pipeline() {
        for (leaf, id, component, basis) in [
            (
                synthetic_sliver_leaf(),
                "sliver",
                Some("Multiplayer"),
                "certificate_template",
            ),
            (
                synthetic_qakbot_leaf(),
                "qakbot",
                None,
                "historical_certificate_heuristic",
            ),
        ] {
            let data = tls_observation(leaf);
            let result = infer(Some(&data), 1234, Some(json!({"id":"observation"})));
            assert_eq!(result.products.len(), 1);
            let product = &result.products[0];
            assert_eq!(product.id, id);
            assert_eq!(product.component.as_deref(), component);
            assert_eq!(product.basis, basis);
            assert_eq!(product.assessment, "suspected");
            assert!(product.version.is_none());
            assert!(data.pointer(&product.evidence[0].field_path).is_some());
            assert!(
                product.evidence[0]
                    .source_url
                    .as_ref()
                    .unwrap()
                    .starts_with("https://")
            );
            assert_eq!(
                result.product_identification.ruleset_revision,
                ruleset_stamp().revision
            );
        }
    }

    #[test]
    fn generic_mtls_partial_or_contradictory_sliver_fields_do_not_identify_sliver() {
        for (path, value) in [
            ("/issuer_dn", json!("CN=Example CA")),
            ("/subject_dn", json!("CN=multiplayer.example")),
            ("/signature/self_signed", json!(true)),
            ("/signature/self_signed", Value::Null),
            ("/signature/signature_algorithm/name", json!("SHA256-RSA")),
        ] {
            let mut leaf = synthetic_sliver_leaf();
            *leaf.pointer_mut(path).unwrap() = value;
            assert!(
                infer(Some(&tls_observation(leaf)), 1234, None)
                    .products
                    .is_empty(),
                "accepted {path}"
            );
        }
        let data = tls_observation(
            json!({"subject_dn":"CN=localhost", "issuer_dn":"CN=Example CA",
            "signature":{"self_signed":false,"signature_algorithm":{"name":"ECDSA-SHA256"}}}),
        );
        assert!(infer(Some(&data), 1234, None).products.is_empty());
    }

    #[test]
    fn qakbot_requires_both_complete_dn_shapes_and_correlated_identity_fields() {
        for (field, value) in [
            (
                "subject_dn",
                "C=US, OU=Domain Control Validated, CN=sampletest.invalid",
            ),
            (
                "subject_dn",
                "C=US, O=Example Corp, OU=Random Research Fixture, CN=sampletest.invalid",
            ),
            (
                "issuer_dn",
                "C=US, ST=CA, L=Samplecity, O=Example Research LLC., CN=other.invalid",
            ),
            (
                "issuer_dn",
                "C=GB, ST=CA, L=Samplecity, O=Example Research LLC., CN=sampletest.invalid",
            ),
            (
                "issuer_dn",
                "C=US, ST=CA, L=Samplecity, O=Example Research LLC., CN=sampletest.invalid, OU=extra",
            ),
            ("issuer_dn", "CN=Trusted Public CA"),
        ] {
            let mut leaf = synthetic_qakbot_leaf();
            leaf[field] = json!(value);
            assert!(
                infer(Some(&tls_observation(leaf)), 1234, None)
                    .products
                    .is_empty(),
                "accepted {field}: {value}"
            );
        }
        let mut incomplete = synthetic_qakbot_leaf();
        incomplete["issuer_dn"] = Value::Null;
        assert!(
            infer(Some(&tls_observation(incomplete)), 1234, None)
                .products
                .is_empty()
        );
        let mut oversized = synthetic_qakbot_leaf();
        oversized["subject_dn"] = json!(format!(
            "C=US, OU={}, CN=sampletest.invalid",
            "a".repeat(2048)
        ));
        assert!(
            infer(Some(&tls_observation(oversized)), 1234, None)
                .products
                .is_empty()
        );
    }

    #[test]
    fn new_candidates_use_the_leaf_and_first_https_response_even_when_a_handshake_fails() {
        let mut failed = tls_observation(synthetic_sliver_leaf());
        failed["evidence"][0]["status"] = json!("handshake-error");
        let result = infer(Some(&failed), 1234, None);
        assert_eq!(result.products[0].id, "sliver");
        assert_eq!(result.product_identification.coverage, "partial");
        for leaf in [synthetic_sliver_leaf(), synthetic_qakbot_leaf()] {
            let ordinary = json!({"fingerprint_sha256":"c".repeat(64), "subject_dn":"CN=ordinary", "issuer_dn":"CN=ordinary"});
            let mut data = tls_observation(ordinary.clone());
            data["evidence"][0]["result"]["handshake_log"]["server_certificates"]["chain"] =
                json!([{"parsed":leaf.clone()}]);
            assert!(infer(Some(&data), 1234, None).products.is_empty());
            let tls = json!({"handshake_log":{"server_certificates":{"certificate":{"parsed":leaf.clone()}}}});
            let mut data = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","result":{
                "redirect_response_chain":[{"request":{"tls_log":{"handshake_log":{"server_certificates":{"certificate":{"parsed":ordinary}}}}}}],
                "response":{"request":{"tls_log":tls}}
            }}]});
            assert!(infer(Some(&data), 1234, None).products.is_empty());
            data["evidence"][0]["result"]["redirect_response_chain"][0]["request"]["tls_log"]["handshake_log"]
                ["server_certificates"]["certificate"]["parsed"] = leaf;
            let result = infer(Some(&data), 1234, None);
            assert_eq!(result.products.len(), 1);
            assert!(
                result.products[0].evidence[0]
                    .field_path
                    .contains("redirect_response_chain/0")
            );
        }
    }

    #[test]
    fn historical_rule_versions_are_preserved_with_raw_data_available() {
        let data = tls_observation(synthetic_sliver_leaf());
        let mut source = json!(infer(Some(&data), 1000, None));
        source["product_identification"]["ruleset_revision"] = json!(1);
        source["products"] = json!([]);
        source["data"] = data;
        assert!(view(&source, 1000, true).products.is_empty());
        let old = view(&source, 2000, false);
        assert!(old.products.is_empty());
        assert!(old.product_identification.stale);
        assert_eq!(old.product_identification.observed_at, 1000);
    }

    #[test]
    fn c2_candidates_exclude_ordinary_software_declarations() {
        let data = json!({"schema_version":2,"evidence":[
            {"module":"https","status":"success","result":{"response":{"headers":{"server":["nginx/1.26.2"]}}}},
            {"module":"http","status":"success","result":{"response":{"headers":{"server":["Apache/2.4.65"]}}}},
            {"module":"ssh","status":"success","result":{"server_id":{"software":"OpenSSH_for_Windows_9.5"}}},
            {"module":"tls","status":"success","result":{"handshake_log":{"server_certificates":{"certificate":{"parsed":{
                "fingerprint_sha256":"87f2085c32b6a2cc709b365f55873e207a9caa10bffecf2fd16d3cf9d94d390c"
            }}}}}}
        ]});
        let result = infer(Some(&data), 1234, None);
        assert_eq!(result.products.len(), 1);
        assert_eq!(result.products[0].id, "cobalt_strike");
        assert_eq!(result.products[0].assessment, "suspected");
        assert_eq!(result.product_identification.status, "suspected");
    }

    #[test]
    fn bodies_redirect_destinations_and_partial_observations_do_not_establish_products() {
        let data = json!({"schema_version":2,"evidence":[{"module":"https","status":"success","truncated":true,"result":{
            "redirect_response_chain":[{"headers":{"server":["unrelated"]}}],
            "response":{"headers":{"server":["nginx/1.26.2"]},"body":"Cobalt Strike AsyncRAT nginx"}
        }}]});
        let result = infer(Some(&data), 1234, None);
        assert!(result.products.is_empty());
        assert_eq!(result.product_identification.coverage, "partial");
        assert_eq!(
            result.product_identification.status,
            "insufficient_evidence"
        );
    }

    #[test]
    fn old_declarations_disappear_with_or_without_the_original_ssh_observation() {
        let raw = json!({"schema_version":2,"evidence":[{"module":"ssh","status":"success",
            "result":{"server_id":{"software":"OpenSSH_for_Windows_9.5"}}}]});
        let mut stored = json!(infer(Some(&raw), 1234, None));
        stored["product_identification"]
            .as_object_mut()
            .unwrap()
            .remove("evaluator_revision");
        stored["product_identification"]["status"] = json!("identified");
        stored["product_identification"]["coverage"] = json!("complete");
        stored["products"] = json!([{
            "id":"openssh","name":"OpenSSH","version":"9.5","assessment":"identified",
            "basis":"service_declaration","evidence":[]
        }]);
        stored["data"] = raw;

        let stale = view(&stored, 2000, false);
        assert!(stale.products.is_empty());
        assert!(stale.product_identification.stale);
        assert_eq!(stale.product_identification.observed_at, 1234);
        assert_eq!(stale.product_identification.status, "insufficient_evidence");
        let refreshed = view(&stored, 1234, true);
        assert!(refreshed.products.is_empty());
        assert!(refreshed.product_identification.stale);
        assert_eq!(refreshed.product_identification.observed_at, 1234);
        assert_eq!(
            refreshed.product_identification.status,
            "insufficient_evidence"
        );
    }

    #[test]
    fn port_only_updates_preserve_product_time_and_do_not_use_unrelated_raw_data() {
        let raw = json!({"data":tls_observation(synthetic_sliver_leaf())});
        assert!(view(&raw, 2000, false).products.is_empty());
        let stored = json!(view(&raw, 1000, true));
        let result = view(&stored, 2000, false);
        assert_eq!(result.products[0].id, "sliver");
        assert!(result.product_identification.stale);
        assert_eq!(result.product_identification.observed_at, 1000);
    }

    #[test]
    fn failed_optional_banner_or_c2_probe_does_not_degrade_valid_http_coverage() {
        let data = json!({
            "schema_version": 2,
            "evidence": [
                {
                    "module": "http",
                    "status": "success",
                    "result": {
                        "response": {
                            "status_code": 200,
                            "headers": {"server": ["nginx/1.26.2"], "content_type": ["text/html"]},
                            "body": "<html><title>Hello</title></html>"
                        }
                    }
                },
                {
                    "module": "banner",
                    "status": "io-timeout",
                    "error": "timeout"
                },
                {
                    "module": "c2_havoc_ws",
                    "role": "c2_active_probe",
                    "status": "timeout",
                    "error": "probe_timeout"
                }
            ]
        });
        let result = infer(Some(&data), 1234, None);
        assert_eq!(result.product_identification.coverage, "complete");
        assert_ne!(
            result.product_identification.status,
            "insufficient_evidence"
        );
    }
}
