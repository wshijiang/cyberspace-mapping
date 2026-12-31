//! Collection metadata is separate from product attribution. JARM alone never
//! creates a product candidate or a malware assertion.
use md5::{Digest, Md5};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Evidence, rules::JarmRule};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct DetectionMethod {
    pub id: String,
    pub name: String,
    /// Describes how scanner observations are acquired. Analysis is local.
    pub active_probe: bool,
    pub additional_probe: bool,
    pub observed: bool,
    /// Stable key; clients may translate it without parsing human prose.
    pub principle: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct JarmObservation {
    pub status: String,
    pub fingerprint: Option<String>,
    pub expected_probes: u64,
    pub attempted_probes: u64,
    pub completed_probes: u64,
    pub sni: Option<String>,
    pub field_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_sample: Option<JarmReference>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct JarmReference {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_url: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub custom: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap: Option<u32>,
}

impl JarmObservation {
    pub(super) fn same_sni(&self, observed_sni: &str) -> bool {
        self.sni.as_deref().is_some_and(|sni| {
            !sni.is_empty()
                && !sni.bytes().any(|byte| byte.is_ascii_whitespace())
                && sni.eq_ignore_ascii_case(observed_sni)
        })
    }

    pub(super) fn corroborate(
        &self,
        family: &str,
        evidence_sni: Option<&str>,
        custom: Option<&JarmRule>,
    ) -> Option<Evidence> {
        evidence_sni.filter(|name| self.same_sni(name))?;
        let fingerprint = self.fingerprint.as_deref()?;
        let rule = custom?;
        if !rule.supports(family) {
            return None;
        }
        let rule_id = rule.evidence_id();
        let source_url = rule.source_url.as_deref();
        Some(Evidence {
            detection_method: Some("jarm".into()),
            rule_id: rule_id.into(),
            probe: "jarm".into(),
            field_path: format!("{}/fingerprint", self.field_path),
            details: vec![("fingerprint".into(), fingerprint.into())],
            sni: self.sni.clone(),
            http_host: None,
            source_url: source_url.map(str::to_owned),
        })
    }
}

pub(super) fn catalog(evidence: &[Value]) -> Vec<DetectionMethod> {
    [
        ("jarm", "JARM", true, "tls_server_response"),
        (
            "tls_certificate",
            "TLS Certificate",
            false,
            "certificate_metadata",
        ),
        (
            "http_fingerprint",
            "HTTP Fingerprint",
            false,
            "http_response",
        ),
        (
            "protocol_fingerprint",
            "Protocol Fingerprint",
            false,
            "application_protocol",
        ),
        (
            "c2_active_probe",
            "C2 Active Probe",
            true,
            "c2_active_probe",
        ),
    ]
    .into_iter()
    .map(|(id, name, additional, principle)| {
        let observed = evidence.iter().take(64).any(|item| {
            let module = item["module"].as_str().unwrap_or_default();
            let is_c2_probe = item["role"] == "c2_active_probe" || module.starts_with("c2_");
            match id {
                "jarm" => {
                    module == "jarm"
                        && item["result"]["attempted_probes"]
                            .as_u64()
                            .is_some_and(|n| n > 0)
                }
                "tls_certificate" => {
                    matches!(module, "tls" | "https")
                        && crate::service_fingerprint::probe_tls(item, module)
                            .and_then(|(tls, _, _)| {
                                crate::service_fingerprint::leaf_certificate(tls)
                            })
                            .is_some()
                }
                "http_fingerprint" => {
                    (module == "web_assets" && item.pointer("/result/xmrig_summary").is_some())
                        || (matches!(module, "http" | "https")
                            && (item["result"]["response"].is_object()
                                || item["result"]["redirect_response_chain"]
                                    .as_array()
                                    .is_some_and(|chain| !chain.is_empty())))
                }
                "c2_active_probe" => is_c2_probe,
                _ => {
                    !is_c2_probe
                        && !matches!(module, "jarm" | "web_assets" | "tls" | "")
                        && item["status"] == "success"
                }
            }
        });
        let active_probe = id != "protocol_fingerprint"
            || !observed
            || evidence.iter().take(64).any(|item| {
                let module = item["module"].as_str().unwrap_or_default();
                let is_c2_probe = item["role"] == "c2_active_probe" || module.starts_with("c2_");
                !is_c2_probe
                    && !matches!(
                        module,
                        "jarm" | "web_assets" | "tls" | "opcua_pubsub" | "enip_io" | ""
                    )
                    && item["status"] == "success"
            });
        DetectionMethod {
            id: id.into(),
            name: name.into(),
            active_probe,
            additional_probe: additional
                || (id == "http_fingerprint"
                    && evidence.iter().take(64).any(|item| {
                        item["module"] == "web_assets"
                            && item.pointer("/result/xmrig_summary").is_some()
                    })),
            observed,
            principle: principle.into(),
        }
    })
    .collect()
}

pub(super) fn jarm(evidence: &[Value]) -> Option<JarmObservation> {
    evidence
        .iter()
        .take(64)
        .enumerate()
        .find_map(|(index, item)| {
            if item["module"] != "jarm" || item["truncated"] == true {
                return None;
            }
            let result = &item["result"];
            if result["profile"] != "salesforce-jarm"
                || result["active_probe"] != true
                || result["expected_probes"] != 10
            {
                return None;
            }
            let attempted = result["attempted_probes"].as_u64()?;
            let completed = result["completed_probes"].as_u64()?;
            if attempted > 10 || completed > attempted {
                return None;
            }
            let status = item["status"].as_str()?;
            if !matches!(status, "success" | "partial" | "no_response") {
                return None;
            }
            let statuses = result["probe_statuses"].as_array()?;
            if statuses.len() != attempted as usize {
                return None;
            }
            let valid = statuses
                .iter()
                .filter(|s| matches!(s.as_str(), Some("server_hello" | "rejected")))
                .count();
            if valid != completed as usize {
                return None;
            }
            let fingerprint = if status == "success" {
                let fingerprint = result["fingerprint"].as_str()?;
                if completed != 10
                    || !statuses.iter().any(|s| s == "server_hello")
                    || fingerprint.len() != 62
                    || !fingerprint
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    || fingerprint.bytes().all(|b| b == b'0')
                {
                    return None;
                }
                Some(fingerprint.to_owned())
            } else {
                if !result["fingerprint"].is_null()
                    || (status == "no_response"
                        && (completed != 10 || statuses.iter().any(|s| s != "rejected")))
                    || (status == "partial" && completed == 10)
                {
                    return None;
                }
                None
            };
            let reference_sample = None;
            Some(JarmObservation {
                status: status.into(),
                fingerprint,
                reference_sample,
                expected_probes: 10,
                attempted_probes: attempted,
                completed_probes: completed,
                sni: result["sni"]
                    .as_str()
                    .filter(|s| s.len() <= 253 && !s.bytes().any(|b| b.is_ascii_control()))
                    .map(str::to_owned),
                field_path: format!("/evidence/{index}/result"),
            })
        })
}

pub(super) fn valid_ja3s_hash(value: &str) -> Option<String> {
    if value.len() != 32 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let lower = value.to_ascii_lowercase();
    (!lower.bytes().all(|b| b == b'0')).then_some(lower)
}

/// Computes or reads BSD-3-Clause passive JA3S (`md5(version,cipher,ext1-ext2-...)`)
/// only when either precomputed by the scanner or backed by exact ordered ServerHello
/// extension IDs so hashes are never fabricated from unordered fields.
pub(super) fn ja3s_from_tls(tls: &Value) -> Option<String> {
    if let Some(hash) = tls["ja3s"].as_str().and_then(valid_ja3s_hash) {
        return Some(hash);
    }
    let server_hello = tls.pointer("/handshake_log/server_hello")?;
    if let Some(hash) = server_hello["ja3s"].as_str().and_then(valid_ja3s_hash) {
        return Some(hash);
    }
    let version = server_hello
        .pointer("/version/value")
        .and_then(Value::as_u64)
        .filter(|&v| v <= u16::MAX as u64)?;
    let cipher = server_hello
        .pointer("/cipher_suite/value")
        .and_then(Value::as_u64)
        .filter(|&c| c <= u16::MAX as u64)?;
    let ext_ids = server_hello.get("extension_ids")?.as_array()?;
    if ext_ids.len() > 128 {
        return None;
    }
    let mut parts = Vec::with_capacity(ext_ids.len());
    for id in ext_ids {
        let code = id.as_u64().filter(|&v| v <= u16::MAX as u64)?;
        parts.push(code.to_string());
    }
    let raw = format!("{version},{cipher},{}", parts.join("-"));
    Some(hex::encode(Md5::digest(raw.as_bytes())))
}

pub(super) fn ja3s(evidence: &[Value]) -> Option<String> {
    evidence.iter().take(64).find_map(|item| {
        if item["truncated"] == true {
            return None;
        }
        let module = item["module"].as_str().unwrap_or_default();
        if matches!(module, "tls" | "https") {
            let (tls, _, _) = crate::service_fingerprint::probe_tls(item, module)?;
            return ja3s_from_tls(tls);
        }
        if item["role"] == "c2_active_probe" || module.starts_with("c2_") {
            return item["result"]["ja3s"].as_str().and_then(valid_ja3s_hash);
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn observation() -> Value {
        json!({"module":"jarm","status":"success","result":{
            "profile":"salesforce-jarm","active_probe":true,"expected_probes":10,
            "attempted_probes":10,"completed_probes":10,
            "probe_statuses":vec!["server_hello";10],"sni":"asset.example",
            "fingerprint":"41d41d41d41d41d41d41d41d41d41da0bfb9dc5a7a50dfa51c2a70be11dda8"
        }})
    }
    #[test]
    fn fingerprint_is_an_observation_without_product_or_malware_attribution() {
        let data = json!({"schema_version":2,"evidence":[observation()]});
        let result = crate::service_products::infer(Some(&data), 1234, None);
        assert!(result.products.is_empty());
        let metadata = result.product_identification;
        assert_eq!(metadata.status, "insufficient_evidence");
        assert_eq!(metadata.jarm.unwrap().completed_probes, 10);
        assert!(metadata.detection_methods[0].observed);
        assert!(metadata.detection_methods[0].additional_probe);
        assert!(!metadata.detection_methods[1].observed);
        assert!(!metadata.detection_methods[1].additional_probe);
    }
    #[test]
    fn historical_samples_are_unique_and_never_create_a_product() {
        use std::collections::HashSet;
        let mut fingerprints = HashSet::new();
        let mut ids = HashSet::new();
        let defaults = super::super::rules::default_document();
        let rules = super::super::rules::default_rules();
        for sample in defaults["jarm_rules"].as_array().unwrap() {
            let fingerprint = sample["fingerprints"][0].as_str().unwrap();
            let id = sample["id"].as_str().unwrap();
            assert!(fingerprints.insert(fingerprint));
            assert!(ids.insert(id));
            let mut item = observation();
            item["result"]["fingerprint"] = json!(fingerprint);
            let data = json!({"schema_version":2, "evidence":[item]});
            let result = crate::service_products::infer(Some(&data), 1234, None);
            assert!(result.products.is_empty());
            let observation = result.product_identification.jarm.unwrap();
            let reference = observation.reference_sample.as_ref().unwrap();
            assert_eq!(reference.id, id);
            assert_eq!(
                reference.source_url.as_deref(),
                sample["source_url"].as_str()
            );
            assert!(!reference.custom);
            assert_eq!(
                reference.overlap,
                sample["overlap"].as_u64().map(|n| n as u32)
            );
            for product in sample["corroborates"].as_array().unwrap() {
                let product = product.as_str().unwrap();
                let rule = rules.jarm_rule(fingerprint);
                assert!(
                    observation
                        .corroborate(product, Some("ASSET.EXAMPLE"), rule)
                        .is_some()
                );
                assert!(
                    observation
                        .corroborate(product, Some("other.example"), rule)
                        .is_none()
                );
                assert!(observation.corroborate(product, None, rule).is_none());
            }
        }
        assert_eq!(fingerprints.len(), 14);
    }

    #[test]
    fn rejects_incomplete_zero_malformed_and_inconsistent_success_hashes() {
        let base = observation();
        for (path, value) in [
            ("/result/completed_probes", json!(9)),
            ("/result/expected_probes", json!(9)),
            ("/result/active_probe", json!(false)),
            ("/result/fingerprint", json!("0".repeat(62))),
            ("/result/fingerprint", json!("A".repeat(62))),
            ("/result/fingerprint", json!("f".repeat(63))),
            ("/result/probe_statuses", json!(vec!["rejected"; 10])),
            ("/status", json!("partial")),
            ("/truncated", json!(true)),
        ] {
            let mut item = base.clone();
            if path == "/truncated" {
                item["truncated"] = value;
            } else {
                *item.pointer_mut(path).unwrap() = value;
            }
            assert!(jarm(&[item]).is_none(), "{path}");
        }
    }
    #[test]
    fn partial_and_rejected_observations_never_publish_a_hash() {
        let mut item = observation();
        item["result"]["fingerprint"] = Value::Null;
        item["status"] = json!("partial");
        item["result"]["completed_probes"] = json!(9);
        item["result"]["probe_statuses"][9] = json!("timeout");
        let partial = jarm(&[item.clone()]).unwrap();
        assert_eq!(partial.status, "partial");
        assert!(partial.fingerprint.is_none());
        item["status"] = json!("no_response");
        item["result"]["completed_probes"] = json!(10);
        item["result"]["probe_statuses"] = json!(vec!["rejected"; 10]);
        assert!(jarm(&[item]).unwrap().fingerprint.is_none());
    }
    #[test]
    fn passive_protocol_observations_are_not_described_as_active_probes() {
        let evidence = vec![json!({"module":"opcua_pubsub","status":"success"})];
        let methods = catalog(&evidence);
        let protocol = methods
            .iter()
            .find(|m| m.id == "protocol_fingerprint")
            .unwrap();
        assert!(protocol.observed);
        assert!(!protocol.active_probe);
        let mut mixed = evidence;
        mixed.push(json!({"module":"ssh","status":"success"}));
        assert!(
            catalog(&mixed)
                .iter()
                .find(|m| m.id == "protocol_fingerprint")
                .unwrap()
                .active_probe
        );
    }
    #[test]
    fn legacy_serialized_metadata_defaults_without_claiming_collection() {
        let legacy = json!({"status":"not_matched","coverage":"complete","ruleset_revision":2,"observed_at":1234,"stale":false,"observation_ref":null});
        let restored: crate::service_products::Identification =
            serde_json::from_value(legacy).unwrap();
        assert!(restored.jarm.is_none());
        assert!(restored.detection_methods.is_empty());
    }
}
