//! Bounded, offline deployment candidates from the observed leaf certificate.
//! Sliver covers the default multiplayer service and a documented mTLS profile.
//! QakBot scope: a historical certificate heuristic, never family confirmation.
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

use crate::service_fingerprint::{Match, leaf_certificate, probe_tls};

use super::{
    Evidence, Product, ProductCategory,
    detection_methods::JarmObservation,
    rules::{Context, RuleSet},
};

pub(super) const QAKBOT: &str = "qakbot";
const MAX_DN_BYTES: usize = 1024;
const QAKBOT_SOURCE: &str = "https://www.embeeresearch.io/advanced-threat-intel-queries-catching-83-qakbot-servers-with-regex-censys-and-tls-certificates/";

// Deliberately narrower than the published hunting query: full DN shapes must
// match, and the subject/issuer country and CN must agree on the same leaf.
static QAKBOT_SUBJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\AC=([A-Z]{2}), OU=([A-Za-z0-9.]+(?: [A-Za-z0-9.]+)*), CN=([a-z]+\.[a-z]+)\z")
        .expect("valid QakBot subject pattern")
});
static QAKBOT_ISSUER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\AC=([A-Z]{2}), ST=[A-Za-z]{2}, L=[A-Za-z]+, O=[A-Za-z0-9.]+(?: [A-Za-z0-9.]+)*, CN=([a-z]+\.[a-z]+)\z"
).expect("valid QakBot issuer pattern")
});

fn dn<'a>(leaf: &'a Value, field: &str) -> Option<&'a str> {
    leaf[field]
        .as_str()
        .filter(|value| !value.is_empty() && value.len() <= MAX_DN_BYTES)
}

fn qakbot(leaf: &Value) -> Option<Vec<(&'static str, String)>> {
    let subject = dn(leaf, "subject_dn")?;
    let issuer = dn(leaf, "issuer_dn")?;
    let subject_fields = QAKBOT_SUBJECT.captures(subject)?;
    let issuer_fields = QAKBOT_ISSUER.captures(issuer)?;
    if subject_fields[1] != issuer_fields[1]
        || subject_fields[3] != issuer_fields[2]
        || subject_fields[2].eq_ignore_ascii_case("Domain Control Validated")
    {
        return None;
    }
    Some(vec![
        ("subject_dn", subject.into()),
        ("issuer_dn", issuer.into()),
    ])
}

pub(super) fn matches(data: Option<&Value>) -> Vec<Match<'_>> {
    let Some(evidence) = data
        .filter(|value| value["schema_version"] == 2)
        .and_then(|value| value["evidence"].as_array())
    else {
        return Vec::new();
    };
    let mut matches = Vec::new();
    for (index, probe) in evidence.iter().take(64).enumerate() {
        let module = probe["module"].as_str().unwrap_or_default();
        if !matches!(module, "tls" | "https") {
            continue;
        }
        let Some((tls, response, path)) = probe_tls(probe, module) else {
            continue;
        };
        let Some((leaf, leaf_path)) = leaf_certificate(tls) else {
            continue;
        };
        if let Some(evidence) = qakbot(leaf) {
            matches.push(Match {
                family: QAKBOT,
                rule_id: "qakbot_historical_certificate_shape",
                source_url: QAKBOT_SOURCE,
                probe: module,
                evidence_path: format!("/evidence/{index}/result{path}{leaf_path}"),
                sni: tls
                    .pointer("/handshake_log/client_hello/server_name")
                    .and_then(Value::as_str),
                http_host: response
                    .and_then(|value| {
                        value
                            .pointer("/request/host")
                            .or_else(|| value.pointer("/request/url/host"))
                    })
                    .and_then(Value::as_str),
                evidence,
            });
        }
    }
    matches
}

pub(super) fn candidates(
    probe: &Value,
    module: &str,
    index: usize,
    rules: &RuleSet,
    jarm: Option<&JarmObservation>,
) -> Vec<Product> {
    let Some((tls, response, path)) = probe_tls(probe, module) else {
        return Vec::new();
    };
    let Some((leaf, leaf_path)) = leaf_certificate(tls) else {
        return Vec::new();
    };
    let field_path = format!("/evidence/{index}/result{path}{leaf_path}");
    let context = Context {
        probe: module,
        field_path: &field_path,
        sni: tls
            .pointer("/handshake_log/client_hello/server_name")
            .and_then(Value::as_str),
        http_host: response.and_then(|response| {
            response
                .pointer("/request/host")
                .or_else(|| response.pointer("/request/url/host"))
                .and_then(Value::as_str)
        }),
    };
    let mut products = rules.tls_products(tls, leaf, &context);
    if let Some(native) = rules.native_rule("sliver_mtls_listener_profile")
        && let Some(mut product) = jarm.and_then(|jarm| sliver_mtls(leaf, &context, jarm))
    {
        for evidence in &mut product.evidence {
            evidence.source_url = native.references.first().cloned();
        }
        products.push(product);
    }
    products
}

fn sliver_mtls(leaf: &Value, context: &Context<'_>, jarm: &JarmObservation) -> Option<Product> {
    let reference = jarm
        .reference_sample
        .as_ref()
        .filter(|sample| sample.id == "sliver_mtls")?;
    let sni = context.sni.filter(|name| jarm.same_sni(name))?;
    let subject = dn(leaf, "subject_dn")?;
    let common_name = subject.strip_prefix("CN=")?;
    let issuer_empty = leaf["issuer_dn"].as_str().is_none_or(str::is_empty)
        && leaf["issuer"]
            .as_object()
            .is_some_and(serde_json::Map::is_empty);
    let signature = leaf
        .pointer("/signature/signature_algorithm/name")
        .or_else(|| leaf.pointer("/signature_algorithm/name"))?
        .as_str()?;
    let start =
        chrono::DateTime::parse_from_rfc3339(leaf.pointer("/validity/start")?.as_str()?).ok()?;
    let end =
        chrono::DateTime::parse_from_rfc3339(leaf.pointer("/validity/end")?.as_str()?).ok()?;
    let validity_seconds = end.signed_duration_since(start).num_seconds();
    if !issuer_empty
        || !common_name.eq_ignore_ascii_case(sni)
        || leaf.pointer("/signature/self_signed")?.as_bool()?
        || !matches!(
            signature.to_ascii_lowercase().as_str(),
            "ecdsa-sha256"
                | "ecdsa-sha384"
                | "ecdsa-sha512"
                | "ecdsa_sha256"
                | "ecdsa_sha384"
                | "ecdsa_sha512"
                | "ecdsawithsha256"
                | "ecdsawithsha384"
                | "ecdsawithsha512"
        )
        || !matches!(validity_seconds, 63_072_000 | 94_608_000)
    {
        return None;
    }
    Some(Product {
        id: "sliver".into(),
        name: "Sliver".into(),
        category: ProductCategory::C2,
        component: Some("mTLS listener".into()),
        version: None,
        assessment: "suspected".into(),
        basis: "certificate_template".into(),
        observation: None,
        evidence: vec![Evidence {
            detection_method: Some("tls_certificate".into()),
            rule_id: "sliver_mtls_listener_profile".into(),
            probe: context.probe.into(),
            field_path: context.field_path.into(),
            details: vec![
                ("subject_dn".into(), subject.into()),
                ("issuer_dn".into(), "(empty)".into()),
                ("signature_algorithm".into(), signature.into()),
                (
                    "validity_days".into(),
                    (validity_seconds / 86_400).to_string(),
                ),
            ],
            sni: Some(sni.into()),
            http_host: context.http_host.map(str::to_owned),
            source_url: reference.source_url.clone(),
        }],
    })
}
