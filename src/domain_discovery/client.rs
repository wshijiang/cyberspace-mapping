use super::*;
use crate::outbound_proxy::{ProxyConfig, ProxyError, ProxyMode};
use futures_util::{StreamExt, stream};
use reqwest::Client;
use serde::de::{DeserializeSeed, IgnoredAny, SeqAccess, Visitor};
use std::time::Duration;
use tokio::time::{Instant, timeout_at};

const MAX_CERTIFICATE_DOWNLOADS: usize = 100;
const MIB: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SourceError {
    pub code: &'static str,
    pub retryable: bool,
}

impl SourceError {
    const fn permanent(code: &'static str) -> Self {
        Self {
            code,
            retryable: false,
        }
    }
    const fn transient(code: &'static str) -> Self {
        Self {
            code,
            retryable: true,
        }
    }
}

impl From<ProxyError> for SourceError {
    fn from(error: ProxyError) -> Self {
        Self {
            code: error.code,
            retryable: error.retryable,
        }
    }
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code)
    }
}

/// Keep the source-specific timeout and user agent while sharing the
/// system/direct/custom proxy semantics of the rest of the server.
pub(super) fn http_client(proxy: &ProxyConfig) -> std::result::Result<Client, SourceError> {
    proxy
        .apply_to(
            Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(20))
                .user_agent("CyberspaceMapping/1.0 certificate-discovery"),
        )
        .map_err(SourceError::from)?
        .build()
        .map_err(|_| SourceError::permanent("proxy_invalid"))
}

/// reqwest does not expose typed proxy failures. The shared classifier keeps
/// stable codes without allowing raw upstream messages to escape.
fn classify_transport(error: &reqwest::Error, proxy_mode: ProxyMode) -> SourceError {
    SourceError::from(crate::outbound_proxy::classify_request_error(
        error, proxy_mode,
    ))
}

async fn bytes(
    client: &Client,
    params: &[(&str, String)],
    max: usize,
    endpoint: &str,
    proxy_mode: ProxyMode,
) -> std::result::Result<Vec<u8>, SourceError> {
    let mut response = client
        .get(endpoint)
        .query(params)
        .send()
        .await
        .map_err(|error| classify_transport(&error, proxy_mode))?;
    let status = response.status();
    if !status.is_success() {
        return Err(if status.as_u16() == 429 {
            SourceError::transient("source_rate_limited")
        } else {
            SourceError::transient("source_status")
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > max as u64)
    {
        return Err(SourceError::permanent("source_too_large"));
    }
    let mut data = vec![];
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| SourceError::transient("source_read"))?
    {
        if data.len() + chunk.len() > max {
            return Err(SourceError::permanent("source_too_large"));
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

async fn fetch(
    client: &Client,
    params: &[(&str, String)],
    max: usize,
    endpoint: &str,
    proxy_mode: ProxyMode,
    deadline: Instant,
) -> std::result::Result<Vec<u8>, SourceError> {
    if Instant::now() >= deadline {
        return Err(SourceError::transient("source_timeout"));
    }
    timeout_at(deadline, bytes(client, params, max, endpoint, proxy_mode))
        .await
        .map_err(|_| SourceError::transient("source_timeout"))?
}

#[derive(Deserialize)]
struct SearchRow {
    #[serde(default)]
    id: Value,
    #[serde(default)]
    name_value: Value,
    #[serde(default)]
    not_before: Value,
    #[serde(default)]
    not_after: Value,
}

struct SearchRows {
    limit: usize,
}

impl<'de> DeserializeSeed<'de> for SearchRows {
    type Value = (Vec<SearchRow>, bool);

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for SearchRows {
    type Value = (Vec<SearchRow>, bool);

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("an array of crt.sh search rows")
    }

    fn visit_seq<A: SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Self::Value, A::Error> {
        let mut rows = Vec::new();
        while rows.len() < self.limit {
            let Some(row) = seq.next_element()? else {
                return Ok((rows, false));
            };
            rows.push(row);
        }
        // Validate the remainder without allocating records above the configured cap.
        let truncated = seq.next_element::<IgnoredAny>()?.is_some();
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok((rows, truncated))
    }
}

pub(super) fn parse_rows(
    data: &[u8],
    out: &mut Evidence,
    limits: Limits,
) -> std::result::Result<(), SourceError> {
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let (rows, truncated) = SearchRows {
        limit: limits.ct_source_rows,
    }
    .deserialize(&mut deserializer)
    .and_then(|rows| {
        deserializer.end()?;
        Ok(rows)
    })
    .map_err(|_| SourceError::transient("source_invalid_json"))?;
    if truncated {
        out.truncate("source_rows");
    }
    let mut indexes = BTreeMap::new();
    let mut used = 0;
    for (index, cert) in out.certificates.iter().enumerate() {
        indexes.insert(cert.crtsh_id, index);
        used += cert.names.len();
    }
    for row in rows {
        let Some(id) = row.id.as_i64().filter(|id| *id > 0) else {
            continue;
        };
        // Search JSON only contains matching identities, never claim a complete SAN.
        let mut names = BTreeSet::new();
        for value in row.name_value.as_str().unwrap_or_default().lines() {
            if let Some(name) = canonical_name(value)
                && within_seed(name.strip_prefix("*.").unwrap_or(&name), &out.seed)
            {
                names.insert(name);
            }
            if names.len() > limits.certificate_names {
                out.truncate("certificate_names");
                break;
            }
        }
        if names.is_empty() {
            continue;
        }
        let index = indexes.get(&id).copied();
        let previous = index.map_or(0, |index| out.certificates[index].names.len());
        let budget = limits.certificate_names.saturating_sub(used - previous);
        if budget == 0 {
            out.truncate("certificate_names");
            continue;
        }
        if let Some(index) = index {
            names.extend(out.certificates[index].names.iter().cloned());
            if names.len() > budget {
                out.truncate("certificate_names");
            }
            out.certificates[index].names = names.into_iter().take(budget).collect();
            used = used - previous + out.certificates[index].names.len();
            continue;
        }
        if out.certificates.len() >= limits.ct_certificates {
            out.truncate("certificates");
            continue;
        }
        if names.len() > budget {
            out.truncate("certificate_names");
        }
        let names: Vec<_> = names.into_iter().take(budget).collect();
        used += names.len();
        indexes.insert(id, out.certificates.len());
        out.certificates.push(Certificate {
            crtsh_id: id,
            fingerprint_sha256: None,
            names,
            full_san: false,
            not_before: row.not_before.as_str().map(str::to_owned),
            not_after: row.not_after.as_str().map(str::to_owned),
        });
    }
    Ok(())
}
pub(super) fn enrich(
    cert: &mut Certificate,
    data: &[u8],
    limit: usize,
) -> std::result::Result<(), &'static str> {
    use openssl::x509::X509;
    let parsed = X509::from_pem(data)
        .or_else(|_| X509::from_der(data))
        .map_err(|_| "certificate_invalid")?;
    let mut names = BTreeSet::new();
    if let Some(sans) = parsed.subject_alt_names() {
        for san in sans {
            if let Some(value) = san.dnsname()
                && let Some(name) = canonical_name(value)
            {
                names.insert(name);
                if names.len() > limit {
                    return Err("certificate_too_large");
                }
            }
        }
    }
    let der = parsed.to_der().map_err(|_| "certificate_invalid")?;
    cert.fingerprint_sha256 = Some(
        openssl::sha::sha256(&der)
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect(),
    );
    cert.names = names.into_iter().collect();
    cert.full_san = true;
    Ok(())
}
pub(super) async fn collect(
    client: &Client,
    seed: &str,
    related: bool,
    proxy_mode: ProxyMode,
    limits: Limits,
) -> std::result::Result<Evidence, SourceError> {
    collect_from(client, seed, related, "https://crt.sh/", proxy_mode, limits).await
}
pub(super) async fn collect_from(
    client: &Client,
    seed: &str,
    related: bool,
    endpoint: &str,
    proxy_mode: ProxyMode,
    limits: Limits,
) -> std::result::Result<Evidence, SourceError> {
    let mut out = Evidence::empty(seed);
    let deadline = Instant::now() + Duration::from_secs(100);
    let mut successful = 0;
    let mut failures = Vec::new();
    // Merge in query order so network timing does not determine which records fit.
    let mut searches = stream::iter([seed.to_owned(), format!("%.{seed}")])
        .map(|query| async move {
            fetch(
                client,
                &[("q", query), ("output", "json".into())],
                limits.ct_response_mib * MIB,
                endpoint,
                proxy_mode,
                deadline,
            )
            .await
        })
        .buffered(limits.ct_concurrency);
    while let Some(result) = searches.next().await {
        match result.and_then(|response| parse_rows(&response, &mut out, limits)) {
            Ok(()) => successful += 1,
            Err(error) => {
                if error.code == "source_too_large" {
                    out.truncate("source_response");
                }
                out.source_errors.push(error.code.to_owned());
                failures.push(error);
            }
        }
    }
    if successful == 0 {
        if let Some(permanent) = failures.iter().find(|error| !error.retryable) {
            return Err(*permanent);
        }
        if let Some(first) = failures.first().copied()
            && failures.iter().all(|error| error.code == first.code)
        {
            return Err(first);
        }
        return Err(SourceError::transient("source_unavailable"));
    }
    if related {
        download_certificates(client, endpoint, proxy_mode, limits, deadline, &mut out).await;
    }
    out.rebuild(related, limits.discovery_names);
    Ok(out)
}

async fn download_certificates(
    client: &Client,
    endpoint: &str,
    proxy_mode: ProxyMode,
    limits: Limits,
    deadline: Instant,
    out: &mut Evidence,
) {
    if out.certificates.len() > MAX_CERTIFICATE_DOWNLOADS {
        out.truncate("certificate_downloads");
    }
    let ids: Vec<_> = out
        .certificates
        .iter()
        .take(MAX_CERTIFICATE_DOWNLOADS)
        .map(|cert| cert.crtsh_id)
        .collect();
    let mut downloads = stream::iter(ids)
        .map(|id| async move {
            fetch(
                client,
                &[("d", id.to_string())],
                MIB,
                endpoint,
                proxy_mode,
                deadline,
            )
            .await
        })
        .buffered(limits.ct_concurrency)
        .enumerate();
    let mut used: usize = out.certificates.iter().map(|cert| cert.names.len()).sum();
    while let Some((index, result)) = downloads.next().await {
        match result {
            Ok(data) => {
                let cert = &mut out.certificates[index];
                let other_names = used - cert.names.len();
                match enrich(
                    cert,
                    &data,
                    limits.certificate_names.saturating_sub(other_names),
                ) {
                    Ok(()) => used = other_names + cert.names.len(),
                    Err("certificate_too_large") => out.truncate("certificate_names"),
                    Err(_) => (),
                }
            }
            Err(error) if error.code == "source_too_large" => out.truncate("certificate_response"),
            Err(_) => (),
        }
    }
    out.incomplete_certificates = out.certificates.iter().filter(|c| !c.full_san).count();
}

/// Exercise the exact production client and source endpoint without storing
/// evidence. Used by the admin settings card to validate a proxy change.
pub(super) async fn probe(
    client: &Client,
    proxy_mode: ProxyMode,
) -> std::result::Result<(), SourceError> {
    let data = bytes(
        client,
        &[
            ("q", "proxy-test.invalid".into()),
            ("output", "json".into()),
        ],
        64 * 1024,
        "https://crt.sh/",
        proxy_mode,
    )
    .await?;
    if !data.is_empty() && serde_json::from_slice::<Value>(&data).is_err() {
        return Err(SourceError::transient("source_invalid_json"));
    }
    Ok(())
}
