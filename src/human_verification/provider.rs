use futures_util::future::BoxFuture;
use serde::Serialize;
use std::{net::IpAddr, time::Duration};

use crate::{
    network_proxy::GlobalProxyState,
    outbound_proxy::{ProxyConfig, ProxyMode},
};

use super::{
    Proof, VerificationError,
    config::{HumanVerificationConfig, ProviderKind, hostname},
};

pub(super) const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Serialize)]
pub struct PublicConfig {
    pub schema_version: u8,
    pub provider: ProviderKind,
    pub actions: Vec<&'static str>,
    pub widget: Option<WidgetConfig>,
}

#[derive(Serialize)]
pub struct WidgetConfig {
    pub site_key: String,
    pub theme: &'static str,
    pub size: &'static str,
}

/// Adapters own provider-specific response checks; callers only receive a decision.
pub(super) trait VerificationProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    fn public_config(&self) -> PublicConfig;
    fn validate_proof(&self, proof: &Proof) -> Result<(), VerificationError>;
    fn verify<'a>(
        &'a self,
        proof: &'a Proof,
        action: &'static str,
        client_ip: Option<IpAddr>,
    ) -> BoxFuture<'a, Result<(), VerificationError>>;
}

pub(super) fn build_default_client(
    config: &HumanVerificationConfig,
) -> std::io::Result<reqwest::Client> {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_millis(config.connect_timeout_ms))
        .timeout(Duration::from_millis(config.timeout_ms))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| std::io::Error::other("cannot initialize human verification HTTP client"))
}

pub(super) async fn resolve_client(
    default_client: &reqwest::Client,
    config: &HumanVerificationConfig,
    network_proxy: Option<&GlobalProxyState>,
) -> Result<reqwest::Client, VerificationError> {
    match network_proxy {
        Some(network_proxy) => {
            let local = ProxyConfig {
                mode: ProxyMode::System,
                url: String::new(),
            };
            let effective = network_proxy
                .resolve(&local)
                .await
                .map_err(|_| VerificationError::Unavailable("proxy_configuration"))?;
            let builder = reqwest::Client::builder()
                .https_only(true)
                .connect_timeout(Duration::from_millis(config.connect_timeout_ms))
                .timeout(Duration::from_millis(config.timeout_ms))
                .redirect(reqwest::redirect::Policy::none());
            effective
                .apply_to(builder)
                .map_err(|_| VerificationError::Unavailable("proxy_configuration"))?
                .build()
                .map_err(|_| VerificationError::Unavailable("proxy_configuration"))
        }
        None => Ok(default_client.clone()),
    }
}

pub(super) async fn read_bounded_response(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, VerificationError> {
    if !response.status().is_success() {
        return Err(VerificationError::Unavailable("upstream_status"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| VerificationError::Unavailable("response_read"))?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(VerificationError::Unavailable("response_size"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) fn hostname_allowed(actual: Option<&str>, allowed_hostnames: &[String]) -> bool {
    let actual_hostname = actual.and_then(hostname);
    actual_hostname.is_some()
        && allowed_hostnames
            .iter()
            .filter_map(|allowed| hostname(allowed))
            .any(|allowed| {
                actual_hostname.as_ref().is_some_and(|actual| {
                    actual == &allowed || actual.ends_with(&format!(".{allowed}"))
                })
            })
}
