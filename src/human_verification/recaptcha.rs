use futures_util::future::BoxFuture;
use serde::Deserialize;
use std::net::IpAddr;

use crate::network_proxy::GlobalProxyState;

use super::{
    Proof, VerificationError,
    config::{HumanVerificationConfig, ProviderKind},
    provider::{
        PublicConfig, VerificationProvider, WidgetConfig, build_default_client, hostname_allowed,
        read_bounded_response, resolve_client,
    },
};

const SITEVERIFY: &str = "https://www.google.com/recaptcha/api/siteverify";

pub(super) struct Recaptcha {
    client: reqwest::Client,
    config: HumanVerificationConfig,
    endpoint: String,
    network_proxy: Option<GlobalProxyState>,
}

#[derive(Deserialize)]
struct Response {
    success: bool,
    hostname: Option<String>,
    #[serde(default, rename = "error-codes")]
    error_codes: Vec<String>,
}

impl Recaptcha {
    pub(super) fn new(config: HumanVerificationConfig) -> std::io::Result<Self> {
        Self::build(config, None)
    }

    pub(super) fn new_with_proxy(
        config: HumanVerificationConfig,
        network_proxy: GlobalProxyState,
    ) -> std::io::Result<Self> {
        Self::build(config, Some(network_proxy))
    }

    fn build(
        config: HumanVerificationConfig,
        network_proxy: Option<GlobalProxyState>,
    ) -> std::io::Result<Self> {
        let client = build_default_client(&config)?;
        Ok(Self {
            client,
            config,
            endpoint: SITEVERIFY.into(),
            network_proxy,
        })
    }

    #[cfg(test)]
    pub(super) fn with_endpoint(config: HumanVerificationConfig, endpoint: String) -> Self {
        Self {
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            config,
            endpoint,
            network_proxy: None,
        }
    }

    async fn validate(
        &self,
        token: &str,
        client_ip: Option<IpAddr>,
    ) -> Result<(), VerificationError> {
        let mut form = vec![
            ("secret", self.config.recaptcha.secret_key.clone()),
            ("response", token.to_owned()),
        ];
        if self.config.send_remote_ip
            && let Some(ip) = client_ip
        {
            form.push(("remoteip", ip.to_string()));
        }
        let client =
            resolve_client(&self.client, &self.config, self.network_proxy.as_ref()).await?;
        let response = client
            .post(&self.endpoint)
            .form(&form)
            .send()
            .await
            .map_err(|_| VerificationError::Unavailable("transport"))?;
        let bytes = read_bounded_response(response).await?;
        let result: Response = serde_json::from_slice(&bytes)
            .map_err(|_| VerificationError::Unavailable("invalid_response"))?;
        if !result.success {
            return if result.error_codes.iter().any(|v| {
                matches!(
                    v.as_str(),
                    "missing-input-secret" | "invalid-input-secret" | "bad-request"
                )
            }) {
                Err(VerificationError::Unavailable("provider_error"))
            } else {
                Err(VerificationError::Rejected("invalid_token"))
            };
        }
        if !hostname_allowed(
            result.hostname.as_deref(),
            &self.config.recaptcha.allowed_hostnames,
        ) {
            return Err(VerificationError::Rejected("hostname_mismatch"));
        }
        Ok(())
    }
}

impl VerificationProvider for Recaptcha {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Recaptcha
    }

    fn public_config(&self) -> PublicConfig {
        PublicConfig {
            schema_version: 1,
            provider: self.kind(),
            actions: vec!["login", "do_not_scan"],
            widget: Some(WidgetConfig {
                site_key: self.config.recaptcha.site_key.clone(),
                theme: "auto",
                size: "normal",
            }),
        }
    }

    fn validate_proof(&self, proof: &Proof) -> Result<(), VerificationError> {
        if proof.token.trim().is_empty() || proof.token.len() > 4096 {
            return Err(VerificationError::InvalidInput);
        }
        Ok(())
    }

    fn verify<'a>(
        &'a self,
        proof: &'a Proof,
        _action: &'static str,
        client_ip: Option<IpAddr>,
    ) -> BoxFuture<'a, Result<(), VerificationError>> {
        Box::pin(self.validate(&proof.token, client_ip))
    }
}
