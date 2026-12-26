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

const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

pub(super) struct Turnstile {
    client: reqwest::Client,
    config: HumanVerificationConfig,
    endpoint: String,
    network_proxy: Option<GlobalProxyState>,
}

#[derive(Deserialize)]
struct Response {
    success: bool,
    hostname: Option<String>,
    action: Option<String>,
    #[serde(default, rename = "error-codes")]
    error_codes: Vec<String>,
}

impl Turnstile {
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
        // Local mock requests must not depend on the developer's outbound proxy.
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
        action: &'static str,
        client_ip: Option<IpAddr>,
    ) -> Result<(), VerificationError> {
        let mut body =
            serde_json::json!({"secret": self.config.turnstile.secret_key, "response": token});
        if self.config.send_remote_ip
            && let Some(ip) = client_ip
        {
            body["remoteip"] = ip.to_string().into();
        }
        let client =
            resolve_client(&self.client, &self.config, self.network_proxy.as_ref()).await?;
        let response = client
            .post(&self.endpoint)
            .json(&body)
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
                    "missing-input-secret"
                        | "invalid-input-secret"
                        | "internal-error"
                        | "bad-request"
                )
            }) {
                Err(VerificationError::Unavailable("provider_error"))
            } else {
                Err(VerificationError::Rejected("invalid_token"))
            };
        }
        if !hostname_allowed(
            result.hostname.as_deref(),
            &self.config.turnstile.allowed_hostnames,
        ) {
            return Err(VerificationError::Rejected("hostname_mismatch"));
        }
        if result.action.as_deref() != Some(action) {
            return Err(VerificationError::Rejected("action_mismatch"));
        }
        Ok(())
    }
}

impl VerificationProvider for Turnstile {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Turnstile
    }

    fn public_config(&self) -> PublicConfig {
        PublicConfig {
            schema_version: 1,
            provider: self.kind(),
            actions: vec!["login", "do_not_scan"],
            widget: Some(WidgetConfig {
                site_key: self.config.turnstile.site_key.clone(),
                theme: "auto",
                size: "flexible",
            }),
        }
    }

    fn validate_proof(&self, proof: &Proof) -> Result<(), VerificationError> {
        if proof.token.trim().is_empty() || proof.token.len() > 2048 {
            return Err(VerificationError::InvalidInput);
        }
        Ok(())
    }

    fn verify<'a>(
        &'a self,
        proof: &'a Proof,
        action: &'static str,
        client_ip: Option<IpAddr>,
    ) -> BoxFuture<'a, Result<(), VerificationError>> {
        Box::pin(self.validate(&proof.token, action, client_ip))
    }
}
