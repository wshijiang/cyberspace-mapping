use futures_util::future::BoxFuture;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde::Deserialize;
use std::net::IpAddr;

use crate::network_proxy::GlobalProxyState;

use super::{
    Proof, VerificationError,
    config::{HumanVerificationConfig, ProviderKind},
    provider::{
        PublicConfig, VerificationProvider, WidgetConfig, build_default_client,
        read_bounded_response, resolve_client,
    },
};

const VALIDATE_ENDPOINT: &str = "https://gcaptcha4.geetest.com/validate";

pub(super) struct Geetest {
    client: reqwest::Client,
    config: HumanVerificationConfig,
    endpoint: String,
    network_proxy: Option<GlobalProxyState>,
}

#[derive(Deserialize)]
struct Response {
    status: Option<String>,
    result: Option<String>,
    #[allow(dead_code)]
    reason: Option<String>,
    code: Option<String>,
}

fn valid_field(value: Option<&str>) -> Option<&str> {
    let value = value?.trim();
    if value.is_empty() || value.len() > 2048 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value)
}

fn sign_lot_number(captcha_key: &str, lot_number: &str) -> Result<String, VerificationError> {
    let key = PKey::hmac(captcha_key.as_bytes())
        .map_err(|_| VerificationError::Unavailable("signing_error"))?;
    let mut signer = Signer::new(MessageDigest::sha256(), &key)
        .map_err(|_| VerificationError::Unavailable("signing_error"))?;
    signer
        .update(lot_number.as_bytes())
        .map_err(|_| VerificationError::Unavailable("signing_error"))?;
    let mac = signer
        .sign_to_vec()
        .map_err(|_| VerificationError::Unavailable("signing_error"))?;
    Ok(hex::encode(mac))
}

impl Geetest {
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
            endpoint: VALIDATE_ENDPOINT.into(),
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

    async fn validate(&self, proof: &Proof) -> Result<(), VerificationError> {
        let lot_number =
            valid_field(proof.lot_number.as_deref()).ok_or(VerificationError::InvalidInput)?;
        let captcha_output =
            valid_field(proof.captcha_output.as_deref()).ok_or(VerificationError::InvalidInput)?;
        let pass_token =
            valid_field(proof.pass_token.as_deref()).ok_or(VerificationError::InvalidInput)?;
        let gen_time =
            valid_field(proof.gen_time.as_deref()).ok_or(VerificationError::InvalidInput)?;

        let sign_token = sign_lot_number(&self.config.geetest.captcha_key, lot_number)?;
        let form = [
            ("lot_number", lot_number),
            ("captcha_output", captcha_output),
            ("pass_token", pass_token),
            ("gen_time", gen_time),
            ("sign_token", sign_token.as_str()),
        ];
        let client =
            resolve_client(&self.client, &self.config, self.network_proxy.as_ref()).await?;
        let response = client
            .post(&self.endpoint)
            .query(&[("captcha_id", self.config.geetest.captcha_id.as_str())])
            .form(&form)
            .send()
            .await
            .map_err(|_| VerificationError::Unavailable("transport"))?;
        let bytes = read_bounded_response(response).await?;
        let result: Response = serde_json::from_slice(&bytes)
            .map_err(|_| VerificationError::Unavailable("invalid_response"))?;
        match result.status.as_deref() {
            Some("success") => {}
            Some("error") => {
                return if matches!(result.code.as_deref(), Some("-50001" | "-50002" | "-50005")) {
                    Err(VerificationError::Unavailable("provider_error"))
                } else {
                    Err(VerificationError::Rejected("invalid_token"))
                };
            }
            _ => return Err(VerificationError::Unavailable("invalid_response")),
        }
        if result.result.as_deref() == Some("success") {
            Ok(())
        } else {
            Err(VerificationError::Rejected("invalid_token"))
        }
    }
}

impl VerificationProvider for Geetest {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Geetest
    }

    fn public_config(&self) -> PublicConfig {
        PublicConfig {
            schema_version: 1,
            provider: self.kind(),
            actions: vec!["login", "do_not_scan"],
            widget: Some(WidgetConfig {
                site_key: self.config.geetest.captcha_id.clone(),
                theme: "auto",
                size: "normal",
            }),
        }
    }

    fn validate_proof(&self, proof: &Proof) -> Result<(), VerificationError> {
        if valid_field(proof.lot_number.as_deref()).is_none()
            || valid_field(proof.captcha_output.as_deref()).is_none()
            || valid_field(proof.pass_token.as_deref()).is_none()
            || valid_field(proof.gen_time.as_deref()).is_none()
        {
            return Err(VerificationError::InvalidInput);
        }
        Ok(())
    }

    fn verify<'a>(
        &'a self,
        proof: &'a Proof,
        _action: &'static str,
        _client_ip: Option<IpAddr>,
    ) -> BoxFuture<'a, Result<(), VerificationError>> {
        Box::pin(self.validate(proof))
    }
}
