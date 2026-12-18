//! Deployment-pinned OIDC transport and ID token validation.
use std::sync::Arc;
use std::time::{Duration, Instant};

use actix_web::http::StatusCode;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use openidconnect::core::{
    CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
};
use openidconnect::{ClientId, IssuerUrl, Nonce};
use reqwest::{Client, Url};
use serde::Deserialize;
use tokio::sync::Mutex;

use super::{ClientAuthentication, Settings, https_url};
use crate::open_api::{ApiError, Result};

const METADATA_TTL: Duration = Duration::from_secs(300);
const REFRESH_COOLDOWN: Duration = Duration::from_secs(20);
const MAX_DOCUMENT: usize = 128 * 1024;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TrustConfig {
    pub issuer: String,
    pub web_origin: String,
    pub callback_origin: String,
    pub ca_certificate_file: Option<std::path::PathBuf>,
}

pub(crate) struct Provider {
    trust: TrustConfig,
    client: std::io::Result<Client>,
    cache: Mutex<Cache>,
}

#[derive(Default)]
struct Cache {
    loaded: Option<(Instant, Arc<Metadata>)>,
    last_attempt: Option<Instant>,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    code_challenge_methods_supported: Vec<String>,
    id_token_signing_alg_values_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

pub(super) struct Metadata {
    pub authorization: Url,
    token: Url,
    algorithms: Vec<CoreJwsSigningAlgorithm>,
    auth_methods: Option<Vec<String>>,
    jwks: CoreJsonWebKeySet,
}

pub(super) struct Identity {
    pub subject: String,
    pub sid: Option<String>,
    pub auth_time: Option<i64>,
}

impl Provider {
    pub(super) fn completion_url(&self, path: &str) -> String {
        if crate::frontend_deployment::validate_origin(&self.trust.web_origin).is_ok() {
            format!("{}{path}", self.trust.web_origin)
        } else {
            path.to_owned()
        }
    }

    pub(crate) fn new(trust: TrustConfig) -> Self {
        let client = Self::transport(&trust);
        if client.is_err() {
            tracing::warn!(event = "OidcTransportConfigurationUnavailable");
        }
        Self {
            trust,
            client,
            cache: Mutex::new(Cache::default()),
        }
    }

    fn transport(trust: &TrustConfig) -> std::io::Result<Client> {
        if !trust.issuer.is_empty() {
            https_url(&trust.issuer)
                .ok_or_else(|| std::io::Error::other("sso_trust.issuer 无效"))?;
            crate::frontend_deployment::validate_origin(&trust.web_origin)
                .and_then(|_| crate::frontend_deployment::validate_origin(&trust.callback_origin))
                .map_err(std::io::Error::other)?;
        }
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(8));
        if let Some(path) = &trust.ca_certificate_file {
            let certificates = reqwest::Certificate::from_pem_bundle(&std::fs::read(path)?)
                .map_err(std::io::Error::other)?;
            if certificates.is_empty() {
                return Err(std::io::Error::other("SSO CA 文件为空"));
            }
            builder = builder.tls_certs_merge(certificates);
        }
        builder.build().map_err(std::io::Error::other)
    }

    fn client(&self) -> Result<&Client> {
        self.client.as_ref().map_err(|_| provider_error())
    }

    pub(super) fn check(&self, settings: &Settings) -> Result<()> {
        settings.validate()?;
        if self.trust.issuer.is_empty()
            || self.trust.issuer != settings.issuer
            || self.trust.web_origin != settings.web_origin
            || format!("{}{}", self.trust.callback_origin, super::CALLBACK_PATH)
                != settings.redirect_uri
        {
            return Err(ApiError::bad("草稿与部署批准的 SSO 地址不一致"));
        }
        self.client()?;
        Ok(())
    }

    pub(super) async fn metadata(
        &self,
        settings: &Settings,
        refresh: bool,
    ) -> Result<Arc<Metadata>> {
        self.check(settings)?;
        let mut cache = self.cache.lock().await;
        if !refresh
            && let Some((loaded, value)) = &cache.loaded
            && loaded.elapsed() < METADATA_TTL
        {
            value.check_auth_method(settings)?;
            return Ok(Arc::clone(value));
        }
        if cache
            .last_attempt
            .is_some_and(|attempt| attempt.elapsed() < REFRESH_COOLDOWN)
        {
            if let Some((loaded, value)) = &cache.loaded
                && loaded.elapsed() < METADATA_TTL
            {
                value.check_auth_method(settings)?;
                return Ok(Arc::clone(value));
            }
            return Err(provider_error());
        }
        cache.last_attempt = Some(Instant::now());
        let value = Arc::new(self.fetch_metadata().await?);
        value.check_auth_method(settings)?;
        cache.loaded = Some((Instant::now(), Arc::clone(&value)));
        Ok(value)
    }

    async fn fetch_metadata(&self) -> Result<Metadata> {
        let issuer = https_url(&self.trust.issuer).ok_or_else(provider_error)?;
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.trust.issuer.trim_end_matches('/')
        );
        let discovery: Discovery = document(self.client()?.get(discovery_url)).await?;
        if discovery.issuer != self.trust.issuer
            || !discovery
                .code_challenge_methods_supported
                .iter()
                .any(|item| item == "S256")
        {
            return Err(provider_error());
        }
        let endpoint = |value: &str| {
            https_url(value)
                .filter(|url| url.origin() == issuer.origin())
                .ok_or_else(provider_error)
        };
        let jwks_url = endpoint(&discovery.jwks_uri)?;
        let authorization = endpoint(&discovery.authorization_endpoint)?;
        let token = endpoint(&discovery.token_endpoint)?;
        let algorithms: Vec<_> = discovery
            .id_token_signing_alg_values_supported
            .iter()
            .filter_map(|value| match value.as_str() {
                "RS256" => Some(CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256),
                "ES256" => Some(CoreJwsSigningAlgorithm::EcdsaP256Sha256),
                "EdDSA" => Some(CoreJwsSigningAlgorithm::EdDsa),
                _ => None,
            })
            .collect();
        let jwks: CoreJsonWebKeySet = document(self.client()?.get(jwks_url)).await?;
        if algorithms.is_empty() || jwks.keys().is_empty() || jwks.keys().len() > 32 {
            return Err(provider_error());
        }
        Ok(Metadata {
            authorization,
            token,
            algorithms,
            auth_methods: discovery.token_endpoint_auth_methods_supported,
            jwks,
        })
    }

    pub(super) async fn exchange(
        &self,
        settings: &Settings,
        secret: &str,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<Identity> {
        let metadata = self.metadata(settings, false).await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", settings.redirect_uri.as_str()),
            ("code_verifier", verifier),
        ];
        let mut request = self.client()?.post(metadata.token.clone());
        match settings.client_authentication {
            ClientAuthentication::ClientSecretBasic => {
                request =
                    request.basic_auth(form_value(&settings.client_id), Some(form_value(secret)));
            }
            ClientAuthentication::ClientSecretPost => {
                form.extend([
                    ("client_id", settings.client_id.as_str()),
                    ("client_secret", secret),
                ]);
            }
        }
        #[derive(Deserialize)]
        struct Response {
            id_token: String,
        }
        let token: Response = document(request.form(&form)).await?;
        if token.id_token.len() > 16 * 1024 {
            return Err(provider_error());
        }
        let unverified_header = token.id_token.split('.').next().and_then(decode_b64);
        let metadata = if unverified_header
            .as_deref()
            .and_then(|header| serde_json::from_slice::<Header>(header).ok())
            .and_then(|header| header.kid)
            .is_some_and(|kid| {
                !metadata.jwks.keys().iter().any(|key| {
                    use openidconnect::JsonWebKey;
                    key.key_id().is_some_and(|id| id.as_str() == kid)
                })
            }) {
            self.metadata(settings, true).await?
        } else {
            metadata
        };
        verify(&metadata, settings, &token.id_token, nonce)
    }
}

#[derive(Deserialize)]
struct Header {
    kid: Option<String>,
}

impl Metadata {
    fn check_auth_method(&self, settings: &Settings) -> Result<()> {
        let method = match settings.client_authentication {
            ClientAuthentication::ClientSecretBasic => "client_secret_basic",
            ClientAuthentication::ClientSecretPost => "client_secret_post",
        };
        if self
            .auth_methods
            .as_ref()
            .is_some_and(|methods| !methods.iter().any(|known| known == method))
        {
            return Err(ApiError::bad("身份提供方未声明支持所选客户端认证方式"));
        }
        Ok(())
    }
}

fn form_value(input: &str) -> String {
    let mut url = Url::parse("https://localhost").expect("static URL");
    url.query_pairs_mut().append_pair("v", input);
    url.query()
        .and_then(|query| query.strip_prefix("v="))
        .unwrap_or_default()
        .to_owned()
}

fn decode_b64(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).ok()
}

fn verify(
    metadata: &Metadata,
    settings: &Settings,
    token: &str,
    expected_nonce: &str,
) -> Result<Identity> {
    let issuer = IssuerUrl::new(settings.issuer.clone()).map_err(|_| provider_error())?;
    let verifier = CoreIdTokenVerifier::new_public_client(
        ClientId::new(settings.client_id.clone()),
        issuer,
        metadata.jwks.clone(),
    )
    .set_allowed_algs(metadata.algorithms.clone());
    let token_header = token
        .split('.')
        .next()
        .and_then(decode_b64)
        .ok_or_else(provider_error)?;
    let header: serde_json::Value =
        serde_json::from_slice(&token_header).map_err(|_| provider_error())?;
    if ["crit", "jku", "jwk", "x5u", "x5c"]
        .iter()
        .any(|name| header.get(*name).is_some())
    {
        return Err(provider_error());
    }
    let compact: CoreIdToken = token.parse().map_err(|_| provider_error())?;
    let claims = compact
        .claims(&verifier, &Nonce::new(expected_nonce.to_owned()))
        .map_err(|_| provider_error())?;
    let now = chrono::Utc::now().timestamp();
    let issued = claims.issue_time().timestamp();
    if claims
        .authorized_party()
        .is_some_and(|party| party.as_str() != settings.client_id)
        || (claims.audiences().len() > 1 && claims.authorized_party().is_none())
        || issued < now - 360
        || issued > now + 60
        || claims.subject().is_empty()
        || claims.subject().len() > 255
    {
        return Err(provider_error());
    }
    // Only interpret extra claims after the compact token has passed signature verification.
    let payload = token
        .split('.')
        .nth(1)
        .and_then(decode_b64)
        .ok_or_else(provider_error)?;
    let payload: serde_json::Value =
        serde_json::from_slice(&payload).map_err(|_| provider_error())?;
    if payload
        .get("nbf")
        .is_some_and(|value| value.as_i64().is_none_or(|time| time > now + 60))
    {
        return Err(provider_error());
    }
    let auth_time = claims.auth_time().map(|time| time.timestamp());
    if auth_time.is_some_and(|time| time > now + 60) {
        return Err(provider_error());
    }
    Ok(Identity {
        subject: claims.subject().as_str().to_owned(),
        sid: payload
            .get("sid")
            .and_then(serde_json::Value::as_str)
            .filter(|sid| !sid.is_empty() && sid.len() <= 255)
            .map(str::to_owned),
        auth_time,
    })
}

async fn document<T: serde::de::DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T> {
    let mut response = request.send().await.map_err(|_| provider_error())?;
    if !response.status().is_success()
        || response
            .content_length()
            .is_some_and(|size| size > MAX_DOCUMENT as u64)
    {
        return Err(provider_error());
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| provider_error())? {
        if bytes.len() + chunk.len() > MAX_DOCUMENT {
            return Err(provider_error());
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| provider_error())
}

fn provider_error() -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "oidc_provider_error",
        "身份提供方验证失败",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn signed_id_token_requires_exact_local_claims() {
        let key = openssl::pkey::PKey::generate_ed25519().unwrap();
        let keyset = serde_json::from_value(json!({"keys":[{
            "kty":"OKP","crv":"Ed25519","use":"sig","kid":"trial","alg":"EdDSA",
            "x":URL_SAFE_NO_PAD.encode(key.raw_public_key().unwrap())
        }]}))
        .unwrap();
        let settings: Settings = serde_json::from_value(json!({
            "issuer":"https://identity.example.com/realm/","client_id":"console",
            "display_name":"SSO","client_authentication":"client_secret_basic",
            "redirect_uri":"https://ui.example.com/api/auth/oidc/callback",
            "web_origin":"https://ui.example.com","session_ttl_seconds":600
        }))
        .unwrap();
        let metadata = Metadata {
            authorization: Url::parse("https://identity.example.com/authorize").unwrap(),
            token: Url::parse("https://identity.example.com/token").unwrap(),
            algorithms: vec![CoreJwsSigningAlgorithm::EdDsa],
            auth_methods: None,
            jwks: keyset,
        };
        let now = chrono::Utc::now().timestamp();
        let base = json!({"iss":settings.issuer,"sub":"opaque-subject","aud":"console",
            "exp":now+300,"iat":now,"nonce":"expected","sid":"provider-session"});
        let sign = |payload: &serde_json::Value| {
            let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"trial"}"#);
            let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
            let signing = format!("{header}.{body}");
            let mut signer = openssl::sign::Signer::new_without_digest(&key).unwrap();
            let signature = signer.sign_oneshot_to_vec(signing.as_bytes()).unwrap();
            format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature))
        };
        assert_eq!(
            verify(&metadata, &settings, &sign(&base), "expected")
                .unwrap()
                .subject,
            "opaque-subject"
        );
        assert!(verify(&metadata, &settings, &sign(&base), "wrong").is_err());
        for (claim, value) in [
            ("iss", json!("https://identity.example.com/realm")),
            ("aud", json!("wrong-client")),
            ("azp", json!("wrong-client")),
            ("exp", json!(now - 300)),
            ("nbf", json!(now + 120)),
        ] {
            let mut invalid = base.clone();
            invalid[claim] = value;
            assert!(
                verify(&metadata, &settings, &sign(&invalid), "expected").is_err(),
                "{claim}"
            );
        }
    }
}
