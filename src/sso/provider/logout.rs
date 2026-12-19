use super::*;
use serde_json::Value;

const EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";
const MAX_AGE: i64 = 300;
const CLOCK_SKEW: i64 = 30;

#[derive(Deserialize)]
struct TokenClaims {
    iss: String,
    aud: Audience,
    iat: i64,
    exp: i64,
    nbf: Option<i64>,
    jti: String,
    sid: Option<String>,
    sub: Option<String>,
    events: Value,
}

pub(in crate::sso) struct LogoutClaims {
    pub issuer: String,
    pub audiences: Vec<String>,
    pub issued_at: i64,
    pub jwt_id: String,
    pub sid: Option<String>,
    pub subject: Option<String>,
}

pub(in crate::sso) fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "oidc_logout_invalid",
        "无效的企业退出通知",
    )
}

fn claims(payload: &[u8], issuer: &str, now: i64) -> Result<LogoutClaims> {
    let payload: Value = serde_json::from_slice(payload).map_err(|_| invalid())?;
    if payload.get("nonce").is_some() {
        return Err(invalid());
    }
    let claims: TokenClaims = serde_json::from_value(payload).map_err(|_| invalid())?;
    let audiences = match claims.aud {
        Audience::Single(audience) => vec![audience],
        Audience::Multiple(audiences) => audiences,
    };
    if claims.iss != issuer
        || audiences.is_empty()
        || audiences.len() > 8
        || audiences
            .iter()
            .any(|audience| !super::super::valid_text(audience, 256))
        || !super::super::valid_text(&claims.jti, 256)
        || claims.iat > now + CLOCK_SKEW
        || claims.iat < now - MAX_AGE
        || claims.exp <= now - CLOCK_SKEW
        || !claims
            .exp
            .checked_sub(claims.iat)
            .is_some_and(|ttl| (1..=MAX_AGE).contains(&ttl))
        || claims.nbf.is_some_and(|nbf| nbf > now + CLOCK_SKEW)
        || !claims.events.get(EVENT).is_some_and(Value::is_object)
        || (claims.sid.is_none() && claims.sub.is_none())
        || claims
            .sid
            .as_deref()
            .is_some_and(|sid| !super::super::valid_text(sid, 255))
        || claims
            .sub
            .as_deref()
            .is_some_and(|sub| !super::super::valid_text(sub, 255))
    {
        return Err(invalid());
    }
    Ok(LogoutClaims {
        issuer: claims.iss,
        audiences,
        issued_at: claims.iat,
        jwt_id: claims.jti,
        sid: claims.sid,
        subject: claims.sub,
    })
}

struct SignedToken<'a> {
    message: &'a str,
    payload: Vec<u8>,
    signature: Vec<u8>,
    kid: String,
    algorithm: CoreJwsSigningAlgorithm,
}

impl<'a> SignedToken<'a> {
    fn parse(token: &'a str) -> Result<Self> {
        if token.len() > 16 * 1024 {
            return Err(invalid());
        }
        let (message, signature) = token.rsplit_once('.').ok_or_else(invalid)?;
        let (header, payload) = message.split_once('.').ok_or_else(invalid)?;
        let header = decode_b64(header).ok_or_else(invalid)?;
        let header: Value = serde_json::from_slice(&header).map_err(|_| invalid())?;
        if ["crit", "jku", "jwk", "x5u", "x5c"]
            .iter()
            .any(|field| header.get(*field).is_some())
            || header.get("typ").is_some_and(|typ| {
                !typ.as_str().is_some_and(|typ| {
                    typ.eq_ignore_ascii_case("logout+jwt")
                        || typ.eq_ignore_ascii_case("application/logout+jwt")
                        || typ.eq_ignore_ascii_case("JWT")
                })
            })
        {
            return Err(invalid());
        }
        let algorithm = match header.get("alg").and_then(Value::as_str) {
            Some("RS256") => CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
            Some("ES256") => CoreJwsSigningAlgorithm::EcdsaP256Sha256,
            Some("EdDSA") => CoreJwsSigningAlgorithm::EdDsa,
            _ => return Err(invalid()),
        };
        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .filter(|id| super::super::valid_text(id, 256))
            .ok_or_else(invalid)?;
        Ok(Self {
            message,
            payload: decode_b64(payload).ok_or_else(invalid)?,
            signature: decode_b64(signature).ok_or_else(invalid)?,
            kid: kid.into(),
            algorithm,
        })
    }

    fn verify(&self, metadata: &Metadata) -> Result<()> {
        if !metadata.algorithms.contains(&self.algorithm) {
            return Err(invalid());
        }
        let mut keys = metadata
            .jwks
            .keys()
            .iter()
            .filter(|key| key.key_id().is_some_and(|id| id.as_str() == self.kid));
        let key = keys.next().ok_or_else(invalid)?;
        if keys.next().is_some() {
            return Err(invalid());
        }
        key.verify_signature(&self.algorithm, self.message.as_bytes(), &self.signature)
            .map_err(|_| invalid())
    }
}

impl Provider {
    pub(in crate::sso) async fn logout_token(&self, compact: &str) -> Result<LogoutClaims> {
        https_url(&self.trust.issuer).ok_or_else(invalid)?;
        let token = SignedToken::parse(compact)?;
        let claims = claims(
            &token.payload,
            &self.trust.issuer,
            chrono::Utc::now().timestamp(),
        )?;
        let metadata = self
            .cached_metadata(false)
            .await
            .map_err(|_| ApiError::unavailable())?;
        let metadata = if metadata
            .jwks
            .keys()
            .iter()
            .any(|key| key.key_id().is_some_and(|id| id.as_str() == token.kid))
        {
            metadata
        } else {
            self.cached_metadata(true)
                .await
                .map_err(|_| ApiError::unavailable())?
        };
        token.verify(&metadata)?;
        Ok(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn verifies_signed_logout_events_and_rejects_invalid_claims_and_signatures() {
        let private_key = openssl::pkey::PKey::generate_ed25519().unwrap();
        let public_key = URL_SAFE_NO_PAD.encode(private_key.raw_public_key().unwrap());
        let metadata = Metadata {
            algorithms: vec![CoreJwsSigningAlgorithm::EdDsa],
            jwks: serde_json::from_value(json!({"keys":[{
                "kty":"OKP","crv":"Ed25519","use":"sig","kid":"example","alg":"EdDSA","x":public_key
            }]}))
            .unwrap(),
            authorization: Url::parse("https://issuer.example/authorize").unwrap(),
            token: Url::parse("https://issuer.example/token").unwrap(),
            auth_methods: None,
        };
        let header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"logout+jwt","kid":"example"}"#);
        let base = json!({
            "iss":"https://issuer.example","aud":"console","iat":100,"exp":130,
            "jti":"token-id","events":{(EVENT):{}},"sid":"session-id",
        });
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&base).unwrap());
        let message = format!("{header}.{payload}");
        let mut signer = openssl::sign::Signer::new_without_digest(&private_key).unwrap();
        let signature =
            URL_SAFE_NO_PAD.encode(signer.sign_oneshot_to_vec(message.as_bytes()).unwrap());
        let signed = format!("{message}.{signature}");
        let token = SignedToken::parse(&signed).unwrap();
        token.verify(&metadata).unwrap();
        assert_eq!(
            claims(&token.payload, "https://issuer.example", 101)
                .unwrap()
                .sid
                .as_deref(),
            Some("session-id")
        );
        let invalid_signature = format!("{message}.{}", URL_SAFE_NO_PAD.encode([0u8; 64]));
        assert!(
            SignedToken::parse(&invalid_signature)
                .unwrap()
                .verify(&metadata)
                .is_err()
        );
        for (field, value) in [
            ("nonce", Value::Null),
            ("events", json!({(EVENT):"unexpected"})),
            ("sid", Value::Null),
            ("exp", json!(500)),
            ("iat", json!(231)),
            ("jti", json!("")),
            ("aud", json!([])),
        ] {
            let mut modified = base.clone();
            modified[field] = value;
            assert!(
                claims(
                    &serde_json::to_vec(&modified).unwrap(),
                    "https://issuer.example",
                    101
                )
                .is_err(),
                "{field}"
            );
        }
        assert!(claims(&token.payload, "https://wrong.example", 101).is_err());
        assert!(claims(&token.payload, "https://issuer.example", 170).is_err());
    }
}
