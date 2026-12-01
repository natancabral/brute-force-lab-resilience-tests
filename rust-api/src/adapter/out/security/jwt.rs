use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ed25519_dalek::{Signature, Signer};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::KeyPair;
use crate::application::port::outbound::{Claims, Clock, IssuedToken, TokenIssuer};
use crate::domain::{DomainError, DomainResult, Role};

/// Tolerance applied to iat/nbf/exp, per docs/CONTRACT.md.
const CLOCK_SKEW_SECS: i64 = 30;
/// The only algorithm ever accepted. `none`, HS* and RS* are refused before
/// the signature is even looked at, so there is no algorithm confusion.
const ALG: &str = "EdDSA";

#[derive(Serialize)]
struct Header<'a> {
    alg: &'a str,
    typ: &'a str,
    kid: &'a str,
}

#[derive(Deserialize)]
struct ParsedHeader {
    alg: String,
    kid: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct JwtClaims {
    iss: String,
    /// A string or an array of strings (RFC 7519 4.1.3).
    aud: Value,
    sub: String,
    role: String,
    jti: String,
    iat: i64,
    nbf: i64,
    exp: i64,
}

/// Issues and validates EdDSA (Ed25519) JWT access tokens. Signing and
/// verification are done directly with ed25519-dalek so the accepted
/// algorithm is pinned in this file rather than by a library default.
pub struct EdDsaIssuer {
    keys: Arc<KeyPair>,
    issuer: String,
    audience: String,
    access_ttl: Duration,
    clock: Arc<dyn Clock>,
}

impl EdDsaIssuer {
    pub fn new(keys: Arc<KeyPair>, issuer: &str, audience: &str, access_ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        EdDsaIssuer { keys, issuer: issuer.into(), audience: audience.into(), access_ttl, clock }
    }

    fn encode_part<T: Serialize>(value: &T) -> DomainResult<String> {
        let json = serde_json::to_vec(value).map_err(|e| DomainError::Internal(e.to_string()))?;
        Ok(URL_SAFE_NO_PAD.encode(json))
    }

    fn audience_matches(&self, aud: &Value) -> bool {
        match aud {
            Value::String(s) => *s == self.audience,
            Value::Array(items) => items.iter().any(|v| v.as_str() == Some(self.audience.as_str())),
            _ => false,
        }
    }
}

fn ts(secs: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(secs, 0).single().unwrap_or_default()
}

impl TokenIssuer for EdDsaIssuer {
    fn issue_access_token(&self, user_id: &str, role: Role) -> DomainResult<IssuedToken> {
        let now = self.clock.now();
        let exp = now + self.access_ttl;
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let jti = hex::encode(raw);

        let header = Self::encode_part(&Header { alg: ALG, typ: "JWT", kid: &self.keys.kid })?;
        let claims = Self::encode_part(&JwtClaims {
            iss: self.issuer.clone(),
            aud: Value::String(self.audience.clone()),
            sub: user_id.to_string(),
            role: role.as_str().to_string(),
            jti: jti.clone(),
            iat: now.timestamp(),
            nbf: now.timestamp(),
            exp: exp.timestamp(),
        })?;
        let signing_input = format!("{header}.{claims}");
        let signature = self.keys.signing.sign(signing_input.as_bytes());
        let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));
        Ok(IssuedToken { token, jti, expires_at: ts(exp.timestamp()), expires_in: self.access_ttl.num_seconds() })
    }

    fn validate_access_token(&self, token: &str) -> DomainResult<Claims> {
        let invalid = || DomainError::InvalidToken;
        let mut parts = token.split('.');
        let (Some(h), Some(c), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(invalid());
        };

        let header: ParsedHeader =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).map_err(|_| invalid())?).map_err(|_| invalid())?;
        if header.alg != ALG {
            return Err(invalid());
        }
        if header.kid.as_deref() != Some(self.keys.kid.as_str()) {
            return Err(invalid());
        }

        let sig_bytes: [u8; 64] =
            URL_SAFE_NO_PAD.decode(s).map_err(|_| invalid())?.try_into().map_err(|_| invalid())?;
        let signature = Signature::from_bytes(&sig_bytes);
        let signing_input = &token[..h.len() + 1 + c.len()];
        self.keys
            .verifying
            .verify_strict(signing_input.as_bytes(), &signature)
            .map_err(|_| invalid())?;

        let claims: JwtClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(c).map_err(|_| invalid())?).map_err(|_| invalid())?;
        let now = self.clock.now().timestamp();
        if claims.iss != self.issuer
            || !self.audience_matches(&claims.aud)
            || claims.sub.is_empty()
            || claims.jti.is_empty()
            || now >= claims.exp + CLOCK_SKEW_SECS
            || now < claims.nbf - CLOCK_SKEW_SECS
            || now < claims.iat - CLOCK_SKEW_SECS
        {
            return Err(invalid());
        }

        Ok(Claims {
            subject: claims.sub,
            role: claims.role,
            jti: claims.jti,
            issued_at: ts(claims.iat),
            expiry: ts(claims.exp),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    struct FixedClock(Mutex<DateTime<Utc>>);

    impl Clock for FixedClock {
        fn now(&self) -> DateTime<Utc> {
            *self.0.lock().unwrap()
        }
    }

    fn setup() -> (EdDsaIssuer, Arc<FixedClock>) {
        let clock = Arc::new(FixedClock(Mutex::new(Utc::now())));
        let issuer = EdDsaIssuer::new(Arc::new(KeyPair::generate()), "rust-api", "shop-api", Duration::minutes(10), clock.clone());
        (issuer, clock)
    }

    fn b64(v: &serde_json::Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    #[test]
    fn round_trip_has_all_claims() {
        let (issuer, _) = setup();
        let t = issuer.issue_access_token("user-1", Role::Admin).unwrap();
        let claims = issuer.validate_access_token(&t.token).unwrap();
        assert_eq!(claims.subject, "user-1");
        assert_eq!(claims.role, "ADMIN");
        assert_eq!(claims.jti, t.jti);

        let parts: Vec<&str> = t.token.split('.').collect();
        let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["kid"].as_str().unwrap(), issuer.keys.kid);
        let body: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        for claim in ["iss", "aud", "sub", "role", "jti", "iat", "nbf", "exp"] {
            assert!(body.get(claim).is_some(), "missing claim {claim}");
        }
    }

    #[test]
    fn rejects_alg_none() {
        let (issuer, _) = setup();
        let t = issuer.issue_access_token("user-1", Role::User).unwrap();
        let parts: Vec<&str> = t.token.split('.').collect();
        let header = b64(&serde_json::json!({"alg": "none", "typ": "JWT", "kid": issuer.keys.kid}));
        assert!(issuer.validate_access_token(&format!("{header}.{}.", parts[1])).is_err());
        assert!(issuer.validate_access_token(&format!("{header}.{}.{}", parts[1], parts[2])).is_err());
    }

    #[test]
    fn rejects_hs256_confusion() {
        let (issuer, _) = setup();
        let t = issuer.issue_access_token("user-1", Role::User).unwrap();
        let parts: Vec<&str> = t.token.split('.').collect();
        // An HS256 token "signed" with the public key as the HMAC secret is
        // the classic confusion attack; the alg check refuses it outright.
        let header = b64(&serde_json::json!({"alg": "HS256", "typ": "JWT", "kid": issuer.keys.kid}));
        assert!(issuer.validate_access_token(&format!("{header}.{}.{}", parts[1], parts[2])).is_err());
        let header = b64(&serde_json::json!({"alg": "RS256", "typ": "JWT", "kid": issuer.keys.kid}));
        assert!(issuer.validate_access_token(&format!("{header}.{}.{}", parts[1], parts[2])).is_err());
    }

    #[test]
    fn rejects_tampered_payload_and_foreign_key() {
        let (issuer, clock) = setup();
        let t = issuer.issue_access_token("user-1", Role::User).unwrap();
        let parts: Vec<&str> = t.token.split('.').collect();
        let now = Utc::now().timestamp();
        let forged = b64(&serde_json::json!({
            "iss": "rust-api", "aud": "shop-api", "sub": "user-1", "role": "ADMIN",
            "jti": "x", "iat": now, "nbf": now, "exp": now + 600
        }));
        assert!(issuer.validate_access_token(&format!("{}.{forged}.{}", parts[0], parts[2])).is_err());

        let other = EdDsaIssuer::new(Arc::new(KeyPair::generate()), "rust-api", "shop-api", Duration::minutes(10), clock);
        let foreign = other.issue_access_token("user-1", Role::Admin).unwrap();
        assert!(issuer.validate_access_token(&foreign.token).is_err());
    }

    #[test]
    fn clock_skew_is_30_seconds() {
        let (issuer, clock) = setup();
        let t = issuer.issue_access_token("user-1", Role::User).unwrap();
        let issued = *clock.0.lock().unwrap();

        *clock.0.lock().unwrap() = issued + Duration::minutes(10) + Duration::seconds(29);
        assert!(issuer.validate_access_token(&t.token).is_ok());
        *clock.0.lock().unwrap() = issued + Duration::minutes(10) + Duration::seconds(31);
        assert!(issuer.validate_access_token(&t.token).is_err());

        *clock.0.lock().unwrap() = issued - Duration::seconds(29);
        assert!(issuer.validate_access_token(&t.token).is_ok());
        *clock.0.lock().unwrap() = issued - Duration::seconds(31);
        assert!(issuer.validate_access_token(&t.token).is_err());
    }

    #[test]
    fn rejects_wrong_audience_and_issuer() {
        let (issuer, clock) = setup();
        let keys = issuer.keys.clone();
        let t = issuer.issue_access_token("user-1", Role::User).unwrap();
        let other_aud = EdDsaIssuer::new(keys.clone(), "rust-api", "other", Duration::minutes(10), clock.clone());
        assert!(other_aud.validate_access_token(&t.token).is_err());
        let other_iss = EdDsaIssuer::new(keys, "other", "shop-api", Duration::minutes(10), clock);
        assert!(other_iss.validate_access_token(&t.token).is_err());
    }
}
