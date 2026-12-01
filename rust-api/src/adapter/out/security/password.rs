use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::application::port::outbound::PasswordHasher;
use crate::domain::{DomainError, DomainResult};

/// Argon2id with the same cost as the siblings (m=64 MiB, t=3, p=2), in the
/// PHC encoding `$argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>`.
pub struct Argon2idHasher {
    argon: Argon2<'static>,
    dummy_hash: String,
}

impl Argon2idHasher {
    pub fn new() -> Self {
        Self::with_params(64 * 1024, 3, 2)
    }

    pub fn with_params(memory_kib: u32, time: u32, lanes: u32) -> Self {
        let params = Params::new(memory_kib, time, lanes, Some(32)).expect("valid argon2 params");
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        // A fixed salt is fine here: the dummy hash never protects a secret,
        // it only makes the unknown-user path cost a real verification.
        let salt = SaltString::encode_b64(&[0u8; 16]).expect("valid salt");
        let dummy_hash = argon
            .hash_password(b"anti-enumeration-dummy-password", &salt)
            .expect("hash dummy password")
            .to_string();
        Argon2idHasher { argon, dummy_hash }
    }
}

impl Default for Argon2idHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordHasher for Argon2idHasher {
    fn hash(&self, password: &str) -> DomainResult<String> {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let salt = SaltString::encode_b64(&raw).map_err(|e| DomainError::Internal(e.to_string()))?;
        self.argon
            .hash_password(password.as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|e| DomainError::Internal(e.to_string()))
    }

    fn verify(&self, password: &str, encoded_hash: &str) -> bool {
        match PasswordHash::new(encoded_hash) {
            // Uses the parameters stored in the hash; comparison is constant time.
            Ok(parsed) => self.argon.verify_password(password.as_bytes(), &parsed).is_ok(),
            Err(_) => false,
        }
    }

    fn dummy_hash(&self) -> &str {
        &self.dummy_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = Argon2idHasher::with_params(8 * 1024, 1, 1);
        let encoded = h.hash("correct horse battery").unwrap();
        assert!(encoded.starts_with("$argon2id$v=19$"));
        assert!(h.verify("correct horse battery", &encoded));
        assert!(!h.verify("wrong horse battery", &encoded));
        assert!(!h.verify("x", "not-a-hash"));
        assert!(!h.verify("anything", h.dummy_hash()));
    }

    #[test]
    fn default_cost_matches_contract() {
        let h = Argon2idHasher::new();
        assert!(h.dummy_hash().starts_with("$argon2id$v=19$m=65536,t=3,p=2$"));
    }
}
