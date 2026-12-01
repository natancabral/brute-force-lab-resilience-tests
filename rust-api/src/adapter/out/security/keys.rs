use std::fs;
use std::io::Write;
use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;

/// Ed25519 signing key plus the key id (`kid`) put in every JWT header, so
/// keys can be rotated later.
pub struct KeyPair {
    pub kid: String,
    pub signing: SigningKey,
    pub verifying: VerifyingKey,
}

impl KeyPair {
    pub fn generate() -> KeyPair {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        let mut kid = [0u8; 8];
        OsRng.fill_bytes(&mut kid);
        let signing = SigningKey::from_bytes(&seed);
        KeyPair { kid: hex::encode(kid), verifying: signing.verifying_key(), signing }
    }

    /// Loads the key pair from `dir`, generating and persisting one (files
    /// with 0600 permissions) on first boot, per docs/CONTRACT.md.
    pub fn load_or_generate(dir: &Path) -> Result<KeyPair, String> {
        create_private_dir(dir).map_err(|e| format!("create keys dir: {e}"))?;
        let priv_path = dir.join("ed25519.key");
        let pub_path = dir.join("ed25519.pub");
        let kid_path = dir.join("kid.txt");

        if priv_path.exists() {
            let seed_hex = fs::read_to_string(&priv_path).map_err(|e| format!("read private key: {e}"))?;
            let seed: [u8; 32] = hex::decode(seed_hex.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("private key file is not a 32-byte hex seed")?;
            let kid = fs::read_to_string(&kid_path).map_err(|e| format!("read kid: {e}"))?;
            let signing = SigningKey::from_bytes(&seed);
            return Ok(KeyPair { kid: kid.trim().to_string(), verifying: signing.verifying_key(), signing });
        }

        let kp = KeyPair::generate();
        write_private(&priv_path, &hex::encode(kp.signing.to_bytes())).map_err(|e| format!("write private key: {e}"))?;
        write_private(&pub_path, &hex::encode(kp.verifying.to_bytes())).map_err(|e| format!("write public key: {e}"))?;
        write_private(&kid_path, &kp.kid).map_err(|e| format!("write kid: {e}"))?;
        Ok(kp)
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

fn write_private(path: &Path, content: &str) -> std::io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(content.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_once_then_reloads_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let keys = dir.path().join("keys");
        let a = KeyPair::load_or_generate(&keys).unwrap();
        let b = KeyPair::load_or_generate(&keys).unwrap();
        assert_eq!(a.kid, b.kid);
        assert_eq!(a.verifying.to_bytes(), b.verifying.to_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(keys.join("ed25519.key")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
