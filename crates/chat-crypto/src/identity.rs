// crates/chat-crypto/src/identity.rs
use argon2::{Argon2, Params};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Passphrase(String);

impl Passphrase {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone)]
pub struct Identity {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl Identity {
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// Encrypt the 32-byte seed with Argon2id-derived key.
    pub fn save_encrypted(&self, path: &std::path::Path, pass: &Passphrase) -> crate::Result<()> {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);

        let params = Params::new(64 * 1024, 3, 1, Some(32))
            .map_err(|e| crate::Error::Argon2(e.to_string()))?;
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);

        let mut key = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(pass.0.as_bytes(), &salt, &mut key[..])
            .map_err(|e| crate::Error::Argon2(e.to_string()))?;

        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, self.signing_key.to_bytes().as_ref())
            .map_err(|_| crate::Error::Encryption)?;

        // file: [16 salt][12 nonce][ciphertext]
        let mut out = Vec::with_capacity(16 + 12 + ciphertext.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);

        std::fs::write(path, &out)?;
        set_restrictive_permissions(path)?;
        Ok(())
    }

    pub fn load_encrypted(path: &std::path::Path, pass: &Passphrase) -> crate::Result<Self> {
        let data = std::fs::read(path)?;
        if data.len() < 28 {
            return Err(crate::Error::CorruptKeyFile);
        }
        let (salt, rest) = data.split_at(16);
        let (nonce_bytes, ct) = rest.split_at(12);

        let params = Params::new(64 * 1024, 3, 1, Some(32))
            .map_err(|e| crate::Error::Argon2(e.to_string()))?;
        let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(pass.0.as_bytes(), salt, &mut key[..])
            .map_err(|e| crate::Error::Argon2(e.to_string()))?;

        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let plain = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(nonce_bytes), ct)
                .map_err(|_| crate::Error::WrongPassphrase)?,
        );

        if plain.len() != 32 {
            return Err(crate::Error::CorruptKeyFile);
        }

        let mut seed = [0u8; 32];
        seed.copy_from_slice(&plain);
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        seed.zeroize();
        Ok(Self {
            signing_key,
            verifying_key,
        })
    }
}

fn set_restrictive_permissions(path: &std::path::Path) -> crate::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_identity_round_trip_and_wrong_passphrase() {
        let path = std::env::temp_dir().join(format!(
            "sacx-identity-{}-{}.key",
            std::process::id(),
            rand::random::<u64>()
        ));
        let identity = Identity::generate();
        let passphrase = Passphrase::new("correct horse battery staple".to_owned());
        identity
            .save_encrypted(&path, &passphrase)
            .expect("save identity");

        let loaded = Identity::load_encrypted(&path, &passphrase).expect("load identity");
        assert_eq!(identity.verifying_key, loaded.verifying_key);
        assert!(
            Identity::load_encrypted(&path, &Passphrase::new("not the passphrase".to_owned()))
                .is_err()
        );

        std::fs::remove_file(path).expect("remove test key file");
    }
}
