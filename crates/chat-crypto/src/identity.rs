//! Long-term Ed25519 identity, encrypted at rest with Argon2id and
//! ChaCha20-Poly1305.
//!
//! Key file layout (96 bytes, integers big-endian):
//!
//! ```text
//! magic[8] | memory_kib[4] | iterations[4] | parallelism[4] | salt[16] | nonce[12]
//!          | ciphertext[32] | tag[16]
//! ```
//!
//! Everything before the ciphertext is authenticated as associated data.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

const MAGIC: &[u8; 8] = b"SACXKEY\x01";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = MAGIC.len() + 3 * 4 + SALT_LEN + NONCE_LEN;
const KEYFILE_LEN: usize = HEADER_LEN + SEED_LEN + TAG_LEN;
const STORAGE_KEY_INFO: &[u8] = b"sacx/v1 storage vault key";

// Upper bounds applied to parameters read from disk, so that a corrupted or
// hostile key file cannot make us allocate gigabytes or spin for hours.
const MAX_MEMORY_KIB: u32 = 256 * 1024;
const MAX_ITERATIONS: u32 = 8;
const MAX_PARALLELISM: u32 = 8;

/// Argon2id cost parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    /// 64 MiB, 3 passes, 1 lane.
    fn default() -> Self {
        Self {
            memory_kib: 64 * 1024,
            iterations: 3,
            parallelism: 1,
        }
    }
}

/// A peer's public Ed25519 identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicIdentity(VerifyingKey);

impl PublicIdentity {
    /// Parses a public key, rejecting invalid and small-order points.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let key = VerifyingKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPeerKey)?;
        if key.is_weak() {
            return Err(CryptoError::InvalidPeerKey);
        }
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// The full fingerprint: the public key as 64 lowercase hex characters.
    pub fn fingerprint(&self) -> String {
        self.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The fingerprint in groups of four, for reading aloud.
    pub fn grouped_fingerprint(&self) -> String {
        let hex = self.fingerprint();
        let mut out = String::with_capacity(hex.len() + hex.len() / 4);
        for (i, c) in hex.chars().enumerate() {
            if i > 0 && i % 4 == 0 {
                out.push(' ');
            }
            out.push(c);
        }
        out
    }

    pub(crate) fn verifying_key(&self) -> &VerifyingKey {
        &self.0
    }
}

impl fmt::Debug for PublicIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicIdentity({})", self.fingerprint())
    }
}

/// Our long-term signing identity. The secret key is wiped on drop.
pub struct Identity {
    signing: SigningKey,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public())
            .finish_non_exhaustive()
    }
}

impl Identity {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        random_fill(seed.as_mut())?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity(self.signing.verifying_key())
    }

    pub(crate) fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Derives the 256-bit key that unlocks the local message vault.
    ///
    /// It is derived from the identity secret, so the vault can only be opened
    /// by someone who has already unlocked the identity file.
    pub fn storage_key(&self) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let hkdf = Hkdf::<Sha256>::new(None, self.signing.as_bytes());
        let mut key = Zeroizing::new([0u8; 32]);
        hkdf.expand(STORAGE_KEY_INFO, key.as_mut())
            .map_err(|_| CryptoError::Kdf)?;
        Ok(key)
    }

    /// Writes the identity to `path`, encrypted under `passphrase`.
    ///
    /// Never overwrites an existing file. On Unix the file mode is `0600`.
    pub fn save(
        &self,
        path: &Path,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<(), CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        if path.try_exists()? {
            return Err(CryptoError::IdentityExists(path.to_path_buf()));
        }

        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        random_fill(&mut salt)?;
        random_fill(&mut nonce)?;

        let mut file = Vec::with_capacity(KEYFILE_LEN);
        file.extend_from_slice(MAGIC);
        file.extend_from_slice(&params.memory_kib.to_be_bytes());
        file.extend_from_slice(&params.iterations.to_be_bytes());
        file.extend_from_slice(&params.parallelism.to_be_bytes());
        file.extend_from_slice(&salt);
        file.extend_from_slice(&nonce);

        let key = derive_key(passphrase, &salt, params)?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Kdf)?;
        let mut sealed = [0u8; SEED_LEN];
        let buffer = InOutBuf::new(self.signing.as_bytes().as_slice(), &mut sealed)
            .map_err(|_| CryptoError::Encrypt)?;
        let tag = cipher
            .encrypt_inout_detached(&Nonce::from(nonce), &file, buffer)
            .map_err(|_| CryptoError::Encrypt)?;
        file.extend_from_slice(&sealed);
        file.extend_from_slice(&tag);

        write_new_private_file(path, &file)
    }

    /// Reads and decrypts the identity stored at `path`.
    pub fn load(path: &Path, passphrase: &str) -> Result<Self, CryptoError> {
        let handle = File::open(path)?;
        restrict_permissions(&handle)?;
        // Read one byte more than expected so that oversized files are noticed
        // without reading them in full.
        let mut file = Vec::with_capacity(KEYFILE_LEN + 1);
        handle.take(KEYFILE_LEN as u64 + 1).read_to_end(&mut file)?;
        if file.len() != KEYFILE_LEN {
            return Err(CryptoError::MalformedKeyFile("unexpected length"));
        }

        let (header, body) = file.split_at(HEADER_LEN);
        let mut reader = header;
        let magic: [u8; 8] = take(&mut reader)?;
        if &magic != MAGIC {
            return Err(CryptoError::MalformedKeyFile("unknown format or version"));
        }
        let params = KdfParams {
            memory_kib: u32::from_be_bytes(take(&mut reader)?),
            iterations: u32::from_be_bytes(take(&mut reader)?),
            parallelism: u32::from_be_bytes(take(&mut reader)?),
        };
        if params.memory_kib > MAX_MEMORY_KIB
            || params.iterations > MAX_ITERATIONS
            || params.parallelism > MAX_PARALLELISM
        {
            return Err(CryptoError::MalformedKeyFile("KDF parameters out of range"));
        }
        let salt: [u8; SALT_LEN] = take(&mut reader)?;
        let nonce: [u8; NONCE_LEN] = take(&mut reader)?;

        let mut body = body;
        let sealed: [u8; SEED_LEN] = take(&mut body)?;
        let tag: [u8; TAG_LEN] = take(&mut body)?;

        let key = derive_key(passphrase, &salt, params)?;
        let cipher =
            ChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| CryptoError::Kdf)?;
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        let buffer = InOutBuf::new(sealed.as_slice(), seed.as_mut_slice())
            .map_err(|_| CryptoError::Decrypt)?;
        cipher
            .decrypt_inout_detached(&Nonce::from(nonce), header, buffer, &Tag::from(tag))
            .map_err(|_| CryptoError::WrongPassphrase)?;

        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }
}

pub(crate) fn random_fill(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], CryptoError> {
    let (head, tail) = input
        .split_first_chunk::<N>()
        .ok_or(CryptoError::MalformedKeyFile("truncated"))?;
    *input = tail;
    Ok(*head)
}

fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|_| CryptoError::MalformedKeyFile("invalid KDF parameters"))?;
    let mut memory = vec![Block::default(); params.block_count()];
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    let result = argon.hash_password_into_with_memory(
        passphrase.as_bytes(),
        salt,
        key.as_mut(),
        &mut memory[..],
    );
    memory.zeroize();
    result.map_err(|_| CryptoError::Kdf)?;
    Ok(key)
}

/// Atomically creates `path` with owner-only permissions, never clobbering.
fn write_new_private_file(path: &Path, contents: &[u8]) -> Result<(), CryptoError> {
    let mut suffix = [0u8; 8];
    random_fill(&mut suffix)?;
    let mut temp = path.as_os_str().to_owned();
    temp.push(format!(".{:016x}.tmp", u64::from_ne_bytes(suffix)));
    let temp = Path::new(&temp);

    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(temp)?;
        file.write_all(contents)?;
        file.sync_all()?;
        match fs::hard_link(temp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(CryptoError::IdentityExists(path.to_path_buf()))
            }
            // Some filesystems have no hard links. Create the final path
            // directly instead: unlike a rename, `create_new` cannot replace
            // an identity that appeared since the caller looked. This path is
            // not atomic, so a failed write removes the half-written file,
            // which this call created.
            Err(_) => {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                match options.open(path) {
                    Ok(mut file) => {
                        let written = file.write_all(contents).and_then(|()| file.sync_all());
                        if written.is_err() {
                            let _ = fs::remove_file(path);
                        }
                        written.map_err(CryptoError::from)
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        Err(CryptoError::IdentityExists(path.to_path_buf()))
                    }
                    Err(e) => Err(CryptoError::from(e)),
                }
            }
        }
    })();
    // The temporary name is never the final file, so it is always removed.
    let _ = fs::remove_file(temp);
    result
}

/// Tightens a key file that is readable by anyone but its owner.
#[cfg(unix)]
fn restrict_permissions(file: &File) -> Result<(), CryptoError> {
    use std::os::unix::fs::PermissionsExt;
    if file.metadata()?.permissions().mode() & 0o077 != 0 {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_file: &File) -> Result<(), CryptoError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cheap parameters: these tests exercise the format, not the cost.
    const FAST: KdfParams = KdfParams {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    fn keyfile() -> (tempfile::TempDir, std::path::PathBuf, Identity) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let identity = Identity::generate().unwrap();
        identity.save(&path, "correct horse", FAST).unwrap();
        (dir, path, identity)
    }

    #[test]
    fn keyfile_round_trips() {
        let (_dir, path, identity) = keyfile();
        let loaded = Identity::load(&path, "correct horse").unwrap();
        assert_eq!(loaded.public(), identity.public());
        assert_eq!(
            *loaded.storage_key().unwrap(),
            *identity.storage_key().unwrap()
        );
    }

    #[test]
    fn default_parameters_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.key");
        let identity = Identity::generate().unwrap();
        identity
            .save(&path, "pw-123456", KdfParams::default())
            .unwrap();
        assert_eq!(
            Identity::load(&path, "pw-123456").unwrap().public(),
            identity.public()
        );
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let (_dir, path, _) = keyfile();
        assert!(matches!(
            Identity::load(&path, "wrong horse"),
            Err(CryptoError::WrongPassphrase)
        ));
    }

    #[test]
    fn secret_key_is_not_stored_in_the_clear() {
        let (_dir, path, identity) = keyfile();
        let bytes = fs::read(path).unwrap();
        assert_eq!(bytes.len(), KEYFILE_LEN);
        let seed = identity.signing.to_bytes();
        assert!(!bytes.windows(seed.len()).any(|w| w == seed));
    }

    #[test]
    fn any_tampered_byte_is_rejected() {
        let (_dir, path, _) = keyfile();
        let original = fs::read(&path).unwrap();
        // One byte from each field: magic, salt, nonce, ciphertext, tag.
        for index in [0, 20, 36, HEADER_LEN, KEYFILE_LEN - 1] {
            let mut tampered = original.clone();
            tampered[index] ^= 0x01;
            fs::write(&path, tampered).unwrap();
            assert!(
                Identity::load(&path, "correct horse").is_err(),
                "byte {index}"
            );
        }
    }

    #[test]
    fn hostile_kdf_parameters_are_rejected_before_allocating() {
        let (_dir, path, _) = keyfile();
        let mut bytes = fs::read(&path).unwrap();
        bytes[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            Identity::load(&path, "correct horse"),
            Err(CryptoError::MalformedKeyFile(_))
        ));
    }

    #[test]
    fn each_kdf_parameter_is_capped_just_above_what_we_write() {
        // Header: magic[8] | memory[4] | iterations[4] | parallelism[4].
        for (field, over) in [(8..12, 256 * 1024 + 1), (12..16, 9u32), (16..20, 9u32)] {
            let (_dir, path, _) = keyfile();
            let mut bytes = fs::read(&path).unwrap();
            bytes[field.clone()].copy_from_slice(&over.to_be_bytes());
            fs::write(&path, bytes).unwrap();
            assert!(
                matches!(
                    Identity::load(&path, "correct horse"),
                    Err(CryptoError::MalformedKeyFile(_))
                ),
                "bytes {field:?} = {over} was accepted"
            );
        }
    }

    #[test]
    fn truncated_and_oversized_files_are_rejected() {
        let (_dir, path, _) = keyfile();
        let original = fs::read(&path).unwrap();
        for bytes in [
            original[..40].to_vec(),
            [original.clone(), vec![0]].concat(),
        ] {
            fs::write(&path, bytes).unwrap();
            assert!(matches!(
                Identity::load(&path, "correct horse"),
                Err(CryptoError::MalformedKeyFile(_))
            ));
        }
    }

    #[test]
    fn existing_identity_is_never_overwritten() {
        let (dir, path, _) = keyfile();
        let other = Identity::generate().unwrap();
        assert!(matches!(
            other.save(&path, "x", FAST),
            Err(CryptoError::IdentityExists(_))
        ));
        // No temporary files are left behind.
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn empty_passphrase_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let identity = Identity::generate().unwrap();
        assert!(matches!(
            identity.save(&dir.path().join("k"), "", FAST),
            Err(CryptoError::EmptyPassphrase)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn keyfile_is_owner_only_and_loose_modes_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, path, _) = keyfile();
        let mode = || fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        Identity::load(&path, "correct horse").unwrap();
        assert_eq!(mode(), 0o600);
    }
}
