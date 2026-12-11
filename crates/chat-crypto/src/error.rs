use std::path::PathBuf;

/// Everything that can go wrong inside `chat-crypto`.
///
/// No variant carries secret material, so errors are safe to display.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("wrong passphrase, or the identity file has been tampered with")]
    WrongPassphrase,
    #[error("passphrase must not be empty")]
    EmptyPassphrase,
    #[error("not a valid sacx identity file: {0}")]
    MalformedKeyFile(&'static str),
    #[error("identity file {} already exists", .0.display())]
    IdentityExists(PathBuf),
    #[error("identity file I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("key derivation failed")]
    Kdf,
    #[error("the operating system random number generator failed")]
    Rng,
    #[error("peer sent an invalid public key")]
    InvalidPeerKey,
    #[error(
        "peer presented our own identity or ephemeral key (reflection attack, \
         or two instances sharing one identity)"
    )]
    Reflection,
    #[error("peer handshake signature is invalid (possible man-in-the-middle)")]
    BadSignature,
    #[error("payload is {len} bytes; the maximum is {max}")]
    PayloadTooLarge { len: usize, max: usize },
    #[error("replayed or out-of-order frame: expected sequence {expected}, got {got}")]
    OutOfOrder { expected: u64, got: u64 },
    #[error("frame failed authentication")]
    Decrypt,
    #[error("frame encryption failed")]
    Encrypt,
    #[error("authenticated frame is malformed: {0}")]
    MalformedFrame(&'static str),
    #[error("frame sequence counter exhausted")]
    SequenceExhausted,
}
