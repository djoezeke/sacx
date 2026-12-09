mod identity;

pub mod frame;
pub mod handshake;
pub mod safety;

pub use frame::{FrameCipher, FrameType, FRAME_LEN, MAX_PAYLOAD};
pub use handshake::{HandshakeHello, HandshakeState, SessionKeys};
pub use identity::{Identity, Passphrase};
pub use safety::safety_number;

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Argon2 error: {0}")]
    Argon2(String),
    #[error("encryption failed")]
    Encryption,
    #[error("decryption failed")]
    Decryption,
    #[error("identity key file is corrupt")]
    CorruptKeyFile,
    #[error("incorrect passphrase")]
    WrongPassphrase,
    #[error("frame payload exceeds the fixed frame capacity")]
    PayloadTooLarge,
    #[error("frame was replayed")]
    ReplayDetected,
    #[error("frame arrived out of order")]
    OutOfOrder,
    #[error("frame type is not supported")]
    UnknownFrameType,
    #[error("frame is malformed")]
    CorruptFrame,
    #[error("peer identity key is invalid")]
    InvalidPeerKey,
    #[error("peer handshake signature is invalid")]
    HandshakeSignature,
    #[error("session key derivation failed")]
    KeyDerivation,
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(pub [u8; 32]);
