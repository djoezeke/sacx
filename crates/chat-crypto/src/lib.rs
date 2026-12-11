//! Cryptographic core of `sacx`: identity keys at rest, the authenticated
//! handshake, fixed-size encrypted framing and out-of-band safety numbers.
//!
//! This crate performs no network, database or terminal I/O. The only file it
//! touches is the passphrase-encrypted identity key (see [`identity`]).

mod error;
pub mod frame;
pub mod handshake;
pub mod identity;
pub mod safety;

pub use error::CryptoError;
pub use frame::{FRAME_LEN, Frame, FrameType, MAX_PAYLOAD_LEN, RecvCipher, SendCipher};
pub use handshake::{AwaitingSignature, HELLO_LEN, Handshake, Role, SIGNATURE_LEN, Session};
pub use identity::{Identity, KdfParams, PublicIdentity};
pub use safety::SafetyNumber;
pub use zeroize::Zeroizing;
