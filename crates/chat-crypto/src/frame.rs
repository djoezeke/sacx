//! Fixed-size encrypted frames.
//!
//! ```text
//! seq[8] | ChaCha20-Poly1305( type[1] | len[2] | payload[len] | zeros ) | tag[16]
//!        |<------------------------- 1016 bytes ------------------------------->|
//! ```
//!
//! Every frame is exactly [`FRAME_LEN`] bytes whatever it carries. The nonce is
//! four zero bytes followed by the big-endian sequence number. Each direction
//! has its own key and counter, and the receiver accepts only the exact next
//! sequence number, which rejects replays, reordering and silent drops.

use std::fmt;

use chacha20poly1305::aead::inout::InOutBuf;
use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Size of every encrypted frame on the wire.
pub const FRAME_LEN: usize = 1024;
const SEQ_LEN: usize = 8;
const TAG_LEN: usize = 16;
const PLAINTEXT_LEN: usize = FRAME_LEN - SEQ_LEN - TAG_LEN;
const HEADER_LEN: usize = 3;
/// Largest UTF-8 payload, in bytes, that fits in one frame.
pub const MAX_PAYLOAD_LEN: usize = PLAINTEXT_LEN - HEADER_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    /// Dummy traffic; the receiver discards it.
    Cover = 0x00,
    /// A chat message that both sides may store.
    Chat = 0x01,
    /// An ephemeral message that must never be written to disk.
    Burn = 0x02,
}

impl TryFrom<u8> for FrameType {
    type Error = CryptoError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x00 => Ok(Self::Cover),
            0x01 => Ok(Self::Chat),
            0x02 => Ok(Self::Burn),
            _ => Err(CryptoError::MalformedFrame("unknown frame type")),
        }
    }
}

/// A decrypted frame. The payload is wiped when dropped.
pub struct Frame {
    pub kind: FrameType,
    pub payload: Zeroizing<String>,
}

impl fmt::Debug for Frame {
    // Deliberately omits the plaintext so it cannot leak into logs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Frame")
            .field("kind", &self.kind)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

fn nonce(seq: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&seq.to_be_bytes());
    Nonce::from(bytes)
}

/// The sending half of a session. Not `Clone`: a copy would reuse nonces.
pub struct SendCipher {
    cipher: ChaCha20Poly1305,
    next_seq: u64,
}

impl SendCipher {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(&Key::from(*key)),
            next_seq: 0,
        }
    }

    /// Pads and encrypts one frame, consuming the next sequence number.
    pub fn seal(&mut self, kind: FrameType, payload: &str) -> Result<[u8; FRAME_LEN], CryptoError> {
        let len = payload.len();
        if len > MAX_PAYLOAD_LEN {
            return Err(CryptoError::PayloadTooLarge {
                len,
                max: MAX_PAYLOAD_LEN,
            });
        }
        let mut plaintext = Zeroizing::new([0u8; PLAINTEXT_LEN]);
        plaintext[0] = kind as u8;
        // `len` is at most MAX_PAYLOAD_LEN, which fits in 16 bits.
        plaintext[1..HEADER_LEN].copy_from_slice(&(len as u16).to_be_bytes());
        plaintext[HEADER_LEN..HEADER_LEN + len].copy_from_slice(payload.as_bytes());
        self.seal_plaintext(&plaintext)
    }

    fn seal_plaintext(
        &mut self,
        plaintext: &[u8; PLAINTEXT_LEN],
    ) -> Result<[u8; FRAME_LEN], CryptoError> {
        let seq = self.next_seq;
        // Advance before encrypting so a nonce can never be used twice.
        self.next_seq = seq.checked_add(1).ok_or(CryptoError::SequenceExhausted)?;

        let mut frame = [0u8; FRAME_LEN];
        let (head, rest) = frame.split_at_mut(SEQ_LEN);
        let (body, tag_out) = rest.split_at_mut(PLAINTEXT_LEN);
        head.copy_from_slice(&seq.to_be_bytes());
        let buffer = InOutBuf::new(plaintext.as_slice(), body).map_err(|_| CryptoError::Encrypt)?;
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce(seq), &[], buffer)
            .map_err(|_| CryptoError::Encrypt)?;
        tag_out.copy_from_slice(&tag);
        Ok(frame)
    }
}

/// The receiving half of a session.
pub struct RecvCipher {
    cipher: ChaCha20Poly1305,
    expected_seq: u64,
}

impl RecvCipher {
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(&Key::from(*key)),
            expected_seq: 0,
        }
    }

    /// Authenticates and decrypts the next frame.
    ///
    /// The counter only advances when a frame authenticates, so a forged frame
    /// cannot desynchronise the stream.
    pub fn open(&mut self, frame: &[u8; FRAME_LEN]) -> Result<Frame, CryptoError> {
        let malformed = || CryptoError::MalformedFrame("bad length");
        let (head, rest) = frame.split_first_chunk::<SEQ_LEN>().ok_or_else(malformed)?;
        let (body, tag) = rest.split_last_chunk::<TAG_LEN>().ok_or_else(malformed)?;

        let seq = u64::from_be_bytes(*head);
        if seq != self.expected_seq {
            return Err(CryptoError::OutOfOrder {
                expected: self.expected_seq,
                got: seq,
            });
        }

        let mut plaintext = Zeroizing::new([0u8; PLAINTEXT_LEN]);
        let buffer =
            InOutBuf::new(body, plaintext.as_mut_slice()).map_err(|_| CryptoError::Decrypt)?;
        self.cipher
            .decrypt_inout_detached(&nonce(seq), &[], buffer, &Tag::from(*tag))
            .map_err(|_| CryptoError::Decrypt)?;
        self.expected_seq = seq.checked_add(1).ok_or(CryptoError::SequenceExhausted)?;

        let kind = FrameType::try_from(plaintext[0])?;
        let len = usize::from(u16::from_be_bytes([plaintext[1], plaintext[2]]));
        if len > MAX_PAYLOAD_LEN {
            return Err(CryptoError::MalformedFrame("payload length out of range"));
        }
        let (payload, padding) = plaintext[HEADER_LEN..].split_at(len);
        if padding.iter().any(|&b| b != 0) {
            return Err(CryptoError::MalformedFrame("non-zero padding"));
        }
        let text = std::str::from_utf8(payload)
            .map_err(|_| CryptoError::MalformedFrame("payload is not UTF-8"))?;
        Ok(Frame {
            kind,
            payload: Zeroizing::new(text.to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SendCipher, RecvCipher) {
        let key = [7u8; 32];
        (SendCipher::new(&key), RecvCipher::new(&key))
    }

    #[test]
    fn every_payload_size_produces_a_1024_byte_frame() {
        let (mut tx, mut rx) = pair();
        let max = "x".repeat(MAX_PAYLOAD_LEN);
        // 332 three-byte characters and one ASCII byte: exactly the limit.
        let multibyte = format!("{}a", "€".repeat(332));
        assert_eq!(multibyte.len(), MAX_PAYLOAD_LEN);

        for (kind, payload) in [
            (FrameType::Cover, ""),
            (FrameType::Chat, ""),
            (FrameType::Chat, "hi"),
            (FrameType::Burn, "héllo 👋"),
            (FrameType::Chat, max.as_str()),
            (FrameType::Burn, multibyte.as_str()),
        ] {
            let wire = tx.seal(kind, payload).unwrap();
            assert_eq!(wire.len(), 1024);
            let frame = rx.open(&wire).unwrap();
            assert_eq!(frame.kind, kind);
            assert_eq!(frame.payload.as_str(), payload);
        }
    }

    #[test]
    fn oversized_payload_is_rejected_without_consuming_a_sequence_number() {
        let (mut tx, mut rx) = pair();
        let too_long = "x".repeat(MAX_PAYLOAD_LEN + 1);
        assert!(matches!(
            tx.seal(FrameType::Chat, &too_long),
            Err(CryptoError::PayloadTooLarge { .. })
        ));
        let wire = tx.seal(FrameType::Chat, "ok").unwrap();
        assert_eq!(rx.open(&wire).unwrap().payload.as_str(), "ok");
    }

    #[test]
    fn wire_layout_hides_plaintext_and_uses_big_endian_sequence() {
        let (mut tx, _) = pair();
        let first = tx.seal(FrameType::Chat, "attack at dawn").unwrap();
        let second = tx.seal(FrameType::Chat, "attack at dawn").unwrap();
        assert_eq!(first[..8], 0u64.to_be_bytes());
        assert_eq!(second[..8], 1u64.to_be_bytes());
        assert_ne!(first[8..], second[8..]);
        assert!(!first.windows(14).any(|w| w == b"attack at dawn"));
    }

    #[test]
    fn replayed_frame_is_rejected() {
        let (mut tx, mut rx) = pair();
        let zero = tx.seal(FrameType::Chat, "zero").unwrap();
        let one = tx.seal(FrameType::Chat, "one").unwrap();
        rx.open(&zero).unwrap();
        assert!(matches!(
            rx.open(&zero),
            Err(CryptoError::OutOfOrder {
                expected: 1,
                got: 0
            })
        ));
        rx.open(&one).unwrap();
        assert!(matches!(rx.open(&one), Err(CryptoError::OutOfOrder { .. })));
    }

    #[test]
    fn reordered_or_dropped_frame_is_rejected() {
        let (mut tx, mut rx) = pair();
        let _zero = tx.seal(FrameType::Chat, "zero").unwrap();
        let one = tx.seal(FrameType::Chat, "one").unwrap();
        assert!(matches!(
            rx.open(&one),
            Err(CryptoError::OutOfOrder {
                expected: 0,
                got: 1
            })
        ));
    }

    #[test]
    fn tampering_is_detected_and_does_not_advance_the_counter() {
        let (mut tx, mut rx) = pair();
        let wire = tx.seal(FrameType::Chat, "hello").unwrap();
        for index in [8, 500, FRAME_LEN - 1] {
            let mut bad = wire;
            bad[index] ^= 0x80;
            assert!(matches!(rx.open(&bad), Err(CryptoError::Decrypt)));
        }
        assert_eq!(rx.open(&wire).unwrap().payload.as_str(), "hello");
    }

    #[test]
    fn replay_with_rewritten_sequence_number_fails_authentication() {
        let (mut tx, mut rx) = pair();
        let mut wire = tx.seal(FrameType::Chat, "pay bob").unwrap();
        rx.open(&wire).unwrap();
        wire[..8].copy_from_slice(&1u64.to_be_bytes());
        assert!(matches!(rx.open(&wire), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn authenticated_but_malformed_plaintext_is_rejected() {
        let cases: [fn(&mut [u8; PLAINTEXT_LEN]); 4] = [
            |p| p[0] = 0x7f,
            |p| p[1..3].copy_from_slice(&u16::MAX.to_be_bytes()),
            |p| p[PLAINTEXT_LEN - 1] = 1,
            |p| {
                p[2] = 1;
                p[3] = 0xff;
            },
        ];
        for corrupt in cases {
            let (mut tx, mut rx) = pair();
            let mut plaintext = [0u8; PLAINTEXT_LEN];
            plaintext[0] = FrameType::Chat as u8;
            corrupt(&mut plaintext);
            let wire = tx.seal_plaintext(&plaintext).unwrap();
            assert!(matches!(
                rx.open(&wire),
                Err(CryptoError::MalformedFrame(_))
            ));
        }
    }
}
