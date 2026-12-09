// crates/chat-crypto/src/frame.rs
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use zeroize::Zeroizing;

pub const FRAME_LEN: usize = 1024;
pub const TAG_LEN: usize = 16;
pub const MAX_PAYLOAD: usize = FRAME_LEN - 8 - 1 - 2 - TAG_LEN; // 997

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType {
    Cover = 0x00,
    Chat = 0x01,
    Burn = 0x02,
}

pub struct FrameCipher {
    key: crate::SecretKey,
    tx_seq: u64,
    rx_seq: u64,
}

impl FrameCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: crate::SecretKey(key),
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    pub fn seal(&mut self, ty: FrameType, payload: &[u8]) -> crate::Result<[u8; FRAME_LEN]> {
        if payload.len() > MAX_PAYLOAD {
            return Err(crate::Error::PayloadTooLarge);
        }

        let seq = self.tx_seq;
        let next_seq = self.tx_seq.checked_add(1).ok_or(crate::Error::OutOfOrder)?;

        let mut plain = Zeroizing::new([0u8; FRAME_LEN - 8 - TAG_LEN]);
        plain[0] = ty as u8;
        plain[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        plain[3..3 + payload.len()].copy_from_slice(payload);

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&seq.to_be_bytes());

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key.0));
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_ref())
            .map_err(|_| crate::Error::Encryption)?;

        let mut frame = [0u8; FRAME_LEN];
        frame[0..8].copy_from_slice(&seq.to_be_bytes());
        frame[8..8 + ct.len()].copy_from_slice(&ct);

        self.tx_seq = next_seq;
        Ok(frame)
    }

    pub fn open(&mut self, frame: &[u8; FRAME_LEN]) -> crate::Result<(FrameType, Vec<u8>)> {
        let seq = u64::from_be_bytes(
            frame[0..8]
                .try_into()
                .map_err(|_| crate::Error::CorruptFrame)?,
        );

        if seq < self.rx_seq {
            return Err(crate::Error::ReplayDetected);
        }
        if seq != self.rx_seq {
            return Err(crate::Error::OutOfOrder);
        }
        let next_seq = self.rx_seq.checked_add(1).ok_or(crate::Error::OutOfOrder)?;

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&seq.to_be_bytes());

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&self.key.0));
        let plain = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(&nonce), &frame[8..])
                .map_err(|_| crate::Error::Decryption)?,
        );

        if plain.len() != FRAME_LEN - 8 - TAG_LEN {
            return Err(crate::Error::CorruptFrame);
        }

        let ty = match plain[0] {
            0x00 => FrameType::Cover,
            0x01 => FrameType::Chat,
            0x02 => FrameType::Burn,
            _ => return Err(crate::Error::UnknownFrameType),
        };
        let len = u16::from_be_bytes([plain[1], plain[2]]) as usize;
        if len > MAX_PAYLOAD || 3 + len > plain.len() {
            return Err(crate::Error::CorruptFrame);
        }
        let payload = plain[3..3 + len].to_vec();
        self.rx_seq = next_seq;
        Ok((ty, payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_size_frames_round_trip_empty_short_and_max_payloads() {
        for payload in [Vec::new(), b"hello".to_vec(), vec![b'x'; MAX_PAYLOAD]] {
            let mut sender = FrameCipher::new([7u8; 32]);
            let mut receiver = FrameCipher::new([7u8; 32]);
            let frame = sender.seal(FrameType::Chat, &payload).expect("seal frame");
            assert_eq!(frame.len(), FRAME_LEN);
            assert_eq!(
                receiver.open(&frame).expect("open frame"),
                (FrameType::Chat, payload)
            );
        }
    }

    #[test]
    fn rejects_replayed_and_out_of_order_frames() {
        let mut sender = FrameCipher::new([8u8; 32]);
        let mut receiver = FrameCipher::new([8u8; 32]);
        let first = sender.seal(FrameType::Chat, b"one").expect("first frame");
        let second = sender.seal(FrameType::Chat, b"two").expect("second frame");

        assert!(matches!(
            receiver.open(&second),
            Err(crate::Error::OutOfOrder)
        ));
        assert_eq!(receiver.open(&first).expect("first delivery").1, b"one");
        assert!(matches!(
            receiver.open(&first),
            Err(crate::Error::ReplayDetected)
        ));
        assert_eq!(receiver.open(&second).expect("second delivery").1, b"two");
    }
}
