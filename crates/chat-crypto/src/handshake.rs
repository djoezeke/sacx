// crates/chat-crypto/src/handshake.rs
use ed25519_dalek::{Signature, Signer, Verifier};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

const DOMAIN: &[u8] = b"sacx-p2p-chat-v1/handshake";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandshakeHello {
    pub identity_pub: [u8; 32],
    pub eph_pub: [u8; 32],
}

impl HandshakeHello {
    pub fn to_bytes(self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&self.identity_pub);
        bytes[32..].copy_from_slice(&self.eph_pub);
        bytes
    }

    pub fn from_bytes(bytes: [u8; 64]) -> Self {
        let mut identity_pub = [0u8; 32];
        identity_pub.copy_from_slice(&bytes[..32]);
        let mut eph_pub = [0u8; 32];
        eph_pub.copy_from_slice(&bytes[32..]);
        Self {
            identity_pub,
            eph_pub,
        }
    }
}

pub struct HandshakeState {
    ephemeral: EphemeralSecret,
    pub hello: HandshakeHello,
}

pub struct SessionKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub peer_identity: [u8; 32],
    pub peer_fingerprint: String,
    pub safety_number: String,
}

impl HandshakeState {
    pub fn new(identity: &crate::Identity) -> Self {
        let ephemeral = EphemeralSecret::random_from_rng(OsRng);
        let eph_pub = X25519PublicKey::from(&ephemeral);
        Self {
            ephemeral,
            hello: HandshakeHello {
                identity_pub: identity.verifying_key.to_bytes(),
                eph_pub: *eph_pub.as_bytes(),
            },
        }
    }

    pub fn sign_transcript(
        identity: &crate::Identity,
        initiator_eph: &[u8; 32],
        responder_eph: &[u8; 32],
    ) -> [u8; 64] {
        let transcript = transcript(initiator_eph, responder_eph);
        identity.signing_key.sign(&transcript).to_bytes()
    }

    pub fn finish(
        self,
        identity: &crate::Identity,
        peer: HandshakeHello,
        peer_signature: [u8; 64],
        initiator: bool,
    ) -> crate::Result<SessionKeys> {
        let (initiator_eph, responder_eph) = if initiator {
            (self.hello.eph_pub, peer.eph_pub)
        } else {
            (peer.eph_pub, self.hello.eph_pub)
        };
        let peer_key = ed25519_dalek::VerifyingKey::from_bytes(&peer.identity_pub)
            .map_err(|_| crate::Error::InvalidPeerKey)?;
        let signature = Signature::from_bytes(&peer_signature);
        peer_key
            .verify(&transcript(&initiator_eph, &responder_eph), &signature)
            .map_err(|_| crate::Error::HandshakeSignature)?;

        let peer_ephemeral = X25519PublicKey::from(peer.eph_pub);
        let shared = self.ephemeral.diffie_hellman(&peer_ephemeral);
        if !shared.was_contributory() {
            return Err(crate::Error::InvalidPeerKey);
        }
        let (init_to_resp, resp_to_init) = derive_directional_keys(shared.as_bytes())?;
        let (tx_key, rx_key) = if initiator {
            (init_to_resp, resp_to_init)
        } else {
            (resp_to_init, init_to_resp)
        };
        let fingerprint = blake3::hash(&peer.identity_pub).to_hex().to_string();
        Ok(SessionKeys {
            tx_key,
            rx_key,
            peer_identity: peer.identity_pub,
            peer_fingerprint: fingerprint,
            safety_number: crate::safety_number(&identity.verifying_key.to_bytes(), &peer.identity_pub),
        })
    }
}

fn transcript(initiator_eph: &[u8; 32], responder_eph: &[u8; 32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 64);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(initiator_eph);
    bytes.extend_from_slice(responder_eph);
    bytes
}

pub fn derive_directional_keys(shared: &[u8; 32]) -> crate::Result<([u8; 32], [u8; 32])> {
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut init_to_resp = [0u8; 32];
    let mut resp_to_init = [0u8; 32];
    hk.expand(b"sacx-init-to-resp", &mut init_to_resp)
        .map_err(|_| crate::Error::KeyDerivation)?;
    hk.expand(b"sacx-resp-to-init", &mut resp_to_init)
        .map_err(|_| crate::Error::KeyDerivation)?;
    Ok((init_to_resp, resp_to_init))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_derive_matching_directional_keys() {
        let initiator_identity = crate::Identity::generate();
        let responder_identity = crate::Identity::generate();
        let initiator = HandshakeState::new(&initiator_identity);
        let responder = HandshakeState::new(&responder_identity);
        let initiator_hello = initiator.hello;
        let responder_hello = responder.hello;
        let initiator_signature = HandshakeState::sign_transcript(
            &initiator_identity,
            &initiator_hello.eph_pub,
            &responder_hello.eph_pub,
        );
        let responder_signature = HandshakeState::sign_transcript(
            &responder_identity,
            &initiator_hello.eph_pub,
            &responder_hello.eph_pub,
        );

        let initiator_keys = initiator
            .finish(
                &initiator_identity,
                responder_hello,
                responder_signature,
                true,
            )
            .expect("initiator keys");
        let responder_keys = responder
            .finish(
                &responder_identity,
                initiator_hello,
                initiator_signature,
                false,
            )
            .expect("responder keys");

        assert_eq!(initiator_keys.tx_key, responder_keys.rx_key);
        assert_eq!(initiator_keys.rx_key, responder_keys.tx_key);
        assert_eq!(initiator_keys.safety_number, responder_keys.safety_number);
    }

    #[test]
    fn handshake_rejects_tampered_signature() {
        let initiator_identity = crate::Identity::generate();
        let responder_identity = crate::Identity::generate();
        let initiator = HandshakeState::new(&initiator_identity);
        let responder = HandshakeState::new(&responder_identity);
        let initiator_hello = initiator.hello;
        let responder_hello = responder.hello;
        let mut signature = HandshakeState::sign_transcript(
            &responder_identity,
            &initiator_hello.eph_pub,
            &responder_hello.eph_pub,
        );
        signature[0] ^= 0x80;

        assert!(initiator
            .finish(&initiator_identity, responder_hello, signature, true)
            .is_err());
    }
}
