//! Mutually authenticated, forward-secret key exchange.
//!
//! ```text
//! initiator                                             responder
//!     |--- hello:  Ed25519 pub || X25519 ephemeral pub ----->|
//!     |<-- hello:  Ed25519 pub || X25519 ephemeral pub ------|
//!     |--- Ed25519 signature over the transcript ----------->|
//!     |<-- Ed25519 signature over the transcript ------------|
//! ```
//!
//! Each side signs
//! `domain(role) || own_eph || peer_eph || own_identity || peer_identity`.
//! The role-specific domain stops signatures being reflected, and binding both
//! identities stops an attacker re-attributing one peer's ephemeral key to a
//! different identity. Traffic keys are derived only after the peer's signature
//! verifies, with HKDF-SHA256 salted by the whole transcript.
//!
//! This module does no I/O; the caller moves the bytes.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::identity::random_fill;
use crate::{CryptoError, Identity, PublicIdentity, RecvCipher, SafetyNumber, SendCipher};

/// Length of the first handshake message.
pub const HELLO_LEN: usize = 64;
/// Length of the second handshake message.
pub const SIGNATURE_LEN: usize = 64;

const SIG_DOMAIN_INITIATOR: &[u8] = b"sacx/v1 handshake signature initiator";
const SIG_DOMAIN_RESPONDER: &[u8] = b"sacx/v1 handshake signature responder";
const SALT_DOMAIN: &[u8] = b"sacx/v1 handshake transcript";
const INFO_INIT_TO_RESP: &[u8] = b"sacx/v1 traffic key init->resp";
const INFO_RESP_TO_INIT: &[u8] = b"sacx/v1 traffic key resp->init";

/// Which side of the TCP connection we are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The side that dialled.
    Initiator,
    /// The side that accepted.
    Responder,
}

impl Role {
    fn peer(self) -> Self {
        match self {
            Self::Initiator => Self::Responder,
            Self::Responder => Self::Initiator,
        }
    }

    fn signature_domain(self) -> &'static [u8] {
        match self {
            Self::Initiator => SIG_DOMAIN_INITIATOR,
            Self::Responder => SIG_DOMAIN_RESPONDER,
        }
    }
}

/// The public values one side contributed.
#[derive(Clone, Copy)]
struct Party {
    identity: PublicIdentity,
    ephemeral: [u8; 32],
}

fn signed_transcript(signer_role: Role, signer: &Party, other: &Party) -> Vec<u8> {
    [
        signer_role.signature_domain(),
        &signer.ephemeral,
        &other.ephemeral,
        signer.identity.as_bytes(),
        other.identity.as_bytes(),
    ]
    .concat()
}

/// A handshake that has sent its hello and awaits the peer's.
pub struct Handshake<'a> {
    identity: &'a Identity,
    role: Role,
    secret: StaticSecret,
    local: Party,
}

impl<'a> Handshake<'a> {
    /// Generates a fresh ephemeral key and returns the hello to send.
    pub fn start(
        identity: &'a Identity,
        role: Role,
    ) -> Result<(Self, [u8; HELLO_LEN]), CryptoError> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        random_fill(bytes.as_mut())?;
        // `StaticSecret` is only the type that accepts caller-provided bytes;
        // this key is used for exactly one exchange and wiped on drop.
        let secret = StaticSecret::from(*bytes);
        let local = Party {
            identity: identity.public(),
            ephemeral: PublicKey::from(&secret).to_bytes(),
        };

        let mut hello = [0u8; HELLO_LEN];
        hello[..32].copy_from_slice(local.identity.as_bytes());
        hello[32..].copy_from_slice(&local.ephemeral);

        Ok((
            Self {
                identity,
                role,
                secret,
                local,
            },
            hello,
        ))
    }

    /// Processes the peer's hello and returns our signature to send.
    pub fn receive_hello(
        self,
        hello: &[u8; HELLO_LEN],
    ) -> Result<(AwaitingSignature, [u8; SIGNATURE_LEN]), CryptoError> {
        let mut identity = [0u8; 32];
        let mut ephemeral = [0u8; 32];
        identity.copy_from_slice(&hello[..32]);
        ephemeral.copy_from_slice(&hello[32..]);

        let peer = Party {
            identity: PublicIdentity::from_bytes(&identity)?,
            ephemeral,
        };
        if peer.identity == self.local.identity || peer.ephemeral == self.local.ephemeral {
            return Err(CryptoError::Reflection);
        }

        let signature = self
            .identity
            .sign(&signed_transcript(self.role, &self.local, &peer));
        Ok((
            AwaitingSignature {
                role: self.role,
                secret: self.secret,
                local: self.local,
                peer,
            },
            signature,
        ))
    }
}

/// A handshake waiting for the peer to prove it owns its identity key.
pub struct AwaitingSignature {
    role: Role,
    secret: StaticSecret,
    local: Party,
    peer: Party,
}

impl AwaitingSignature {
    /// Verifies the peer's signature and, only then, derives the traffic keys.
    pub fn finish(self, signature: &[u8; SIGNATURE_LEN]) -> Result<Session, CryptoError> {
        let signature = ed25519_dalek::Signature::from_bytes(signature);
        self.peer
            .identity
            .verifying_key()
            .verify_strict(
                &signed_transcript(self.role.peer(), &self.peer, &self.local),
                &signature,
            )
            .map_err(|_| CryptoError::BadSignature)?;

        let shared = self
            .secret
            .diffie_hellman(&PublicKey::from(self.peer.ephemeral));
        if !shared.was_contributory() {
            return Err(CryptoError::InvalidPeerKey);
        }

        let (initiator, responder) = match self.role {
            Role::Initiator => (&self.local, &self.peer),
            Role::Responder => (&self.peer, &self.local),
        };
        let salt = [
            SALT_DOMAIN,
            initiator.identity.as_bytes(),
            &initiator.ephemeral,
            responder.identity.as_bytes(),
            &responder.ephemeral,
        ]
        .concat();
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
        let mut init_to_resp = Zeroizing::new([0u8; 32]);
        let mut resp_to_init = Zeroizing::new([0u8; 32]);
        hkdf.expand(INFO_INIT_TO_RESP, init_to_resp.as_mut())
            .map_err(|_| CryptoError::Kdf)?;
        hkdf.expand(INFO_RESP_TO_INIT, resp_to_init.as_mut())
            .map_err(|_| CryptoError::Kdf)?;

        let (send_key, recv_key) = match self.role {
            Role::Initiator => (&init_to_resp, &resp_to_init),
            Role::Responder => (&resp_to_init, &init_to_resp),
        };
        Ok(Session {
            send: SendCipher::new(send_key),
            recv: RecvCipher::new(recv_key),
            safety_number: SafetyNumber::compute(&self.local.identity, &self.peer.identity),
            peer: self.peer.identity,
        })
    }
}

/// An established session with an authenticated peer.
pub struct Session {
    pub send: SendCipher,
    pub recv: RecvCipher,
    /// The identity the peer proved it holds. Whether that identity belongs to
    /// the person you expect is for [`SafetyNumber`] comparison to settle.
    pub peer: PublicIdentity,
    pub safety_number: SafetyNumber,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameType;

    struct Exchange {
        alice: AwaitingSignature,
        bob: AwaitingSignature,
        alice_sig: [u8; 64],
        bob_sig: [u8; 64],
    }

    fn exchange(alice: &Identity, bob: &Identity) -> Exchange {
        let (a, a_hello) = Handshake::start(alice, Role::Initiator).unwrap();
        let (b, b_hello) = Handshake::start(bob, Role::Responder).unwrap();
        let (a, alice_sig) = a.receive_hello(&b_hello).unwrap();
        let (b, bob_sig) = b.receive_hello(&a_hello).unwrap();
        Exchange {
            alice: a,
            bob: b,
            alice_sig,
            bob_sig,
        }
    }

    fn identities() -> (Identity, Identity) {
        (Identity::generate().unwrap(), Identity::generate().unwrap())
    }

    #[test]
    fn full_handshake_and_directional_encryption() {
        let (alice, bob) = identities();
        let ex = exchange(&alice, &bob);
        let mut a = ex.alice.finish(&ex.bob_sig).unwrap();
        let mut b = ex.bob.finish(&ex.alice_sig).unwrap();

        assert_eq!(a.peer, bob.public());
        assert_eq!(b.peer, alice.public());
        assert_eq!(a.safety_number, b.safety_number);

        for i in 0..3 {
            let to_bob = a.send.seal(FrameType::Chat, &format!("a{i}")).unwrap();
            assert_eq!(
                b.recv.open(&to_bob).unwrap().payload.as_str(),
                format!("a{i}")
            );
            let to_alice = b.send.seal(FrameType::Burn, &format!("b{i}")).unwrap();
            assert_eq!(
                a.recv.open(&to_alice).unwrap().payload.as_str(),
                format!("b{i}")
            );
        }
    }

    #[test]
    fn the_two_directions_use_different_keys() {
        let (alice, bob) = identities();
        let ex = exchange(&alice, &bob);
        let mut a = ex.alice.finish(&ex.bob_sig).unwrap();
        // Alice's own frame, bounced back to her, must not decrypt.
        let wire = a.send.seal(FrameType::Chat, "echo").unwrap();
        assert!(matches!(a.recv.open(&wire), Err(CryptoError::Decrypt)));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let (alice, bob) = identities();
        let ex = exchange(&alice, &bob);
        let mut bad = ex.bob_sig;
        bad[10] ^= 1;
        assert!(matches!(
            ex.alice.finish(&bad),
            Err(CryptoError::BadSignature)
        ));
    }

    #[test]
    fn swapped_ephemeral_key_is_rejected_by_both_sides() {
        let (alice, bob) = identities();
        let mallory = Identity::generate().unwrap();
        let (a, a_hello) = Handshake::start(&alice, Role::Initiator).unwrap();
        let (b, b_hello) = Handshake::start(&bob, Role::Responder).unwrap();
        let (_, m_hello) = Handshake::start(&mallory, Role::Initiator).unwrap();

        // Mallory keeps the real identities but substitutes her ephemeral.
        let mut a_forged = a_hello;
        a_forged[32..].copy_from_slice(&m_hello[32..]);
        let mut b_forged = b_hello;
        b_forged[32..].copy_from_slice(&m_hello[32..]);

        let (a, a_sig) = a.receive_hello(&b_forged).unwrap();
        let (b, b_sig) = b.receive_hello(&a_forged).unwrap();
        assert!(matches!(a.finish(&b_sig), Err(CryptoError::BadSignature)));
        assert!(matches!(b.finish(&a_sig), Err(CryptoError::BadSignature)));
    }

    #[test]
    fn substituted_identity_cannot_hijack_a_peers_ephemeral() {
        let (alice, bob) = identities();
        let mallory = Identity::generate().unwrap();
        let (a, a_hello) = Handshake::start(&alice, Role::Initiator).unwrap();
        let (b, b_hello) = Handshake::start(&bob, Role::Responder).unwrap();

        // Mallory forwards Alice's ephemeral to Bob under her own identity.
        let mut relabelled = a_hello;
        relabelled[..32].copy_from_slice(mallory.public().as_bytes());

        let (a, _) = a.receive_hello(&b_hello).unwrap();
        let (_, b_sig) = b.receive_hello(&relabelled).unwrap();
        // Bob signed over Mallory's identity, so Alice refuses the signature.
        assert!(matches!(a.finish(&b_sig), Err(CryptoError::BadSignature)));
    }

    #[test]
    fn man_in_the_middle_with_own_keys_changes_the_safety_number() {
        let (alice, bob) = identities();
        let mallory = Identity::generate().unwrap();
        // Two separate, individually valid handshakes. Only comparing the
        // safety number out of band can reveal this.
        let left = exchange(&alice, &mallory);
        let right = exchange(&mallory, &bob);
        let alice_view = left.alice.finish(&left.bob_sig).unwrap();
        let bob_view = right.bob.finish(&right.alice_sig).unwrap();
        assert_ne!(alice_view.safety_number, bob_view.safety_number);
    }

    #[test]
    fn reflected_hello_is_rejected() {
        let alice = Identity::generate().unwrap();
        let (a, hello) = Handshake::start(&alice, Role::Initiator).unwrap();
        assert!(matches!(
            a.receive_hello(&hello),
            Err(CryptoError::Reflection)
        ));
    }

    #[test]
    fn signature_is_bound_to_the_signers_role() {
        let (alice, bob) = identities();
        // Both claim to be the initiator: the roles do not match up.
        let (a, a_hello) = Handshake::start(&alice, Role::Initiator).unwrap();
        let (b, b_hello) = Handshake::start(&bob, Role::Initiator).unwrap();
        let (a, _) = a.receive_hello(&b_hello).unwrap();
        let (_, b_sig) = b.receive_hello(&a_hello).unwrap();
        assert!(matches!(a.finish(&b_sig), Err(CryptoError::BadSignature)));
    }

    #[test]
    fn low_order_ephemeral_key_is_rejected() {
        let (alice, mallory) = identities();
        let (a, _) = Handshake::start(&alice, Role::Initiator).unwrap();

        let mut hello = [0u8; HELLO_LEN];
        hello[..32].copy_from_slice(mallory.public().as_bytes());
        let (a, _) = a.receive_hello(&hello).unwrap();

        // Mallory signs correctly, so only the key check can stop this.
        let signature = mallory.sign(&signed_transcript(Role::Responder, &a.peer, &a.local));
        assert!(matches!(
            a.finish(&signature),
            Err(CryptoError::InvalidPeerKey)
        ));
    }

    #[test]
    fn sessions_between_the_same_peers_use_fresh_keys() {
        let (alice, bob) = identities();
        let first = exchange(&alice, &bob);
        let second = exchange(&alice, &bob);
        let mut a1 = first.alice.finish(&first.bob_sig).unwrap();
        let mut b2 = second.bob.finish(&second.alice_sig).unwrap();
        let wire = a1.send.seal(FrameType::Chat, "old session").unwrap();
        assert!(matches!(b2.recv.open(&wire), Err(CryptoError::Decrypt)));
    }
}
