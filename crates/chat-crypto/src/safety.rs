//! The 12-digit safety number two users compare out of band.
//!
//! Twelve decimal digits carry only about 40 bits, and the number depends only
//! on the two long-term keys. An active attacker who is willing to search for a
//! pair of look-alike keys can find one with roughly 2^20 work per side, so the
//! number is a convenient check against opportunistic interception, **not**
//! proof against a prepared attacker. For high-assurance verification compare
//! the full fingerprints ([`PublicIdentity::fingerprint`]).

use std::fmt;

use crate::PublicIdentity;

const CONTEXT: &str = "sacx v1 safety number";
const MODULUS: u64 = 1_000_000_000_000;

/// A symmetric `XXXXXX-XXXXXX` code derived from both identity keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyNumber(String);

impl SafetyNumber {
    /// Order of the arguments does not matter.
    pub fn compute(a: &PublicIdentity, b: &PublicIdentity) -> Self {
        let (low, high) = if a.as_bytes() <= b.as_bytes() {
            (a, b)
        } else {
            (b, a)
        };
        let mut hasher = blake3::Hasher::new_derive_key(CONTEXT);
        hasher.update(low.as_bytes());
        hasher.update(high.as_bytes());
        let mut prefix = [0u8; 8];
        hasher.finalize_xof().fill(&mut prefix);
        let value = u64::from_be_bytes(prefix) % MODULUS;
        Self(format!("{:06}-{:06}", value / 1_000_000, value % 1_000_000))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SafetyNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Identity;

    #[test]
    fn symmetric_and_well_formed() {
        let a = Identity::generate().unwrap().public();
        let b = Identity::generate().unwrap().public();
        let ab = SafetyNumber::compute(&a, &b);
        assert_eq!(ab, SafetyNumber::compute(&b, &a));

        let (left, right) = ab.as_str().split_once('-').unwrap();
        for half in [left, right] {
            assert_eq!(half.len(), 6);
            assert!(half.bytes().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn depends_on_both_keys() {
        let a = Identity::generate().unwrap().public();
        let b = Identity::generate().unwrap().public();
        let c = Identity::generate().unwrap().public();
        assert_ne!(SafetyNumber::compute(&a, &b), SafetyNumber::compute(&a, &c));
        assert_ne!(SafetyNumber::compute(&a, &b), SafetyNumber::compute(&c, &b));
    }
}
