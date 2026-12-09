// crates/chat-crypto/src/safety.rs
use blake3::Hasher;

/// Symmetric 12-digit code derived from the sorted Ed25519 keys.
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    let mut hasher = Hasher::new();
    hasher.update(b"sacx-safety-number");
    hasher.update(first);
    hasher.update(second);
    let digest = hasher.finalize();

    let n = u64::from_be_bytes([
        digest.as_bytes()[0],
        digest.as_bytes()[1],
        digest.as_bytes()[2],
        digest.as_bytes()[3],
        digest.as_bytes()[4],
        digest.as_bytes()[5],
        digest.as_bytes()[6],
        digest.as_bytes()[7],
    ]) % 1_000_000_000_000;
    format!("{:06}-{:06}", n / 1_000_000, n % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_number_is_symmetric_and_twelve_digits() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let number = safety_number(&a, &b);
        assert_eq!(number, safety_number(&b, &a));
        assert_eq!(number.len(), 13);
        assert_eq!(number.as_bytes()[6], b'-');
    }
}
