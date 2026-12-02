//! Hashes.
//!
//! SHA3-256 and BLAKE2b-512 are RustCrypto implementations. Domain separation
//! is a length-prefixed encoding fed to SHA3-256. It is not a new hash function.

use blake2::{Blake2b256, Blake2b512};
use digest::Digest;
use sha3::{Keccak256, Sha3_256};

/// Domain-separation tag mixed into [`domain_separated_sha3_256`].
const DOMAIN_TAG: &[u8] = b"scs-coin/domain-sep/v1";

/// Keccak-256 of `data` (the sponge Monero calls `cn_fast_hash`, via the `sha3` crate).
///
/// This is not FIPS 202 SHA3-256. The padding differs. Monero's
/// `hash_to_scalar` and view-tag hash use this function.
#[must_use]
pub fn keccak_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA3-256 of `data` (FIPS 202, via the `sha3` crate).
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// BLAKE2b with a 32-byte output (RFC 7693, via the `blake2` crate).
///
/// Transaction ids and the CLSAG message use this width.
#[must_use]
pub fn blake2b_256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Blake2b256::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// BLAKE2b with a 64-byte output (RFC 7693, via the `blake2` crate).
#[must_use]
pub fn blake2b_512(data: &[u8]) -> [u8; 64] {
    let mut hasher = Blake2b512::new();
    hasher.update(data);
    hasher.finalize().into()
}

/// SHA3-256 of a length-prefixed domain and message.
///
/// The encoding is:
///
/// ```text
/// SHA3-256(
///     b"scs-coin/domain-sep/v1"
///     || u64_le(domain.len()) || domain
///     || u64_le(message.len()) || message
/// )
/// ```
///
/// Lengths are little-endian `u64` byte counts. The hash function is
/// [`sha3_256`]. Callers who need a personalised hash should pass a stable
/// domain string and keep the message separate from it.
#[must_use]
pub fn domain_separated_sha3_256(domain: &[u8], message: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(DOMAIN_TAG);
    hasher.update((domain.len() as u64).to_le_bytes());
    hasher.update(domain);
    hasher.update((message.len() as u64).to_le_bytes());
    hasher.update(message);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::{blake2b_512, domain_separated_sha3_256, keccak_256, sha3_256};

    fn decode_hex(input: &str) -> Vec<u8> {
        (0..input.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&input[index..index + 2], 16).expect("hex digit"))
            .collect()
    }

    #[test]
    fn sha3_256_matches_fips_202_short_messages() {
        // FIPS 202 / NIST SHA-3 short message vectors.
        let empty = "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a";
        let abc = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
        assert_eq!(sha3_256(b"").as_slice(), decode_hex(empty));
        assert_eq!(sha3_256(b"abc").as_slice(), decode_hex(abc));
    }

    #[test]
    fn keccak_256_is_not_sha3() {
        // Keccak-256 of the empty string. SHA3-256("") is a different digest.
        let empty = "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
        assert_eq!(keccak_256(b"").as_slice(), decode_hex(empty));
        assert_ne!(keccak_256(b""), sha3_256(b""));
    }

    #[test]
    fn blake2b_512_matches_rfc_7693() {
        // RFC 7693 appendix A.
        let empty = "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce";
        let abc = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
        assert_eq!(blake2b_512(b"").as_slice(), decode_hex(empty));
        assert_eq!(blake2b_512(b"abc").as_slice(), decode_hex(abc));
    }

    #[test]
    fn domain_separation_changes_the_digest() {
        let message = b"payment";
        let left = domain_separated_sha3_256(b"tx", message);
        let right = domain_separated_sha3_256(b"tx", message);
        let other_domain = domain_separated_sha3_256(b"block", message);
        let raw = sha3_256(message);
        assert_eq!(left, right);
        assert_ne!(left, other_domain);
        assert_ne!(left, raw);
    }
}
