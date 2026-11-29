//! Hash-to-point.
//!
//! Both functions call `curve25519-dalek`. [`hash_to_ristretto`] is
//! `RistrettoPoint::hash_from_bytes` with RustCrypto SHA-512.
//! [`ristretto_from_uniform_bytes`] is `RistrettoPoint::from_uniform_bytes`.
//!
//! Monero's key-image map (`monero_ed25519::Point::biased_hash`) stays inside
//! `monero-clsag`. This module does not reimplement it.

use curve25519_dalek::ristretto::RistrettoPoint;
use sha2::Sha512;

/// Hash `input` to a Ristretto point and return the 32-byte compressed encoding.
///
/// This is `RistrettoPoint::hash_from_bytes::<Sha512>` from `curve25519-dalek`.
#[must_use]
pub fn hash_to_ristretto(input: &[u8]) -> [u8; 32] {
    RistrettoPoint::hash_from_bytes::<Sha512>(input)
        .compress()
        .to_bytes()
}

/// Map 64 uniformly random bytes to a Ristretto point.
///
/// This is `RistrettoPoint::from_uniform_bytes` from `curve25519-dalek`.
/// The input is the uniform byte string the library expects. This function
/// does not hash `bytes` first.
#[must_use]
pub fn ristretto_from_uniform_bytes(bytes: &[u8; 64]) -> [u8; 32] {
    RistrettoPoint::from_uniform_bytes(bytes)
        .compress()
        .to_bytes()
}

#[cfg(test)]
mod tests {
    use super::{hash_to_ristretto, ristretto_from_uniform_bytes};
    use curve25519_dalek::ristretto::RistrettoPoint;
    use sha2::Sha512;

    #[test]
    fn hash_to_ristretto_matches_the_library() {
        let input = b"scs-coin hash-to-point";
        let via_library = RistrettoPoint::hash_from_bytes::<Sha512>(input)
            .compress()
            .to_bytes();
        assert_eq!(hash_to_ristretto(input), via_library);
    }

    #[test]
    fn uniform_bytes_match_the_library() {
        let mut bytes = [0u8; 64];
        bytes[0] = 0x42;
        bytes[63] = 0x07;
        let via_library = RistrettoPoint::from_uniform_bytes(&bytes)
            .compress()
            .to_bytes();
        assert_eq!(ristretto_from_uniform_bytes(&bytes), via_library);
    }
}
