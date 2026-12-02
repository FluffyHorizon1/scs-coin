//! Key images.
//!
//! Version 1 uses Monero's key image `KI = x · Hp(K_o)`.
//! `Hp` is `hash_to_ec` in `crypto.cpp` line 628 of Monero `v0.18.5.4`
//! (`85f036ba7019cd36f08e8a38a27c37ea7b522618`): Keccak-256 of the public
//! key, `ge_fromfe_frombytes_vartime`, then multiply by 8.
//! `generate_key_image` is line 638.
//!
//! That map is not in `curve25519-dalek`. Reimplementing it would be a new
//! primitive. `monero-oxide` is not linked while RUSTSEC-2026-0387 and
//! RUSTSEC-2026-0620 stand. This function stays an error until a release
//! that clears both can be wrapped.

/// Why a key image was not produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyImageError {
    /// `hash_to_ec` is not linked. See the module docs.
    HashToPointNotLinked,
}

/// Placeholder. Does not multiply and does not hash to the curve.
pub fn key_image(
    _one_time_key: &[u8; 32],
    _spend_scalar: &[u8; 32],
) -> Result<[u8; 32], KeyImageError> {
    Err(KeyImageError::HashToPointNotLinked)
}

/// One `generate_key_image` row from Monero `tests/crypto/tests.txt` at v0.18.5.4.
///
/// Fields are public key, secret scalar, image. The image is what the pinned
/// function returns. This crate does not recompute it.
pub const PINNED_MONERO_KEY_IMAGE: ([u8; 32], [u8; 32], [u8; 32]) = (
    [
        0xe4, 0x6b, 0x60, 0xeb, 0xfe, 0x61, 0x0b, 0x8b, 0xa7, 0x61, 0x03, 0x20, 0x18, 0x47, 0x1e,
        0x57, 0x19, 0xbb, 0x77, 0xea, 0x1c, 0xd9, 0x45, 0x47, 0x5c, 0x4a, 0x4a, 0xbe, 0x72, 0x24,
        0xbf, 0xd0,
    ],
    [
        0x98, 0x1d, 0x47, 0x7f, 0xb1, 0x88, 0x97, 0xfa, 0x1f, 0x78, 0x4c, 0x89, 0x72, 0x1a, 0x9d,
        0x60, 0x0b, 0xf2, 0x83, 0xf0, 0x6b, 0x89, 0xcb, 0x01, 0x8a, 0x07, 0x7f, 0x41, 0xdc, 0xef,
        0xef, 0x0f,
    ],
    [
        0xa6, 0x37, 0x20, 0x3e, 0xc4, 0x1e, 0xab, 0x77, 0x25, 0x32, 0xd3, 0x04, 0x20, 0xea, 0xc8,
        0x06, 0x12, 0xfc, 0xe8, 0xe4, 0x4f, 0x17, 0x58, 0xbc, 0x7e, 0x2c, 0xb1, 0xbd, 0xda, 0x81,
        0x58, 0x87,
    ],
);

#[cfg(test)]
mod tests {
    use super::{key_image, KeyImageError, PINNED_MONERO_KEY_IMAGE};

    #[test]
    fn key_image_stays_unlinked_and_the_monero_vector_is_pinned() {
        let (public, secret, image) = PINNED_MONERO_KEY_IMAGE;
        assert_eq!(image.len(), 32);
        assert_eq!(
            key_image(&public, &secret).expect_err("unlinked"),
            KeyImageError::HashToPointNotLinked
        );
    }
}
