//! Classic Monero output derivation for version 1.
//!
//! The functions below follow Monero `v0.18.5.4`
//! (`85f036ba7019cd36f08e8a38a27c37ea7b522618`):
//!
//! - `hash_to_scalar`: `crypto.cpp` line 143 (`cn_fast_hash` then `sc_reduce32`)
//! - `derivation_to_scalar`: `crypto.cpp` line 222
//! - `derive_public_key`: `crypto.cpp` line 234 (`Hs(derivation, i)·G + B`)
//! - `derive_view_tag`: `crypto.cpp` line 770
//! - `get_subaddress_secret_key`: `device_default.cpp` line 211
//!
//! Keccak-256 is [`crate::keccak_256`]. Reduction modulo the subgroup order
//! is `curve25519-dalek`'s `Scalar::from_bytes_mod_order`. This module does
//! not implement `ge_fromfe_frombytes_vartime`. Key images stay in
//! [`crate::key_image`].

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::EdwardsPoint;

use crate::domains::MONERO_SUBADDRESS;
use crate::hash::keccak_256;
use crate::points::{validate_tx_point, PointError};

/// Keccak-256, then reduce the 32-byte little-endian integer modulo `L`.
#[must_use]
pub fn hash_to_scalar(data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak_256(data))
}

fn write_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// `Hs(derivation || varint(output_index))`.
#[must_use]
pub fn derivation_to_scalar(derivation: &[u8; 32], output_index: u64) -> Scalar {
    let mut data = Vec::with_capacity(32 + 10);
    data.extend_from_slice(derivation);
    write_varint(&mut data, output_index);
    hash_to_scalar(&data)
}

fn decompress(bytes: &[u8; 32]) -> Result<EdwardsPoint, PointError> {
    // Canonical y, matching the transaction-point rule. Torsion is still
    // accepted here so a caller can add a scalar to a point the test vectors
    // use; consensus uses `validate_tx_point`.
    CompressedEdwardsY(*bytes)
        .decompress_rfc8032()
        .ok_or(PointError::NotCanonical)
}

/// One-time public key `Hs(derivation, i)·G + B`.
///
/// `spend_public` is `B`. Monero's `ge_frombytes_vartime` accepts curve points
/// that are not in the prime-order subgroup, and this function matches that
/// so the published test vectors apply. A transaction still rejects those
/// points with [`crate::validate_tx_point`].
pub fn derive_public_key(
    derivation: &[u8; 32],
    output_index: u64,
    spend_public: &[u8; 32],
) -> Result<EdwardsPoint, PointError> {
    let base = decompress(spend_public)?;
    let scalar = derivation_to_scalar(derivation, output_index);
    Ok(base + EdwardsPoint::mul_base(&scalar))
}

/// Monero v15+ view tag: the first byte of `Keccak("view_tag" || derivation || varint(i))`.
#[must_use]
pub fn derive_view_tag(derivation: &[u8; 32], output_index: u64) -> u8 {
    let mut data = Vec::with_capacity(8 + 32 + 10);
    data.extend_from_slice(b"view_tag");
    data.extend_from_slice(derivation);
    write_varint(&mut data, output_index);
    keccak_256(&data)[0]
}

/// Subaddress scalar `m = Hs("SubAddr\\0" || view_secret || major || minor)`.
///
/// `major` and `minor` are little-endian `u32`, matching `SWAP32LE` on a
/// little-endian host. The spend public key is `B + m·G`.
#[must_use]
pub fn subaddress_scalar(view_secret: &[u8; 32], major: u32, minor: u32) -> Scalar {
    let mut data = Vec::with_capacity(MONERO_SUBADDRESS.len() + 32 + 8);
    data.extend_from_slice(MONERO_SUBADDRESS);
    data.extend_from_slice(view_secret);
    data.extend_from_slice(&major.to_le_bytes());
    data.extend_from_slice(&minor.to_le_bytes());
    hash_to_scalar(&data)
}

/// Subaddress spend public key `B + m·G`.
pub fn subaddress_spend_public(
    view_secret: &[u8; 32],
    spend_public: &[u8; 32],
    major: u32,
    minor: u32,
) -> Result<EdwardsPoint, PointError> {
    let base = validate_tx_point(spend_public)?;
    let scalar = subaddress_scalar(view_secret, major, minor);
    Ok(base + EdwardsPoint::mul_base(&scalar))
}

#[cfg(test)]
mod tests {
    use super::{
        derive_public_key, derive_view_tag, hash_to_scalar, subaddress_scalar,
        subaddress_spend_public,
    };
    fn decode_hex(input: &str) -> Vec<u8> {
        (0..input.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&input[index..index + 2], 16).expect("hex"))
            .collect()
    }

    fn array32(hex_text: &str) -> [u8; 32] {
        let bytes = decode_hex(hex_text);
        bytes.as_slice().try_into().expect("32 bytes")
    }

    #[test]
    fn hash_to_scalar_matches_monero_tests_txt() {
        // tests/crypto/tests.txt at v0.18.5.4, the hash_to_scalar rows.
        let rows = [
            (
                "59d28aeade98016722948bf596af0b7deb5dd641f1aa2a906bd4e1",
                "7d0b25809fc4032a81dd5b0f721a2b21f7f68157c834374f580876f5d91f7409",
            ),
            (
                "14b5ff33",
                "709162ee2552c852ba62d406efd369d65851777152c9df4b61a2c4e19190c408",
            ),
            (
                "0b6a0ae839214674e9b275aa1986c6352ec7ec6c4ae583ab5a62b947a9dee972",
                "24f9167e1a3eaab18119c225577f0ecc7a488a309e54e2721cbaea62c3db3a06",
            ),
        ];
        for (input, expected) in rows {
            let scalar = hash_to_scalar(&decode_hex(input));
            assert_eq!(scalar.to_bytes(), array32(expected));
        }
    }

    #[test]
    fn derive_public_key_matches_monero_tests_txt() {
        // tests.txt derive_public_key rows that the harness marks true.
        let rows = [
            (
                "13bb0039172efee53059c7a973dc5f6f3c0a07611ebb0f5609cd833d5d25846c",
                1u64,
                "5ca5429e836cd4172b7427ca8dc639f39c299f1b8e0d00f9d3f9a5bb2e49251a",
                "52e0a76a5785d12737dba717fd6c90e0e7d7a1a6c758543758abe578793c7a52",
            ),
            (
                "ca780b065e48091d910de90bcab2411db3d1a845e6d95cfd556af4138504c737",
                217_407,
                "6d9dd2068b9d6d643b407e360dfc5eb7a1f628fe2de8112a9e5731e8b3680c39",
                "d48008aff5f27d8fcdc2a3bf814ed3505530f598075f3bf7e868fea696b109f6",
            ),
        ];
        for (derivation, index, base, expected) in rows {
            let point = derive_public_key(&array32(derivation), index, &array32(base))
                .unwrap_or_else(|err| panic!("base {base}: {err:?}"));
            assert_eq!(point.compress().to_bytes(), array32(expected));
        }
    }

    #[test]
    fn view_tag_matches_monero_tests_txt() {
        let derivation =
            array32("0fc47054f355ced4d67de73bfa12e4c78ff19089548fffa7d07a674741860f97");
        let rows = [
            (0u64, 0x76u8),
            (1, 0xd6),
            (2, 0x87),
            (127, 0x2c),
            (128, 0x11),
        ];
        for (index, tag) in rows {
            assert_eq!(derive_view_tag(&derivation, index), tag, "index {index}");
        }
    }

    #[test]
    fn subaddress_scalar_changes_with_the_index() {
        let view = [7u8; 32];
        let major_zero = subaddress_scalar(&view, 0, 0);
        let major_one = subaddress_scalar(&view, 1, 0);
        assert_ne!(major_zero.to_bytes(), major_one.to_bytes());
        assert_eq!(crate::domains::MONERO_SUBADDRESS, b"SubAddr\0");
        assert_eq!(crate::domains::MONERO_SUBADDRESS.len(), 8);
    }

    #[test]
    fn subaddress_spend_public_is_base_plus_scalar_g() {
        let view = [9u8; 32];
        let spend = curve25519_dalek::constants::ED25519_BASEPOINT_POINT
            .compress()
            .to_bytes();
        let point = subaddress_spend_public(&view, &spend, 0, 1).expect("spend");
        let scalar = subaddress_scalar(&view, 0, 1);
        let expected = curve25519_dalek::constants::ED25519_BASEPOINT_POINT
            + curve25519_dalek::EdwardsPoint::mul_base(&scalar);
        assert_eq!(point.compress().to_bytes(), expected.compress().to_bytes());
    }
}
