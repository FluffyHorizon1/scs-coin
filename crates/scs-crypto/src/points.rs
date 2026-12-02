//! Ed25519 point checks for version-1 transactions.
//!
//! The group is the prime-order subgroup of ed25519. Cofactor 8 is cleared
//! in the Diffie-Hellman derivation (`8·r·A`), which is Monero's
//! `generate_key_derivation`. Points on the wire are canonical compressed
//! points in that subgroup, not a 1/8 representative, and not the identity.

use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::EdwardsPoint;

/// Why a 32-byte point is not a version-1 transaction point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointError {
    /// `curve25519-dalek` rejected the encoding, including non-canonical bytes.
    NotCanonical,
    /// The point is not in the prime-order subgroup.
    SmallOrder,
    /// The identity is rejected. A commitment or one-time key of identity is useless.
    Identity,
}

/// Decompress `bytes` and require a canonical, torsion-free, non-identity point.
///
/// `curve25519-dalek` 5.1 `CompressedEdwardsY::decompress` accepts non-canonical
/// encodings. `decompress_nist_full` is the canonical check (RFC 8032) plus
/// NIST full public-key validation: not the identity, and in the prime-order
/// subgroup. The raw bytes are what `txid` and the key-image set store, so a
/// second encoding of the same point is rejected.
pub fn validate_tx_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, PointError> {
    let compressed = CompressedEdwardsY(*bytes);
    if let Some(point) = compressed.decompress_nist_full() {
        return Ok(point);
    }
    match compressed.decompress_rfc8032() {
        None => Err(PointError::NotCanonical),
        Some(point)
            if point.compress().to_bytes()[0] == 1
                && point.compress().to_bytes()[1..] == [0u8; 31] =>
        {
            Err(PointError::Identity)
        }
        Some(_) => Err(PointError::SmallOrder),
    }
}

#[cfg(test)]
mod tests {
    use super::{validate_tx_point, PointError};
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;

    #[test]
    fn basepoint_is_accepted_and_identity_is_not() {
        let base = ED25519_BASEPOINT_POINT.compress().to_bytes();
        assert!(validate_tx_point(&base).is_ok());

        let identity = [
            1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ];
        assert_eq!(
            validate_tx_point(&identity).expect_err("identity"),
            PointError::Identity
        );
    }

    #[test]
    fn off_curve_encoding_is_rejected() {
        let off_curve = [2u8; 32];
        assert_eq!(
            validate_tx_point(&off_curve).expect_err("off curve"),
            PointError::NotCanonical
        );
    }

    #[test]
    fn non_canonical_encodings_are_rejected() {
        // y = p + 1 = 2^255 - 18. decompress() reduces it; the bytes are not canonical.
        let mut y_p_plus_one = [0xffu8; 32];
        y_p_plus_one[0] = 0xee;
        y_p_plus_one[31] = 0x7f;
        assert_eq!(
            validate_tx_point(&y_p_plus_one).expect_err("y = p+1"),
            PointError::NotCanonical
        );

        // Identity y with the x sign bit set. RFC 8032 rejects a set sign bit when x = 0.
        let mut signed_identity = [0u8; 32];
        signed_identity[0] = 0x01;
        signed_identity[31] = 0x80;
        assert_eq!(
            validate_tx_point(&signed_identity).expect_err("sign bit"),
            PointError::NotCanonical
        );
    }
}
