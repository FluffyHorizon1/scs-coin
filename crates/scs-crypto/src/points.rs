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
pub fn validate_tx_point(bytes: &[u8; 32]) -> Result<EdwardsPoint, PointError> {
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or(PointError::NotCanonical)?;
    if !point.is_torsion_free() {
        return Err(PointError::SmallOrder);
    }
    if point.compress().to_bytes()[0..32]
        == [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ]
    {
        return Err(PointError::Identity);
    }
    Ok(point)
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
}
