//! Placeholders for later swap cryptography.
//!
//! Adaptor signatures, cross-curve DLEQ proofs, and 2-of-2 key aggregation
//! are not wrapped in this milestone. `xmr-btc-swap` and eigenwallet are
//! GPL-3.0; their code is not copied here. A reviewed, permissively licensed
//! implementation can fill these types later.
//!
//! TODO(M4): wrap adaptor signatures, DLEQ, and 2-of-2 aggregation.

use core::fmt;

/// An adaptor signature. Uninhabited until a permissive implementation is wrapped.
#[derive(Debug)]
pub enum AdaptorSignature {}

/// A cross-curve DLEQ proof. Uninhabited until a permissive implementation is wrapped.
#[derive(Debug)]
pub enum CrossCurveDleq {}

/// A 2-of-2 aggregate spend key. Uninhabited until a permissive implementation is wrapped.
#[derive(Debug)]
pub enum AggregateSpendKey {}

/// These swap helpers are not available in this crate yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapCryptoError {
    /// No adaptor-signature crate is wired up.
    AdaptorSignaturePending,
    /// No cross-curve DLEQ crate is wired up.
    DleqPending,
    /// No 2-of-2 aggregation crate is wired up.
    AggregationPending,
}

impl fmt::Display for SwapCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AdaptorSignaturePending => "adaptor signatures are not wrapped yet",
            Self::DleqPending => "cross-curve DLEQ proofs are not wrapped yet",
            Self::AggregationPending => "2-of-2 key aggregation is not wrapped yet",
        })
    }
}

/// TODO(M4): return a wrapped adaptor signature.
pub fn adaptor_signature() -> Result<AdaptorSignature, SwapCryptoError> {
    Err(SwapCryptoError::AdaptorSignaturePending)
}

/// TODO(M4): return a wrapped cross-curve DLEQ proof.
pub fn cross_curve_dleq() -> Result<CrossCurveDleq, SwapCryptoError> {
    Err(SwapCryptoError::DleqPending)
}

/// TODO(M4): return a wrapped 2-of-2 aggregate key.
pub fn aggregate_spend_key() -> Result<AggregateSpendKey, SwapCryptoError> {
    Err(SwapCryptoError::AggregationPending)
}

#[cfg(test)]
mod tests {
    use super::{adaptor_signature, aggregate_spend_key, cross_curve_dleq, SwapCryptoError};

    #[test]
    fn swap_helpers_are_typed_placeholders() {
        assert_eq!(
            adaptor_signature().expect_err("adaptor"),
            SwapCryptoError::AdaptorSignaturePending
        );
        assert_eq!(
            cross_curve_dleq().expect_err("dleq"),
            SwapCryptoError::DleqPending
        );
        assert_eq!(
            aggregate_spend_key().expect_err("aggregate"),
            SwapCryptoError::AggregationPending
        );
    }
}
