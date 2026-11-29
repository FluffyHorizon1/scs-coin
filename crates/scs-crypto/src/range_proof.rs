//! Range proofs.
//!
//! [`AmountRangeProof`] is uninhabited because the bit width for an
//! [`Amount`](crate::Amount) is pending TECH-INPUT v4 §2A.7 (64-bit cap,
//! native 128-bit Bulletproofs+, or two 64-bit limbs). This module does not
//! implement any of those options.
//!
//! [`BulletproofsPlus`] is also uninhabited. `monero-bulletproofs` 0.1.0 is
//! the MIT Bulletproofs+ implementation that proves `u64` amounts in
//! `[0, 2^64)`, and it passed the licence allow-list, but it is not suitable
//! to depend on yet: it pulls `curve25519-dalek` ^4 (RUSTSEC-2026-0620 on
//! x86_64, patched in >= 5.1.0) and, through `monero-ed25519`, `crypto-bigint`
//! ^0.5 (RUSTSEC-2026-0387, patched in >= 0.7.6).
//!
//! TODO: wrap `Bulletproof::prove_plus` and `Bulletproof::verify` when a
//! release clears those advisories, still only for `u64` values, until the
//! amount bit width is confirmed.

use crate::Amount;

/// A Bulletproofs+ proof over `u64` amounts.
///
/// Uninhabited until an advisory-clean `monero-bulletproofs` can be wrapped.
/// Even then, this is not the range proof for [`Amount`](crate::Amount).
#[derive(Debug)]
pub enum BulletproofsPlus {}

/// Why a 64-bit Bulletproofs+ proof was not produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BulletproofsPlusError {
    /// `monero-bulletproofs` 0.1.0 pulls advisory-affected dependencies.
    DependencyAdvisories,
}

/// Placeholder for a 64-bit Bulletproofs+ proof.
///
/// `amounts` is the list a later wrapper would pass to
/// `Bulletproof::prove_plus`. Nothing is proved.
pub fn prove_bulletproofs_plus(amounts: &[u64]) -> Result<BulletproofsPlus, BulletproofsPlusError> {
    let _ = amounts;
    Err(BulletproofsPlusError::DependencyAdvisories)
}

/// Why an [`Amount`] range proof cannot be produced yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountRangeProofError {
    /// TECH-INPUT v4 §2A.7 has not been confirmed, so no bit width is selected.
    BitWidthPending,
}

/// Range proof for an [`Amount`].
///
/// Uninhabited until the bit width in TECH-INPUT v4 §2A.7 is confirmed.
#[derive(Debug)]
pub enum AmountRangeProof {}

/// Placeholder for an [`Amount`] range proof.
///
/// Always returns [`AmountRangeProofError::BitWidthPending`].
pub fn amount_range_proof(amount: Amount) -> Result<AmountRangeProof, AmountRangeProofError> {
    let _ = amount;
    Err(AmountRangeProofError::BitWidthPending)
}

#[cfg(test)]
mod tests {
    use super::{
        amount_range_proof, prove_bulletproofs_plus, AmountRangeProofError, BulletproofsPlusError,
    };
    use crate::Amount;

    #[test]
    fn bulletproofs_plus_stays_unwired_while_advisories_stand() {
        assert_eq!(
            prove_bulletproofs_plus(&[5]).expect_err("bulletproofs"),
            BulletproofsPlusError::DependencyAdvisories
        );
    }

    #[test]
    fn amount_range_proof_stays_pending() {
        let premine = Amount::from_coins(1_600_000).expect("premine");
        assert_eq!(
            amount_range_proof(premine).expect_err("pending"),
            AmountRangeProofError::BitWidthPending
        );
    }
}
