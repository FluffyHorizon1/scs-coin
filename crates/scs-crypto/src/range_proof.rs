//! Range proofs.
//!
//! An [`Amount`](crate::Amount) is proved as two 64-bit limbs
//! ([`Amount::split_limbs`](crate::Amount::split_limbs)), under one aggregated
//! Bulletproofs+ proof. That construction is provisional (ADR 0008). This
//! module does not implement it. The integer split and the carry-aware
//! balance check live in [`crate::limbs`].
//!
//! [`BulletproofsPlus`] is uninhabited. `monero-bulletproofs` 0.1.0 is the
//! MIT Bulletproofs+ implementation that proves `u64` values in `[0, 2^64)`,
//! and it passed the licence allow-list, but it is not suitable to depend on
//! yet: it pulls `curve25519-dalek` ^4 (RUSTSEC-2026-0620 on x86_64, patched
//! in >= 5.1.0) and, through `monero-ed25519`, `crypto-bigint` ^0.5
//! (RUSTSEC-2026-0387, patched in >= 0.7.6). We are tracking `monero-oxide`
//! for a release that clears both advisories. This crate does not fork that
//! tree and does not implement Bulletproofs+.
//!
//! TODO: wrap `Bulletproof::prove_plus` and `Bulletproof::verify` when a
//! release clears those advisories, and call it on both limbs of each
//! amount.

use crate::Amount;

/// A Bulletproofs+ proof over `u64` values.
///
/// Uninhabited until an advisory-clean `monero-bulletproofs` can be wrapped.
/// An [`Amount`](crate::Amount) proof is this proof, aggregated over both
/// limbs. The wrapper still does not produce one.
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

/// Why an [`Amount`] range proof was not produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmountRangeProofError {
    /// The two-limb construction is accepted, but the 64-bit Bulletproofs+
    /// prover is not linked. `monero-bulletproofs` 0.1.0 still pulls
    /// RUSTSEC-2026-0387 and RUSTSEC-2026-0620.
    ProverNotLinked,
}

/// Range proof for an [`Amount`].
///
/// Uninhabited until an advisory-clean 64-bit Bulletproofs+ prover can be
/// wrapped over both limbs.
#[derive(Debug)]
pub enum AmountRangeProof {}

/// Placeholder for an [`Amount`] range proof.
///
/// Splits `amount` into two 64-bit limbs and would pass both to one
/// aggregated Bulletproofs+. Always returns
/// [`AmountRangeProofError::ProverNotLinked`].
pub fn amount_range_proof(amount: Amount) -> Result<AmountRangeProof, AmountRangeProofError> {
    let limbs = amount.split_limbs();
    match prove_bulletproofs_plus(&[limbs.lo, limbs.hi]) {
        Ok(proof) => match proof {},
        Err(BulletproofsPlusError::DependencyAdvisories) => {
            Err(AmountRangeProofError::ProverNotLinked)
        }
    }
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
    fn amount_range_proof_stays_unlinked() {
        let supply = Amount::from_coins(18_000_000).expect("18_000_000 coins");
        let limbs = supply.split_limbs();
        assert_eq!(
            u128::from(limbs.lo) + (u128::from(limbs.hi) << 64),
            supply.atomic()
        );
        assert_eq!(
            amount_range_proof(supply).expect_err("unlinked"),
            AmountRangeProofError::ProverNotLinked
        );
    }
}
