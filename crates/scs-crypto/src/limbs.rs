//! 64-bit limbs of an [`Amount`](crate::Amount).
//!
//! An amount is `lo + 2^64 · hi` with each limb in `[0, 2^64)`. ADR 0008
//! planned one aggregated 64-bit Bulletproofs+ over both limbs. ADR 0010
//! supersedes that plan. The balance equation is to be proved inside the
//! shielded-pool STARK instead. This module stays as integer plumbing. It
//! does not implement a commitment, a scalar, or a proof.
//!
//! [`amounts_balance`] adds the `u128` values with checked arithmetic.
//! [`limbs_balance`] adds the limbs in base `2^64`, folding the low-column
//! carry into the high column, and accepts the sets only when both rebuilt
//! totals fit in a `u128` and are equal. For values that are already `u128`
//! amounts, those two checks agree.

use crate::Amount;

/// Base of one limb. `atomic = lo + LIMB_BASE · hi`.
pub const LIMB_BASE: u128 = 1 << 64;

/// Low and high 64-bit limbs of an [`Amount`](crate::Amount).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AmountLimbs {
    /// `atomic mod 2^64`.
    pub lo: u64,
    /// `floor(atomic / 2^64)`.
    pub hi: u64,
}

impl Amount {
    /// Split into little-endian 64-bit limbs.
    #[must_use]
    pub const fn split_limbs(self) -> AmountLimbs {
        AmountLimbs {
            lo: (self.atomic() & (LIMB_BASE - 1)) as u64,
            hi: (self.atomic() >> 64) as u64,
        }
    }

    /// Recombine little-endian 64-bit limbs.
    ///
    /// Every `(lo, hi)` pair is a `u128`, so this cannot fail.
    #[must_use]
    pub const fn from_limbs(lo: u64, hi: u64) -> Self {
        AmountLimbs { lo, hi }.recombine()
    }
}

impl AmountLimbs {
    /// `lo + 2^64 · hi`.
    #[must_use]
    pub const fn recombine(self) -> Amount {
        Amount::from_atomic((self.hi as u128) << 64 | (self.lo as u128))
    }
}

/// `sum(inputs) = sum(outputs) + fee` in checked `u128` arithmetic.
///
/// Overflow on either side means the equation does not hold.
#[must_use]
pub fn amounts_balance(inputs: &[Amount], outputs: &[Amount], fee: Amount) -> bool {
    match (
        checked_total(inputs, None),
        checked_total(outputs, Some(fee)),
    ) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// The same equation on 64-bit limbs, with carry from the low column.
///
/// The low limbs are summed, divided by `2^64`, and that carry is added to
/// the high-limb sum. The two sides agree when both rebuilt totals fit in a
/// `u128` and are equal. This is equivalent to [`amounts_balance`] for
/// [`Amount`] values: each amount equals its limbs, and base-`2^64` addition
/// is the `u128` sum.
#[must_use]
pub fn limbs_balance(inputs: &[Amount], outputs: &[Amount], fee: Amount) -> bool {
    match (
        recombine_columns(&columns_of(inputs, None)),
        recombine_columns(&columns_of(outputs, Some(fee))),
    ) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

fn checked_total(amounts: &[Amount], extra: Option<Amount>) -> Option<Amount> {
    let mut total = Amount::ZERO;
    for amount in amounts.iter().copied().chain(extra) {
        total = total.checked_add(amount)?;
    }
    Some(total)
}

struct LimbColumns {
    lo: u128,
    hi: u128,
}

fn columns_of(amounts: &[Amount], extra: Option<Amount>) -> Option<LimbColumns> {
    let mut lo = 0u128;
    let mut hi = 0u128;
    for amount in amounts.iter().copied().chain(extra) {
        let limbs = amount.split_limbs();
        lo = lo.checked_add(u128::from(limbs.lo))?;
        hi = hi.checked_add(u128::from(limbs.hi))?;
    }
    Some(LimbColumns { lo, hi })
}

fn recombine_columns(columns: &Option<LimbColumns>) -> Option<u128> {
    let columns = columns.as_ref()?;
    let carry = columns.lo / LIMB_BASE;
    let lo = columns.lo % LIMB_BASE;
    let hi = columns.hi.checked_add(carry)?;
    if hi >= LIMB_BASE {
        return None;
    }
    Some(lo | (hi << 64))
}

#[cfg(test)]
mod tests {
    use crate::amount::{Amount, ATOMIC_PER_COIN};
    use crate::limbs::{amounts_balance, limbs_balance, AmountLimbs};

    const COINS_18_000_000: u128 = 18_000_000 * ATOMIC_PER_COIN;

    /// Boundary vectors: atomic value, low limb, high limb.
    const LIMB_VECTORS: &[(u128, u64, u64)] = &[
        (0, 0, 0),
        (1, 1, 0),
        (u64::MAX as u128, u64::MAX, 0),
        (1 << 64, 0, 1),
        ((1 << 64) + 1, 1, 1),
        (u128::MAX, u64::MAX, u64::MAX),
        (COINS_18_000_000, 14_424_528_133_187_174_400, 975),
    ];

    #[test]
    fn split_and_recombine_round_trip_at_limb_boundaries() {
        for &(atomic, lo, hi) in LIMB_VECTORS {
            let amount = Amount::from_atomic(atomic);
            let limbs = amount.split_limbs();
            assert_eq!(limbs, AmountLimbs { lo, hi }, "split {atomic}");
            assert_eq!(limbs.recombine(), amount, "recombine {atomic}");
            assert_eq!(Amount::from_limbs(lo, hi), amount, "from_limbs {atomic}");
        }
        let coins = Amount::from_coins(18_000_000).expect("18_000_000 coins fit");
        assert_eq!(coins.atomic(), COINS_18_000_000);
        assert_eq!(
            coins.split_limbs(),
            AmountLimbs {
                lo: 14_424_528_133_187_174_400,
                hi: 975,
            }
        );
    }

    #[test]
    fn u128_balance_and_limb_balance_agree_on_boundary_amounts() {
        let amounts: Vec<Amount> = LIMB_VECTORS
            .iter()
            .map(|&(atomic, _, _)| Amount::from_atomic(atomic))
            .collect();
        for &input in &amounts {
            for &output in &amounts {
                for &fee in &amounts {
                    assert_eq!(
                        amounts_balance(&[input], &[output], fee),
                        limbs_balance(&[input], &[output], fee),
                        "input {input:?} output {output:?} fee {fee:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn low_limb_carry_is_required_when_the_u128_equation_holds() {
        let inputs = [Amount::from_atomic(1 << 64)];
        let outputs = [Amount::from_atomic((1 << 64) - 1)];
        let fee = Amount::from_atomic(1);
        assert!(amounts_balance(&inputs, &outputs, fee));
        assert!(limbs_balance(&inputs, &outputs, fee));

        let high_inputs: u128 = inputs
            .iter()
            .map(|amount| u128::from(amount.split_limbs().hi))
            .sum();
        let high_outputs: u128 = outputs
            .iter()
            .map(|amount| u128::from(amount.split_limbs().hi))
            .sum::<u128>()
            + u128::from(fee.split_limbs().hi);
        assert_ne!(
            high_inputs, high_outputs,
            "high limbs disagree until the low-limb carry is added"
        );
    }

    #[test]
    fn two_max_low_limbs_carry_into_the_high_column() {
        let max_low = Amount::from_atomic(u64::MAX as u128);
        let inputs = [max_low, max_low];
        let outputs = [Amount::from_atomic((1 << 64) - 2)];
        let fee = Amount::from_atomic(1 << 64);
        assert_eq!(
            inputs.iter().map(|amount| amount.atomic()).sum::<u128>(),
            outputs[0].atomic() + fee.atomic()
        );
        assert!(amounts_balance(&inputs, &outputs, fee));
        assert!(limbs_balance(&inputs, &outputs, fee));
        assert_eq!(inputs[0].split_limbs().hi + inputs[1].split_limbs().hi, 0);
        assert_eq!(outputs[0].split_limbs().hi + fee.split_limbs().hi, 1);
    }

    #[test]
    fn mismatched_sets_fail_both_balance_checks() {
        let inputs = [Amount::from_atomic(100)];
        let outputs = [Amount::from_atomic(40)];
        let fee = Amount::from_atomic(50);
        assert!(!amounts_balance(&inputs, &outputs, fee));
        assert!(!limbs_balance(&inputs, &outputs, fee));

        let off_by_one_fee = Amount::from_atomic((1 << 64) + 1);
        let carried_inputs = [
            Amount::from_atomic(u64::MAX as u128),
            Amount::from_atomic(u64::MAX as u128),
        ];
        let carried_outputs = [Amount::from_atomic((1 << 64) - 2)];
        assert!(!amounts_balance(
            &carried_inputs,
            &carried_outputs,
            off_by_one_fee
        ));
        assert!(!limbs_balance(
            &carried_inputs,
            &carried_outputs,
            off_by_one_fee
        ));
    }

    #[test]
    fn equal_low_limbs_do_not_hide_a_high_limb_mismatch() {
        let inputs = [Amount::from_atomic(1 << 64)];
        let outputs = [Amount::ZERO];
        let fee = Amount::ZERO;
        assert_eq!(inputs[0].split_limbs().lo, outputs[0].split_limbs().lo);
        assert_ne!(inputs[0].split_limbs().hi, outputs[0].split_limbs().hi);
        assert!(!amounts_balance(&inputs, &outputs, fee));
        assert!(!limbs_balance(&inputs, &outputs, fee));
    }

    #[test]
    fn overflow_is_not_a_balance() {
        let inputs = [Amount::MAX, Amount::from_atomic(1)];
        let outputs = [Amount::MAX];
        let fee = Amount::from_atomic(1);
        assert!(!amounts_balance(&inputs, &outputs, fee));
        assert!(!limbs_balance(&inputs, &outputs, fee));
    }
}
