//! Atomic amounts.
//!
//! SCS Coin uses 15 decimal places. One coin is [`ATOMIC_PER_COIN`] atomic
//! units, stored in a [`u128`]. At 15 decimals, `u64::MAX` atomic units are
//! about 18,446.74 coins, so totals and large outputs do not fit in a `u64`.
//!
//! The provisional range proof splits each amount into two 64-bit limbs
//! ([`crate::limbs`]) and proves both with one aggregated Bulletproofs+.
//! The prover is not linked. See [`crate::range_proof`].

use core::fmt;

/// Decimal places in one coin.
pub const DECIMALS: u32 = 15;

/// Atomic units in one coin (`10^15`).
pub const ATOMIC_PER_COIN: u128 = 1_000_000_000_000_000;

/// An amount in atomic units.
///
/// Arithmetic is checked. Overflow, underflow, and division by zero return
/// [`None`]. Division truncates toward zero.
#[derive(Clone, Copy, Eq, PartialEq, PartialOrd, Ord, Hash)]
pub struct Amount(u128);

impl Amount {
    /// Zero atomic units.
    pub const ZERO: Self = Self(0);

    /// The largest representable amount.
    pub const MAX: Self = Self(u128::MAX);

    /// An amount from a raw atomic count.
    #[must_use]
    pub const fn from_atomic(atomic: u128) -> Self {
        Self(atomic)
    }

    /// The raw atomic count.
    #[must_use]
    pub const fn atomic(self) -> u128 {
        self.0
    }

    /// Whole coins, scaled by [`ATOMIC_PER_COIN`].
    ///
    /// Returns [`None`] when `coins * 10^15` does not fit in a `u128`.
    #[must_use]
    pub const fn from_coins(coins: u128) -> Option<Self> {
        match coins.checked_mul(ATOMIC_PER_COIN) {
            Some(atomic) => Some(Self(atomic)),
            None => None,
        }
    }

    /// Checked addition.
    #[must_use]
    pub const fn checked_add(self, rhs: Self) -> Option<Self> {
        match self.0.checked_add(rhs.0) {
            Some(sum) => Some(Self(sum)),
            None => None,
        }
    }

    /// Checked subtraction.
    #[must_use]
    pub const fn checked_sub(self, rhs: Self) -> Option<Self> {
        match self.0.checked_sub(rhs.0) {
            Some(difference) => Some(Self(difference)),
            None => None,
        }
    }

    /// Checked multiplication by a dimensionless integer.
    #[must_use]
    pub const fn checked_mul(self, rhs: u128) -> Option<Self> {
        match self.0.checked_mul(rhs) {
            Some(product) => Some(Self(product)),
            None => None,
        }
    }

    /// Checked division by a dimensionless integer.
    ///
    /// Returns [`None`] when `rhs` is zero. The quotient is truncated toward zero.
    #[must_use]
    pub const fn checked_div(self, rhs: u128) -> Option<Self> {
        match self.0.checked_div(rhs) {
            Some(quotient) => Some(Self(quotient)),
            None => None,
        }
    }
}

impl fmt::Debug for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Amount({} atomic)", self.0)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let whole = self.0 / ATOMIC_PER_COIN;
        let fraction = self.0 % ATOMIC_PER_COIN;
        write!(f, "{whole}.{fraction:015}")
    }
}

#[cfg(test)]
mod tests {
    use super::{Amount, ATOMIC_PER_COIN};

    #[test]
    fn one_coin_is_15_decimal_atomic_units() {
        let one = Amount::from_coins(1).expect("one coin fits");
        assert_eq!(one.atomic(), ATOMIC_PER_COIN);
        assert_eq!(one.to_string(), "1.000000000000000");
    }

    #[test]
    fn genesis_premine_fits_in_u128_and_not_in_u64() {
        let premine = Amount::from_coins(1_600_000).expect("1.6M coins fit in u128");
        assert!(premine.atomic() > u128::from(u64::MAX));
        let target = Amount::from_coins(18_000_000).expect("18M coins fit in u128");
        assert!(target.atomic() > premine.atomic());
    }

    #[test]
    fn checked_arithmetic_rejects_overflow_and_zero_division() {
        assert!(Amount::from_coins(u128::MAX).is_none());
        assert!(Amount::MAX.checked_add(Amount::from_atomic(1)).is_none());
        assert!(Amount::ZERO.checked_sub(Amount::from_atomic(1)).is_none());
        assert!(Amount::MAX.checked_mul(2).is_none());
        assert!(Amount::from_atomic(10).checked_div(0).is_none());

        let sum = Amount::from_atomic(10)
            .checked_add(Amount::from_atomic(5))
            .expect("sum");
        assert_eq!(sum.atomic(), 15);
        let difference = sum.checked_sub(Amount::from_atomic(4)).expect("difference");
        assert_eq!(difference.atomic(), 11);
        let product = difference.checked_mul(3).expect("product");
        assert_eq!(product.atomic(), 33);
        let quotient = product.checked_div(2).expect("quotient");
        assert_eq!(quotient.atomic(), 16);
    }
}
