//! Atomic coin amounts. One coin is [`ATOMIC_PER_COIN`] units.

use crate::params::ATOMIC_PER_COIN;
use std::fmt;

/// An amount in atomic units (`10^-15` coin).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Atomic(u128);

impl Atomic {
    pub const ZERO: Self = Self(0);

    pub const fn new(atomic: u128) -> Self {
        Self(atomic)
    }

    pub const fn get(self) -> u128 {
        self.0
    }

    /// Whole coins scaled by [`ATOMIC_PER_COIN`]. Fails if the product overflows `u128`.
    pub fn from_coins(coins: u128) -> Option<Self> {
        coins.checked_mul(ATOMIC_PER_COIN).map(Self)
    }

    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        self.0.checked_add(rhs.0).map(Self)
    }

    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        self.0.checked_sub(rhs.0).map(Self)
    }

    pub fn checked_mul_u64(self, factor: u64) -> Option<Self> {
        self.0.checked_mul(u128::from(factor)).map(Self)
    }

    /// Round half up (away from zero) to `decimal_places` digits after the coin.
    ///
    /// `decimal_places` ranges from 0 to 15. 15 returns the value unchanged.
    pub fn round_half_up(self, decimal_places: u32) -> Option<Self> {
        if decimal_places > 15 {
            return None;
        }
        if decimal_places == 15 {
            return Some(self);
        }
        let scale = pow10(15 - decimal_places);
        let half = scale / 2;
        let sum = self.0.checked_add(half)?;
        Some(Self((sum / scale) * scale))
    }
}

impl fmt::Debug for Atomic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} atomic ({})", self.0, format_coins(self.0))
    }
}

impl fmt::Display for Atomic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_coins(self.0))
    }
}

/// Exact decimal with 15 digits after the coin. No binary floating point.
pub fn format_coins(atomic: u128) -> String {
    let whole = atomic / ATOMIC_PER_COIN;
    let frac = atomic % ATOMIC_PER_COIN;
    format!("{whole}.{frac:015}")
}

/// `atomic` rounded half up to `decimal_places`, then rendered with that many digits.
pub fn format_coins_rounded(atomic: u128, decimal_places: u32) -> Option<String> {
    let rounded = Atomic::new(atomic).round_half_up(decimal_places)?;
    if decimal_places == 0 {
        return Some((rounded.get() / ATOMIC_PER_COIN).to_string());
    }
    let whole = rounded.get() / ATOMIC_PER_COIN;
    let frac_atomic = rounded.get() % ATOMIC_PER_COIN;
    let frac = frac_atomic / pow10(15 - decimal_places);
    let width = usize::try_from(decimal_places).ok()?;
    Some(format!("{whole}.{frac:0width$}"))
}

const fn pow10(exp: u32) -> u128 {
    let mut value = 1u128;
    let mut i = 0u32;
    while i < exp {
        value *= 10;
        i += 1;
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_coin_formats_with_fifteen_zeros() {
        let one = Atomic::from_coins(1).unwrap();
        assert_eq!(format_coins(one.get()), "1.000000000000000");
    }

    #[test]
    fn round_half_up_carries_nines() {
        // 9,799,999.999999999338400 rounds to 9,800,000.000000 at 6 decimal places.
        let dusty = 9_799_999_999_999_999_338_400u128;
        let rounded = Atomic::new(dusty).round_half_up(6).unwrap();
        assert_eq!(rounded, Atomic::from_coins(9_800_000).unwrap());
        assert_eq!(format_coins_rounded(dusty, 6).unwrap(), "9800000.000000");
    }
}
