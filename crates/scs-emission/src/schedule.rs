//! Block subsidy, cumulative issuance, and the per-block emission check.
//!
//! Block 0 issues the public pre-mine and no PoW subsidy. Later blocks issue
//! `R0 >> era` until that halving subsidy is below the tail, and the tail
//! afterwards. Each block's coinbase must equal that issuance plus fees.
//! The 18,000,000-coin figure is the curve target; the check does not cap supply.

use crate::atomic::Atomic;
use crate::params::{HALVING_INTERVAL, PREMINE, R0_ATOMIC, TAIL_EMISSION};
use std::fmt;

/// A halving schedule with an explicit tail subsidy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    tail: Atomic,
}

impl Schedule {
    /// Schedule whose tail is [`TAIL_EMISSION`] (0.6 coins), proposed, pending Finnian.
    pub fn proposed() -> Self {
        Self {
            tail: TAIL_EMISSION,
        }
    }

    /// Schedule whose tail is 0.3 coins per block.
    pub fn alternative_tail() -> Self {
        Self {
            tail: crate::params::ALTERNATIVE_TAIL_EMISSION,
        }
    }

    pub fn with_tail(tail: Atomic) -> Self {
        Self { tail }
    }

    pub fn tail(self) -> Atomic {
        self.tail
    }

    /// PoW subsidy at `height`. Height 0 is zero; the pre-mine is [`Self::scheduled_issuance`].
    pub fn subsidy(self, height: u64) -> Result<Atomic, EmissionError> {
        if height == 0 {
            return Ok(Atomic::ZERO);
        }
        let era = (height - 1) / HALVING_INTERVAL;
        self.era_reward(era)
    }

    /// New coins created at `height`: the pre-mine at 0, otherwise [`Self::subsidy`].
    pub fn scheduled_issuance(self, height: u64) -> Result<Atomic, EmissionError> {
        if height == 0 {
            Ok(PREMINE)
        } else {
            self.subsidy(height)
        }
    }

    /// First height at which the halving subsidy is strictly below the tail.
    ///
    /// `None` when the tail is zero. Equal halving and tail values stay on the
    /// halving branch; the paid amount is the same either way.
    pub fn tail_switch_height(self) -> Option<u64> {
        if self.tail.get() == 0 {
            return None;
        }
        let mut era = 0u64;
        while era <= 128 {
            let halving = halving_subsidy(era);
            if halving < self.tail.get() {
                return era.checked_mul(HALVING_INTERVAL)?.checked_add(1);
            }
            era += 1;
        }
        None
    }

    /// Pre-mine plus every subsidy from block 1 through `height`, inclusive.
    pub fn cumulative_issued(self, height: u64) -> Result<Atomic, EmissionError> {
        if height == 0 {
            return Ok(PREMINE);
        }
        let complete = height / HALVING_INTERVAL;
        let remainder = height % HALVING_INTERVAL;
        let mut total = PREMINE;
        let full_eras = if complete < 128 { complete } else { 128 };
        let mut era = 0u64;
        while era < full_eras {
            let reward = self.era_reward(era)?;
            total = add_blocks(total, reward, HALVING_INTERVAL)?;
            era += 1;
        }
        if complete > 128 {
            let extra_eras = complete - 128;
            let reward = self.era_reward(128)?;
            let per_era = match reward.checked_mul_u64(HALVING_INTERVAL) {
                Some(value) => value,
                None => return Err(EmissionError::Overflow),
            };
            let extra = match per_era.checked_mul_u64(extra_eras) {
                Some(value) => value,
                None => return Err(EmissionError::Overflow),
            };
            total = match total.checked_add(extra) {
                Some(value) => value,
                None => return Err(EmissionError::Overflow),
            };
        }
        if remainder > 0 {
            let reward = self.era_reward(complete)?;
            total = add_blocks(total, reward, remainder)?;
        }
        Ok(total)
    }

    /// Issuance of the `blocks` heights that follow `height`.
    pub fn issuance_over_following(
        self,
        height: u64,
        blocks: u64,
    ) -> Result<Atomic, EmissionError> {
        let Some(end) = height.checked_add(blocks) else {
            return Err(EmissionError::Overflow);
        };
        let later = self.cumulative_issued(end)?;
        let now = self.cumulative_issued(height)?;
        match later.checked_sub(now) {
            Some(issued) => Ok(issued),
            None => Err(EmissionError::Overflow),
        }
    }

    /// `part / whole` as thousandths of a percent, half up. 902 means 0.902%.
    pub fn ratio_millis_percent(part: Atomic, whole: Atomic) -> Result<u64, EmissionError> {
        if whole.get() == 0 {
            return Err(EmissionError::DivideByZero);
        }
        let Some(numerator) = part.get().checked_mul(100_000) else {
            return Err(EmissionError::Overflow);
        };
        let rounded = numerator + whole.get() / 2;
        u64::try_from(rounded / whole.get()).map_err(|_| EmissionError::Overflow)
    }

    /// First height whose cumulative issuance is strictly greater than `target`.
    pub fn first_height_issued_exceeds(self, target: Atomic) -> Result<Option<u64>, EmissionError> {
        if self.cumulative_issued(0)?.get() > target.get() {
            return Ok(Some(0));
        }
        match self.cumulative_issued(u64::MAX) {
            Ok(supply) if supply.get() <= target.get() => return Ok(None),
            Ok(_) => {}
            Err(EmissionError::Overflow) => {}
            Err(error) => return Err(error),
        }
        let mut lo = 0u64;
        let mut hi = u64::MAX;
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            match self.cumulative_issued(mid) {
                Ok(supply) if supply.get() > target.get() => hi = mid,
                Ok(_) => lo = mid,
                Err(EmissionError::Overflow) => hi = mid,
                Err(error) => return Err(error),
            }
        }
        Ok(Some(hi))
    }

    /// Coinbase amount required at `height` when the block collects `fees`.
    ///
    /// Fees are coins already issued. They are not added to cumulative issuance.
    /// The genesis block collects no fees.
    pub fn expected_coinbase(self, height: u64, fees: Atomic) -> Result<Atomic, EmissionError> {
        if height == 0 && fees.get() != 0 {
            return Err(EmissionError::GenesisFees);
        }
        let issuance = self.scheduled_issuance(height)?;
        match issuance.checked_add(fees) {
            Some(coinbase) => Ok(coinbase),
            None => Err(EmissionError::Overflow),
        }
    }

    /// Per-block emission check: `coinbase` equals scheduled issuance plus `fees`.
    pub fn check_coinbase(
        self,
        height: u64,
        coinbase: Atomic,
        fees: Atomic,
    ) -> Result<(), EmissionError> {
        let expected = self.expected_coinbase(height, fees)?;
        if coinbase.get() != expected.get() {
            return Err(EmissionError::CoinbaseMismatch {
                height,
                expected,
                actual: coinbase,
            });
        }
        Ok(())
    }

    /// Running-issuance check against the closed form for `height`.
    pub fn check_issued(self, height: u64, issued: Atomic) -> Result<(), EmissionError> {
        let expected = self.cumulative_issued(height)?;
        if issued.get() != expected.get() {
            return Err(EmissionError::IssuedMismatch {
                height,
                expected,
                actual: issued,
            });
        }
        Ok(())
    }

    fn era_reward(self, era: u64) -> Result<Atomic, EmissionError> {
        let halving = halving_subsidy(era);
        if halving < self.tail.get() {
            Ok(self.tail)
        } else {
            Ok(Atomic::new(halving))
        }
    }
}

fn halving_subsidy(era: u64) -> u128 {
    if era >= 128 {
        0
    } else {
        // `era` is at most 127 here.
        R0_ATOMIC >> (era as u32)
    }
}

fn add_blocks(total: Atomic, reward: Atomic, blocks: u64) -> Result<Atomic, EmissionError> {
    let Some(sum) = reward.checked_mul_u64(blocks) else {
        return Err(EmissionError::Overflow);
    };
    match total.checked_add(sum) {
        Some(value) => Ok(value),
        None => Err(EmissionError::Overflow),
    }
}

/// Failure of a schedule query or an emission check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmissionError {
    Overflow,
    DivideByZero,
    GenesisFees,
    CoinbaseMismatch {
        height: u64,
        expected: Atomic,
        actual: Atomic,
    },
    IssuedMismatch {
        height: u64,
        expected: Atomic,
        actual: Atomic,
    },
}

impl fmt::Display for EmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => write!(f, "emission arithmetic overflowed u128"),
            Self::DivideByZero => write!(f, "emission ratio has a zero denominator"),
            Self::GenesisFees => write!(f, "genesis block collects no fees"),
            Self::CoinbaseMismatch {
                height,
                expected,
                actual,
            } => write!(
                f,
                "height {height} coinbase {actual} does not match scheduled {expected}"
            ),
            Self::IssuedMismatch {
                height,
                expected,
                actual,
            } => write!(
                f,
                "height {height} issued {actual} does not match schedule {expected}"
            ),
        }
    }
}

impl std::error::Error for EmissionError {}
