//! Consensus monetary constants for the v4 schedule.
//!
//! The tail is fixed. See [`TAIL_EMISSION_STATUS`].

use crate::atomic::Atomic;

/// Decimal places on a coin. Amounts and running totals are `u128`.
pub const DECIMAL_PLACES: u32 = 15;

/// Atomic units in one coin (`10^15`).
pub const ATOMIC_PER_COIN: u128 = 1_000_000_000_000_000;

/// Target block interval, in seconds.
pub const BLOCK_TIME_SECONDS: u64 = 120;

/// Blocks in one halving era: `957 * 86_400 / 120`.
pub const HALVING_INTERVAL: u64 = 689_040;

/// 365.25-day year in blocks: `31_557_600 / 120`.
pub const BLOCKS_PER_YEAR: u64 = 262_980;

/// Genesis pre-mine, in whole coins. The output amount is public.
pub const PREMINE_COINS: u128 = 1_600_000;

/// Coins issued by the halving series. Together with the pre-mine this is the curve target.
pub const CURVE_MINED_COINS: u128 = 16_400_000;

/// Pre-mine plus the halving series. Tail issuance continues past this target.
pub const EMISSION_CURVE_TARGET_COINS: u128 = 18_000_000;

pub const PREMINE_ATOMIC: u128 = PREMINE_COINS * ATOMIC_PER_COIN;

pub const CURVE_MINED_ATOMIC: u128 = CURVE_MINED_COINS * ATOMIC_PER_COIN;

pub const EMISSION_CURVE_TARGET_ATOMIC: u128 = EMISSION_CURVE_TARGET_COINS * ATOMIC_PER_COIN;

/// First-era block subsidy, in atomic units.
///
/// `floor(16_400_000 * 10^15 / (2 * 689_040))`.
/// The exact coin amount is 11.900615348891210.
pub const R0_ATOMIC: u128 = {
    let denominator = 2 * HALVING_INTERVAL as u128;
    (CURVE_MINED_COINS * ATOMIC_PER_COIN) / denominator
};

/// Tail subsidy in atomic units: 0.3 coins (`0.3 × 10^15`).
///
/// **Status: decided by Finnian, 29 Nov 2026 22:03 GMT.** This is the only tail constant.
pub const TAIL_EMISSION_ATOMIC: u128 = 300_000_000_000_000;

/// Review status of [`TAIL_EMISSION_ATOMIC`].
pub const TAIL_EMISSION_STATUS: &str = "decided by Finnian, 29 Nov 2026 22:03 GMT";

pub const PREMINE: Atomic = Atomic::new(PREMINE_ATOMIC);

pub const TAIL_EMISSION: Atomic = Atomic::new(TAIL_EMISSION_ATOMIC);

pub const EMISSION_CURVE_TARGET: Atomic = Atomic::new(EMISSION_CURVE_TARGET_ATOMIC);

/// Half-up years at `height`, in hundredths. 1635 means 16.35 years.
pub fn years_hundredths(height: u64) -> u64 {
    let year = u128::from(BLOCKS_PER_YEAR);
    let scaled = u128::from(height) * 100 + year / 2;
    u64::try_from(scaled / year).unwrap_or(u64::MAX)
}

const _: () = assert!(957 * 86_400 / BLOCK_TIME_SECONDS == HALVING_INTERVAL);
const _: () = assert!((365 * 86_400 + 86_400 / 4) / BLOCK_TIME_SECONDS == BLOCKS_PER_YEAR);
const _: () = assert!(PREMINE_COINS + CURVE_MINED_COINS == EMISSION_CURVE_TARGET_COINS);
const _: () = assert!(R0_ATOMIC == 11_900_615_348_891_210);
const _: () = assert!(TAIL_EMISSION_ATOMIC == 3 * ATOMIC_PER_COIN / 10);
const _: () = assert!(PREMINE_ATOMIC == 1_600_000_000_000_000_000_000);
const _: () = assert!(PREMINE_ATOMIC > u64::MAX as u128);
const _: () = assert!(6 * HALVING_INTERVAL + 1 == 4_134_241);
