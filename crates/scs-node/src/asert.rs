//! ASERT difficulty rule.
//!
//! This is `aserti3-2d`, the integer algorithm Bitcoin Cash specifies at
//! <https://upgradespecs.bitcoincashnode.org/2020-11-15-asert/>, applied to
//! full 256-bit targets. `docs/specs/consensus-parameters.md` is the SCS
//! statement of the rule.
//!
//! A target is the number a block's proof-of-work hash must not exceed, so a
//! larger target is an easier block. The rule fixes a schedule from an
//! anchor block: one block every `block_time` seconds. A chain that is
//! `drift` seconds behind that schedule gets a target of
//!
//! ```text
//! anchor_target × 2^(drift / half_life)
//! ```
//!
//! and a chain that is ahead of the schedule has a negative drift and a
//! smaller target. The power of two is not computed in floating point. The
//! exponent is a signed fixed-point number with 16 fractional bits, its
//! whole part is a bit shift, and its fractional part goes through the
//! specification's cubic polynomial. Rounding is the specification's:
//! truncation toward zero when the exponent is divided by the half-life,
//! round half up when the cubic is scaled down by `2^48` (its `2^47` term),
//! and floor in every other shift.
//!
//! Apart from the 120-second block time of [`AsertParams::testnet`], three
//! things differ from the Bitcoin Cash deployment, and all are the SCS
//! consensus document's choice. Targets are full 256-bit integers with no
//! compact `nBits` rounding. The easiest target may be `2^256 - 1`, so the
//! intermediate product is carried in 320 bits here. And the schedule is
//! measured from the anchor's own timestamp, which is the specification's
//! rule with the anchor's parent one block time earlier. That is what lets
//! the genesis block be the anchor: the specification does not allow it,
//! and Bitcoin Cash Node's code computes a genesis anchor differently.
//!
//! This module computes targets. It does not hash anything. Comparing a hash
//! with a target is [`crate::pow`], and the byte order of that comparison is
//! still chosen by the caller.

use core::fmt;

use scs_emission::network;

use crate::uint256::{self, U256};

/// Fractional bits in the fixed-point exponent.
const RADIX_BITS: u32 = 16;

/// One, in the fixed-point exponent.
const RADIX: i128 = 1 << RADIX_BITS;

/// Coefficients of the aserti3-2d cubic for `2^x` on `0 <= x < 1`.
const POLY_LINEAR: u128 = 195_766_423_245_049;
const POLY_SQUARE: u128 = 971_821_376;
const POLY_CUBE: u128 = 5_127;

/// Rounding term added before the polynomial is shifted down.
const POLY_ROUND: u128 = 1 << 47;

/// The polynomial is scaled by `2^48`.
const POLY_SHIFT: u32 = 48;

/// Width of the product `target × factor`: 256 bits and one more limb.
const WIDE_BITS: u32 = 320;

/// Longest block time [`AsertParams::new`] accepts, in seconds.
///
/// The bound keeps `block_time × blocks` far inside an `i128` for every
/// `u64` height. It is not a consensus parameter.
pub const MAX_BLOCK_TIME_SECONDS: u64 = u32::MAX as u64;

/// The numbers that define the rule for one network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsertParams {
    block_time_seconds: u64,
    half_life_seconds: u64,
    max_target: U256,
}

impl AsertParams {
    /// Parameters with an ideal block time, a half-life, and the easiest
    /// target the network allows.
    ///
    /// They are checked in that order, and the first that is out of range
    /// is the error.
    pub fn new(
        block_time_seconds: u64,
        half_life_seconds: u64,
        max_target: U256,
    ) -> Result<Self, AsertError> {
        if block_time_seconds == 0 || block_time_seconds > MAX_BLOCK_TIME_SECONDS {
            return Err(AsertError::BlockTimeOutOfRange);
        }
        if half_life_seconds == 0 {
            return Err(AsertError::ZeroHalfLife);
        }
        if max_target.is_zero() {
            return Err(AsertError::ZeroMaxTarget);
        }
        Ok(Self {
            block_time_seconds,
            half_life_seconds,
            max_target,
        })
    }

    /// The private testnet: 120-second blocks, a two-day half-life, and
    /// `2^256 - 1` as the easiest target.
    #[must_use]
    pub const fn testnet() -> Self {
        Self {
            block_time_seconds: network::BLOCK_TIME_SECONDS,
            half_life_seconds: network::ASERT_HALF_LIFE_SECONDS,
            max_target: U256::MAX,
        }
    }

    /// Ideal seconds between blocks.
    #[must_use]
    pub const fn block_time_seconds(&self) -> u64 {
        self.block_time_seconds
    }

    /// Seconds of drift that double or halve the target.
    #[must_use]
    pub const fn half_life_seconds(&self) -> u64 {
        self.half_life_seconds
    }

    /// The easiest target. A computed target is never above it.
    #[must_use]
    pub const fn max_target(&self) -> U256 {
        self.max_target
    }

    /// `anchor_target × 2^(drift_seconds / half_life)`, in `1..=max_target`.
    ///
    /// `drift_seconds` is positive when the chain is behind its schedule and
    /// negative when it is ahead. This is the whole fixed-point calculation.
    /// [`Asert::next_target`] is this function with the drift worked out from
    /// a height and a timestamp.
    ///
    /// The result is the one an unlimited-width integer calculation gives,
    /// for every `i128` drift.
    pub fn scale(&self, anchor_target: U256, drift_seconds: i128) -> Result<U256, AsertError> {
        self.check_anchor_target(anchor_target)?;
        Ok(self.scale_checked_target(anchor_target, drift_seconds))
    }

    fn check_anchor_target(&self, anchor_target: U256) -> Result<(), AsertError> {
        if anchor_target.is_zero() {
            return Err(AsertError::ZeroAnchorTarget);
        }
        if anchor_target > self.max_target {
            return Err(AsertError::AnchorTargetAboveMax);
        }
        Ok(())
    }

    /// [`Self::scale`] for an anchor target already known to be in range.
    fn scale_checked_target(&self, anchor_target: U256, drift_seconds: i128) -> U256 {
        let Some(scaled_drift) = drift_seconds.checked_mul(RADIX) else {
            // |drift| is at least 2^111 seconds. The shift below would be far
            // past 320 bits either way, so the answer is the clamp.
            return if drift_seconds > 0 {
                self.max_target
            } else {
                U256::ONE
            };
        };
        // Rust's `/` truncates toward zero, which is the specification's rule
        // for this one division.
        let exponent = scaled_drift / i128::from(self.half_life_seconds);
        // An arithmetic shift is a floor, also for a negative exponent, so
        // `fraction` is in 0..65536 and `exponent == shifts * 65536 + fraction`.
        let shifts = exponent >> RADIX_BITS;
        let fraction = (exponent & (RADIX - 1)) as u16;

        let (low, carry) = uint256::mul_u64(anchor_target.limbs(), u64::from(factor(fraction)));
        let product = [low[0], low[1], low[2], low[3], carry];

        // The product still carries the factor's 16 fractional bits.
        let net_shift = shifts - i128::from(RADIX_BITS);
        let shifted = if net_shift >= 0 {
            let used = i128::from(uint256::bit_len(&product));
            if used + net_shift > i128::from(U256::BITS) {
                // A set bit would land at 2^256 or above: easier than any target.
                return self.max_target;
            }
            uint256::shl(&product, net_shift as u32)
        } else if net_shift <= -i128::from(WIDE_BITS) {
            [0; 5]
        } else {
            uint256::shr(&product, net_shift.unsigned_abs() as u32)
        };

        if shifted[4] != 0 {
            return self.max_target;
        }
        let target = U256::from_limbs([shifted[0], shifted[1], shifted[2], shifted[3]]);
        if target.is_zero() {
            // Zero is not a target. One is the hardest target there is.
            U256::ONE
        } else if target > self.max_target {
            self.max_target
        } else {
            target
        }
    }
}

/// `65536 × 2^(fraction / 65536)`, by the aserti3-2d cubic.
///
/// The result runs from 65,536 at `fraction = 0` to 131,071 at 65,535.
fn factor(fraction: u16) -> u32 {
    let x = u128::from(fraction);
    let polynomial = POLY_LINEAR * x + POLY_SQUARE * x * x + POLY_CUBE * x * x * x + POLY_ROUND;
    // The polynomial is below 2^64, so the shifted value is below 2^16.
    65_536 + (polynomial >> POLY_SHIFT) as u32
}

/// The block a schedule is measured from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Height of the anchor block.
    pub height: u64,
    /// Timestamp of the anchor block, in seconds.
    pub timestamp: u64,
    /// Target of the anchor block. The block after it has the same target.
    pub target: U256,
}

/// The difficulty rule bound to its anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asert {
    params: AsertParams,
    anchor: Anchor,
}

impl Asert {
    /// Bind `params` to `anchor`. The anchor target must be in `1..=max_target`.
    pub fn new(params: AsertParams, anchor: Anchor) -> Result<Self, AsertError> {
        params.check_anchor_target(anchor.target)?;
        Ok(Self { params, anchor })
    }

    /// The private-testnet rule, anchored at the genesis block.
    ///
    /// `starting_target` is the genesis block's target. While the testnet is
    /// iterating it may be [`U256::MAX`], the value of
    /// `scs_emission::network::TESTNET_TRIVIAL_TARGET_HEX`.
    pub fn testnet_genesis(
        genesis_timestamp: u64,
        starting_target: U256,
    ) -> Result<Self, AsertError> {
        Self::new(
            AsertParams::testnet(),
            Anchor {
                height: 0,
                timestamp: genesis_timestamp,
                target: starting_target,
            },
        )
    }

    /// The parameters of the rule.
    #[must_use]
    pub const fn params(&self) -> AsertParams {
        self.params
    }

    /// The anchor block.
    #[must_use]
    pub const fn anchor(&self) -> Anchor {
        self.anchor
    }

    /// Seconds the block at `height` with `timestamp` is behind the schedule.
    ///
    /// ```text
    /// drift = (timestamp − anchor.timestamp) − block_time × (height − anchor.height)
    /// ```
    ///
    /// Negative when the block is ahead of the schedule.
    pub fn drift_seconds(&self, height: u64, timestamp: u64) -> Result<i128, AsertError> {
        let blocks = self.blocks_above_anchor(height)?;
        Ok(self.drift_after(blocks, timestamp))
    }

    /// The target of the block at `height + 1`, given the block at `height`
    /// and its timestamp.
    ///
    /// A block's own timestamp does not set its own target. The target of
    /// the block after the anchor is the anchor target.
    pub fn next_target(&self, height: u64, timestamp: u64) -> Result<U256, AsertError> {
        let blocks = self.blocks_above_anchor(height)?;
        Ok(self.target_after(blocks, timestamp))
    }

    /// [`Self::next_target`] for the block `blocks` above the anchor.
    pub(crate) fn target_after(&self, blocks: u64, timestamp: u64) -> U256 {
        let drift = self.drift_after(blocks, timestamp);
        self.params.scale_checked_target(self.anchor.target, drift)
    }

    fn blocks_above_anchor(&self, height: u64) -> Result<u64, AsertError> {
        height
            .checked_sub(self.anchor.height)
            .ok_or(AsertError::HeightBelowAnchor)
    }

    fn drift_after(&self, blocks: u64, timestamp: u64) -> i128 {
        let elapsed = i128::from(timestamp) - i128::from(self.anchor.timestamp);
        // At most 2^32 × 2^64. See `MAX_BLOCK_TIME_SECONDS`.
        let scheduled = i128::from(self.params.block_time_seconds) * i128::from(blocks);
        elapsed - scheduled
    }
}

/// Why a difficulty parameter or query was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsertError {
    /// The block time is zero or above [`MAX_BLOCK_TIME_SECONDS`].
    BlockTimeOutOfRange,
    /// The half-life is zero.
    ZeroHalfLife,
    /// The easiest target is zero.
    ZeroMaxTarget,
    /// The anchor target is zero.
    ZeroAnchorTarget,
    /// The anchor target is easier than the easiest target.
    AnchorTargetAboveMax,
    /// The height is below the anchor height.
    HeightBelowAnchor,
}

impl fmt::Display for AsertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BlockTimeOutOfRange => "the block time is zero or above the supported maximum",
            Self::ZeroHalfLife => "the difficulty half-life is zero",
            Self::ZeroMaxTarget => "the easiest target is zero",
            Self::ZeroAnchorTarget => "the anchor target is zero",
            Self::AnchorTargetAboveMax => "the anchor target is above the easiest target",
            Self::HeightBelowAnchor => "the height is below the difficulty anchor",
        })
    }
}

impl std::error::Error for AsertError {}

const _: () = assert!(WIDE_BITS == U256::BITS + u64::BITS);
const _: () = assert!(network::BLOCK_TIME_SECONDS <= MAX_BLOCK_TIME_SECONDS);
const _: () = assert!(network::BLOCK_TIME_SECONDS > 0);
const _: () = assert!(network::ASERT_HALF_LIFE_SECONDS > 0);

#[cfg(test)]
mod tests {
    use super::{factor, Anchor, Asert, AsertError, AsertParams, MAX_BLOCK_TIME_SECONDS};
    use crate::uint256::U256;
    use scs_emission::network;

    const HALF_LIFE: i128 = 172_800;

    fn testnet() -> AsertParams {
        AsertParams::testnet()
    }

    fn power_of_two(exponent: u32) -> U256 {
        U256::ONE.checked_shl(exponent).expect("below 2^256")
    }

    #[test]
    fn testnet_parameters_are_the_network_constants() {
        let params = testnet();
        assert_eq!(params.block_time_seconds(), 120);
        assert_eq!(params.half_life_seconds(), 172_800);
        assert_eq!(params.max_target(), U256::MAX);
        assert_eq!(
            U256::from_hex(network::TESTNET_TRIVIAL_TARGET_HEX).expect("trivial target"),
            params.max_target()
        );
        assert_eq!(AsertParams::new(120, 172_800, U256::MAX), Ok(params));
    }

    #[test]
    fn parameters_out_of_range_are_refused() {
        assert_eq!(
            AsertParams::new(0, 172_800, U256::MAX),
            Err(AsertError::BlockTimeOutOfRange)
        );
        assert_eq!(
            AsertParams::new(MAX_BLOCK_TIME_SECONDS + 1, 172_800, U256::MAX),
            Err(AsertError::BlockTimeOutOfRange)
        );
        assert!(AsertParams::new(MAX_BLOCK_TIME_SECONDS, 1, U256::ONE).is_ok());
        assert_eq!(
            AsertParams::new(120, 0, U256::MAX),
            Err(AsertError::ZeroHalfLife)
        );
        assert_eq!(
            AsertParams::new(120, 172_800, U256::ZERO),
            Err(AsertError::ZeroMaxTarget)
        );
        // With several wrong, the first in the documented order is reported.
        assert_eq!(
            AsertParams::new(0, 0, U256::ZERO),
            Err(AsertError::BlockTimeOutOfRange)
        );
        assert_eq!(
            AsertParams::new(120, 0, U256::ZERO),
            Err(AsertError::ZeroHalfLife)
        );
    }

    #[test]
    fn anchor_targets_out_of_range_are_refused() {
        let capped = AsertParams::new(120, 172_800, power_of_two(224)).expect("params");
        assert_eq!(
            capped.scale(U256::ZERO, 0),
            Err(AsertError::ZeroAnchorTarget)
        );
        assert_eq!(
            capped.scale(power_of_two(225), 0),
            Err(AsertError::AnchorTargetAboveMax)
        );
        assert_eq!(capped.scale(power_of_two(224), 0), Ok(power_of_two(224)));
        let anchor = Anchor {
            height: 0,
            timestamp: 0,
            target: U256::ZERO,
        };
        assert_eq!(
            Asert::new(capped, anchor),
            Err(AsertError::ZeroAnchorTarget)
        );
        assert_eq!(
            Asert::testnet_genesis(0, U256::ZERO),
            Err(AsertError::ZeroAnchorTarget)
        );
    }

    #[test]
    fn factor_starts_at_one_and_never_falls() {
        assert_eq!(factor(0), 65_536);
        assert_eq!(factor(u16::MAX), 131_071);
        let mut previous = factor(0);
        for fraction in 1..=u16::MAX {
            let next = factor(fraction);
            assert!(next >= previous, "factor fell at {fraction}");
            // No step is wider than two units of 2^-16.
            assert!(next - previous <= 2, "factor jumped at {fraction}");
            previous = next;
        }
    }

    #[test]
    fn every_factor_matches_the_reference() {
        // Two sums over all 65,536 inputs, printed by
        // `python3 research/asert_reference.py factors`. A change to any one
        // output of the cubic changes the first. The second also catches
        // changes that cancel in the first.
        let mut sum = 0u64;
        let mut weighted = 0u128;
        for fraction in 0..=u16::MAX {
            let value = factor(fraction);
            sum += u64::from(value);
            weighted += u128::from(fraction) * u128::from(value);
        }
        assert_eq!(sum, 6_196_454_943);
        assert_eq!(weighted, 226_315_045_662_545);
    }

    #[test]
    fn factor_matches_the_specification_at_fixed_points() {
        // 2^(1/4), 2^(1/2), and 2^(3/4) scaled by 65536 are 77935.9,
        // 92681.9, and 110218.0. The cubic is within 0.013% of each.
        assert_eq!(factor(16_384), 77_938);
        assert_eq!(factor(32_768), 92_674);
        assert_eq!(factor(49_152), 110_225);
        assert_eq!(factor(1), 65_537);
        assert_eq!(factor(2), 65_537);
        assert_eq!(factor(65_534), 131_069);
    }

    #[test]
    fn zero_drift_returns_the_anchor_target() {
        for target in [U256::ONE, power_of_two(100), power_of_two(255), U256::MAX] {
            assert_eq!(testnet().scale(target, 0), Ok(target));
        }
    }

    #[test]
    fn a_half_life_behind_doubles_and_a_half_life_ahead_halves() {
        let anchor = U256::from_u128(0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        for halves in 1..=120u32 {
            let drift = HALF_LIFE * i128::from(halves);
            assert_eq!(
                testnet().scale(anchor, drift),
                Ok(anchor.checked_shl(halves).expect("fits"))
            );
            let expected_down = anchor >> halves;
            let expected_down = if expected_down.is_zero() {
                U256::ONE
            } else {
                expected_down
            };
            assert_eq!(testnet().scale(anchor, -drift), Ok(expected_down));
        }
    }

    #[test]
    fn the_result_is_clamped_at_both_ends() {
        let params = testnet();
        // Any lateness leaves the easiest target where it is.
        assert_eq!(params.scale(U256::MAX, 1), Ok(U256::MAX));
        assert_eq!(params.scale(U256::MAX, HALF_LIFE * 1_000), Ok(U256::MAX));
        assert_eq!(params.scale(U256::ONE, HALF_LIFE * 256), Ok(U256::MAX));
        assert_eq!(
            params.scale(U256::ONE, HALF_LIFE * 255),
            Ok(power_of_two(255))
        );
        // The hardest target is one, not zero.
        assert_eq!(params.scale(U256::ONE, -1), Ok(U256::ONE));
        assert_eq!(params.scale(U256::MAX, -HALF_LIFE * 256), Ok(U256::ONE));
        assert_eq!(params.scale(U256::MAX, -HALF_LIFE * 255), Ok(U256::ONE));
        assert_eq!(
            params.scale(U256::MAX, -HALF_LIFE * 254),
            Ok(U256::from_u64(3))
        );
        assert_eq!(params.scale(U256::MAX, -HALF_LIFE * 100_000), Ok(U256::ONE));
        // A drift too large to scale by 65536 inside an i128 still clamps.
        assert_eq!(params.scale(power_of_two(200), i128::MAX), Ok(U256::MAX));
        assert_eq!(params.scale(power_of_two(200), i128::MIN), Ok(U256::ONE));
        assert_eq!(
            params.scale(power_of_two(200), i128::MAX / 65_536),
            Ok(U256::MAX)
        );
        assert_eq!(
            params.scale(power_of_two(200), i128::MIN / 65_536),
            Ok(U256::ONE)
        );
    }

    #[test]
    fn a_lower_cap_is_respected() {
        let cap = power_of_two(224);
        let params = AsertParams::new(600, 172_800, cap).expect("params");
        assert_eq!(params.scale(cap, 1), Ok(cap));
        assert_eq!(params.scale(power_of_two(223), HALF_LIFE), Ok(cap));
        assert_eq!(params.scale(power_of_two(223), HALF_LIFE * 2), Ok(cap));
        assert_eq!(
            params.scale(power_of_two(223), -HALF_LIFE),
            Ok(power_of_two(222))
        );
    }

    #[test]
    fn every_early_clamp_returns_a_lower_cap() {
        // Three places return the easiest target before the end. With a cap
        // below 2^256 - 1, each has to return the cap and not 2^256 - 1.
        let cap = power_of_two(224);
        let params = AsertParams::new(600, 172_800, cap).expect("params");
        // The drift times 65536 does not fit in an i128.
        assert_eq!(params.scale(power_of_two(223), i128::MAX), Ok(cap));
        // A left shift would carry a set bit to 2^256 or above.
        assert_eq!(params.scale(power_of_two(223), HALF_LIFE * 40), Ok(cap));
        // A right shift of one leaves the product in the fifth limb:
        // 2^255 × 2^16 >> 1 is 2^270.
        let cap = power_of_two(255);
        let params = AsertParams::new(600, 172_800, cap).expect("params");
        assert_eq!(params.scale(cap, HALF_LIFE * 15), Ok(cap));
    }

    #[test]
    fn the_half_life_is_a_parameter() {
        // Every other test uses the two-day half-life. This one uses one day.
        let params = AsertParams::new(120, 86_400, U256::MAX).expect("params");
        let anchor = power_of_two(200);
        assert_eq!(params.scale(anchor, 86_400), Ok(power_of_two(201)));
        assert_eq!(params.scale(anchor, -86_400), Ok(power_of_two(199)));
        assert_eq!(params.scale(anchor, 172_800), Ok(power_of_two(202)));
        // Half a half-life is the fraction 32768.
        let expected = U256::from_u64(u64::from(factor(32_768)))
            .checked_shl(200 - 16)
            .expect("fits");
        assert_eq!(params.scale(anchor, 43_200), Ok(expected));
    }

    #[test]
    fn the_exponent_division_truncates_toward_zero() {
        // 65536 / 172800 is below one, so a drift of -1 or +1 second leaves
        // the exponent at zero. A floored division would give -1 for the
        // negative case and move the target.
        let anchor = power_of_two(240);
        assert_eq!(testnet().scale(anchor, -1), Ok(anchor));
        assert_eq!(testnet().scale(anchor, 1), Ok(anchor));
        assert_eq!(testnet().scale(anchor, -2), Ok(anchor));
        // -3 seconds is exponent -1: shift -1, fraction 65535.
        let expected = U256::from_u64(u64::from(factor(u16::MAX)))
            .checked_shl(240 - 17)
            .expect("fits");
        assert_eq!(testnet().scale(anchor, -3), Ok(expected));
        assert!(expected < anchor);
        // +3 seconds is exponent 1: shift 0, fraction 1.
        let expected = U256::from_u64(u64::from(factor(1)))
            .checked_shl(240 - 16)
            .expect("fits");
        assert_eq!(testnet().scale(anchor, 3), Ok(expected));
        assert!(expected > anchor);
    }

    #[test]
    fn the_target_never_falls_as_the_drift_grows() {
        let anchors = [
            U256::MAX,
            power_of_two(255),
            power_of_two(128),
            U256::from_u64(1_000_003),
            U256::ONE,
        ];
        for anchor in anchors {
            let mut previous = testnet().scale(anchor, -HALF_LIFE * 3).expect("scale");
            let mut drift = -HALF_LIFE * 3;
            while drift <= HALF_LIFE * 3 {
                let target = testnet().scale(anchor, drift).expect("scale");
                assert!(target >= previous, "target fell at drift {drift}");
                assert!(!target.is_zero());
                previous = target;
                drift += 61;
            }
        }
    }

    #[test]
    fn drift_is_measured_against_the_schedule() {
        let rule = Asert::testnet_genesis(1_000_000, U256::MAX).expect("rule");
        assert_eq!(rule.drift_seconds(0, 1_000_000), Ok(0));
        assert_eq!(rule.drift_seconds(1, 1_000_120), Ok(0));
        assert_eq!(rule.drift_seconds(10, 1_001_200), Ok(0));
        // Ten blocks in the time of nine: 120 seconds ahead.
        assert_eq!(rule.drift_seconds(10, 1_001_080), Ok(-120));
        assert_eq!(rule.drift_seconds(10, 1_001_500), Ok(300));
        // A timestamp before the anchor's is a number, not an error.
        assert_eq!(rule.drift_seconds(0, 999_000), Ok(-1_000));
        assert_eq!(
            rule.drift_seconds(u64::MAX, 0),
            Ok(-1_000_000 - 120 * i128::from(u64::MAX))
        );
        assert_eq!(
            rule.drift_seconds(0, u64::MAX),
            Ok(i128::from(u64::MAX) - 1_000_000)
        );
    }

    #[test]
    fn the_widest_block_time_cannot_overflow_the_drift() {
        let params = AsertParams::new(MAX_BLOCK_TIME_SECONDS, 1, U256::MAX).expect("params");
        let anchor = Anchor {
            height: 0,
            timestamp: u64::MAX,
            target: power_of_two(200),
        };
        let rule = Asert::new(params, anchor).expect("rule");
        let drift = rule.drift_seconds(u64::MAX, 0).expect("drift");
        assert_eq!(
            drift,
            -i128::from(u64::MAX) - i128::from(u32::MAX) * i128::from(u64::MAX)
        );
        assert_eq!(rule.next_target(u64::MAX, 0), Ok(U256::ONE));
        let late = Asert::new(
            params,
            Anchor {
                timestamp: 0,
                ..anchor
            },
        )
        .expect("rule");
        assert_eq!(late.next_target(0, u64::MAX), Ok(U256::MAX));
    }

    #[test]
    fn heights_below_the_anchor_are_refused() {
        let anchor = Anchor {
            height: 100,
            timestamp: 5_000,
            target: power_of_two(200),
        };
        let rule = Asert::new(testnet(), anchor).expect("rule");
        assert_eq!(rule.anchor(), anchor);
        assert_eq!(rule.params(), testnet());
        assert_eq!(
            rule.next_target(99, 5_000),
            Err(AsertError::HeightBelowAnchor)
        );
        assert_eq!(rule.drift_seconds(0, 0), Err(AsertError::HeightBelowAnchor));
        assert_eq!(rule.next_target(100, 5_000), Ok(power_of_two(200)));
    }

    #[test]
    fn steady_blocks_keep_the_anchor_target() {
        let start = power_of_two(230);
        let rule = Asert::testnet_genesis(1_800_000_000, start).expect("rule");
        for height in [0u64, 1, 2, 59, 60, 689_040, 4_134_241, 10_000_000] {
            let timestamp = 1_800_000_000 + 120 * height;
            assert_eq!(rule.next_target(height, timestamp), Ok(start));
        }
    }

    #[test]
    fn early_blocks_lower_the_target_and_late_blocks_raise_it() {
        let start = power_of_two(230);
        let rule = Asert::testnet_genesis(1_800_000_000, start).expect("rule");
        // A thousand blocks, each 60 seconds early.
        let early = rule
            .next_target(1_000, 1_800_000_000 + 60 * 1_000)
            .expect("target");
        assert!(early < start);
        // A thousand blocks, each 60 seconds late.
        let late = rule
            .next_target(1_000, 1_800_000_000 + 180 * 1_000)
            .expect("target");
        assert!(late > start);
        // 1,440 blocks in half their scheduled time is one half-life ahead.
        let halved = rule
            .next_target(2_880, 1_800_000_000 + 120 * 1_440)
            .expect("target");
        assert_eq!(halved, power_of_two(229));
    }

    #[test]
    fn errors_have_messages() {
        for (error, message) in [
            (
                AsertError::BlockTimeOutOfRange,
                "the block time is zero or above the supported maximum",
            ),
            (AsertError::ZeroHalfLife, "the difficulty half-life is zero"),
            (AsertError::ZeroMaxTarget, "the easiest target is zero"),
            (AsertError::ZeroAnchorTarget, "the anchor target is zero"),
            (
                AsertError::AnchorTargetAboveMax,
                "the anchor target is above the easiest target",
            ),
            (
                AsertError::HeightBelowAnchor,
                "the height is below the difficulty anchor",
            ),
        ] {
            assert_eq!(error.to_string(), message);
        }
    }
}
