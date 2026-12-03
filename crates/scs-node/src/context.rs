//! What the chain so far fixes about the next block.
//!
//! The difficulty rule and the timestamp rules both read the blocks that came
//! before. [`ChainContext`] is that history, cut down to what the two rules
//! use: the difficulty anchor, the tip's height, and the last eleven
//! timestamps.
//!
//! From it a node reads the target the next block has to meet and checks the
//! next block's height and timestamp. A block that fails a check leaves the
//! context as it was, so its timestamp never reaches the difficulty rule
//! (`docs/specs/consensus-parameters.md`, "Timestamps").
//!
//! The context is for a chain anchored at its genesis block, which is the SCS
//! rule. It does not hash a block and does not compare a hash with the
//! target. Whether a header carries its target or leaves it to be computed is
//! part of the header layout, which is not specified yet.

use core::fmt;

use crate::asert::{Asert, AsertError};
use crate::timestamp::{self, TimestampError, MEDIAN_TIME_PAST_WINDOW};
use crate::uint256::U256;

/// The two values of a block that the difficulty and timestamp rules read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockTime {
    /// Height of the block.
    pub height: u64,
    /// Timestamp of the block, in seconds.
    pub timestamp: u64,
}

/// The chain so far, as the difficulty and timestamp rules see it.
///
/// It is `Clone` but not `Copy`, so that a block is never accepted into a
/// copy by accident.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainContext {
    rule: Asert,
    tip_height: u64,
    /// Timestamps of the last blocks, oldest first, in `recent[..count]`.
    /// Unused slots stay zero so that equal chains compare equal.
    recent: [u64; MEDIAN_TIME_PAST_WINDOW],
    count: usize,
}

impl ChainContext {
    /// A chain whose only block is the genesis block that `rule` is anchored at.
    pub fn genesis(rule: Asert) -> Result<Self, ContextError> {
        let anchor = rule.anchor();
        if anchor.height != 0 {
            return Err(ContextError::AnchorNotGenesis);
        }
        let mut recent = [0; MEDIAN_TIME_PAST_WINDOW];
        recent[0] = anchor.timestamp;
        Ok(Self {
            rule,
            tip_height: 0,
            recent,
            count: 1,
        })
    }

    /// The private testnet at its genesis block.
    ///
    /// `starting_target` is the genesis block's target. See
    /// [`Asert::testnet_genesis`].
    pub fn testnet_genesis(
        genesis_timestamp: u64,
        starting_target: U256,
    ) -> Result<Self, ContextError> {
        Self::genesis(Asert::testnet_genesis(genesis_timestamp, starting_target)?)
    }

    /// The context of a stored chain whose tip is `tip_height`.
    ///
    /// `recent_blocks` are the last eleven blocks, oldest first, ending with
    /// the tip. A chain of fewer than eleven blocks passes all of them,
    /// starting with the genesis block. [`Self::recent_blocks`] gives them in
    /// this form.
    ///
    /// The timestamps are taken as already validated. What is checked, in
    /// this order, is that the rule is anchored at genesis, the count, that
    /// the heights go up by one and end at `tip_height`, and, where the
    /// genesis block is among them, its timestamp. The first check that fails
    /// is the error. The height check is what refuses a window passed newest
    /// first, which is the order a walk back from the tip collects it in.
    pub fn resume(
        rule: Asert,
        tip_height: u64,
        recent_blocks: &[BlockTime],
    ) -> Result<Self, ContextError> {
        let anchor = rule.anchor();
        if anchor.height != 0 {
            return Err(ContextError::AnchorNotGenesis);
        }
        // Heights start at zero, so the chain holds `tip_height + 1` blocks.
        let expected = usize::try_from(tip_height)
            .ok()
            .and_then(|height| height.checked_add(1))
            .map_or(MEDIAN_TIME_PAST_WINDOW, |blocks| {
                blocks.min(MEDIAN_TIME_PAST_WINDOW)
            });
        if recent_blocks.len() != expected {
            return Err(ContextError::TimestampCount {
                expected,
                actual: recent_blocks.len(),
            });
        }
        // `expected` is at most `tip_height + 1`, so this does not wrap.
        let oldest = tip_height - (expected as u64 - 1);
        for (block, height) in recent_blocks.iter().zip(oldest..=tip_height) {
            if block.height != height {
                return Err(ContextError::WindowOutOfOrder {
                    expected: height,
                    actual: block.height,
                });
            }
        }
        let genesis_timestamp = recent_blocks.first().map(|block| block.timestamp);
        if oldest == 0 && genesis_timestamp != Some(anchor.timestamp) {
            return Err(ContextError::GenesisTimestampMismatch);
        }
        let mut recent = [0; MEDIAN_TIME_PAST_WINDOW];
        for (slot, block) in recent.iter_mut().zip(recent_blocks) {
            *slot = block.timestamp;
        }
        Ok(Self {
            rule,
            tip_height,
            recent,
            count: expected,
        })
    }

    /// The difficulty rule and its anchor.
    #[must_use]
    pub const fn rule(&self) -> Asert {
        self.rule
    }

    /// Height of the last block accepted.
    #[must_use]
    pub const fn tip_height(&self) -> u64 {
        self.tip_height
    }

    /// Timestamp of the last block accepted.
    #[must_use]
    pub fn tip_timestamp(&self) -> u64 {
        // `count` is at least one: the genesis block is always there.
        self.recent[self.count - 1]
    }

    /// Timestamps of the last blocks, oldest first: eleven of them, or every
    /// block while the chain is shorter than that.
    #[must_use]
    pub fn recent_timestamps(&self) -> &[u64] {
        &self.recent[..self.count]
    }

    /// The same blocks with their heights, oldest first: what
    /// [`Self::resume`] takes.
    pub fn recent_blocks(&self) -> impl Iterator<Item = BlockTime> + '_ {
        // The window ends at the tip and holds `count` blocks, and `count`
        // is at most `tip_height + 1`, so this does not wrap.
        let oldest = self.tip_height - (self.count as u64 - 1);
        self.recent_timestamps()
            .iter()
            .zip(oldest..=self.tip_height)
            .map(|(&timestamp, height)| BlockTime { height, timestamp })
    }

    /// Median time past for the next block. Its timestamp must be greater.
    #[must_use]
    pub fn median_time_past(&self) -> u64 {
        timestamp::median_time_past(self.recent_timestamps())
            .unwrap_or(self.rule.anchor().timestamp)
    }

    /// The target the next block has to meet.
    ///
    /// It is set by the tip's height and timestamp. The next block's own
    /// timestamp does not enter it.
    #[must_use]
    pub fn required_target(&self) -> U256 {
        // The anchor is at height zero, so the tip is `tip_height` blocks above it.
        self.rule
            .target_after(self.tip_height, self.tip_timestamp())
    }

    /// Check `block` as the next block, on a node whose clock reads `now`.
    ///
    /// The checks, in order:
    ///
    /// 1. the height is the tip's plus one;
    /// 2. the timestamp is greater than the median time past;
    /// 3. the timestamp is at most 7,200 seconds ahead of `now`.
    ///
    /// The first two depend only on the chain. The third depends on the
    /// clock, and [`ContextError::may_pass_later`] is true for it.
    pub fn check_next(&self, block: BlockTime, now: u64) -> Result<(), ContextError> {
        let expected = self
            .tip_height
            .checked_add(1)
            .ok_or(ContextError::HeightOverflow)?;
        if block.height != expected {
            return Err(ContextError::HeightOutOfOrder {
                expected,
                actual: block.height,
            });
        }
        timestamp::check_timestamp(block.timestamp, self.recent_timestamps(), now)?;
        Ok(())
    }

    /// [`Self::check_next`], then make `block` the tip.
    ///
    /// A block that fails leaves the context as it was.
    pub fn accept(&mut self, block: BlockTime, now: u64) -> Result<(), ContextError> {
        self.check_next(block, now)?;
        if self.count == MEDIAN_TIME_PAST_WINDOW {
            self.recent.rotate_left(1);
            self.recent[MEDIAN_TIME_PAST_WINDOW - 1] = block.timestamp;
        } else {
            self.recent[self.count] = block.timestamp;
            self.count += 1;
        }
        self.tip_height = block.height;
        Ok(())
    }
}

/// Why a context could not be built, or a block is not the next block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextError {
    /// The difficulty rule is anchored above height zero.
    AnchorNotGenesis,
    /// The difficulty rule refused its parameters.
    Asert(AsertError),
    /// A stored chain was resumed with the wrong number of timestamps.
    TimestampCount { expected: usize, actual: usize },
    /// A stored chain's genesis timestamp is not the anchor's.
    GenesisTimestampMismatch,
    /// A stored chain's blocks do not go up by one height to the tip.
    WindowOutOfOrder { expected: u64, actual: u64 },
    /// The block is not at the tip's height plus one.
    HeightOutOfOrder { expected: u64, actual: u64 },
    /// The tip is at the largest height there is.
    HeightOverflow,
    /// The block's timestamp breaks a timestamp rule.
    Timestamp(TimestampError),
}

impl ContextError {
    /// Whether a later clock reading could accept the same block.
    ///
    /// False does not make the block invalid. A block at the wrong height,
    /// for one, may still pass once the chain reaches its parent.
    /// [`Self::is_invalid_block`] says whether the block is invalid.
    #[must_use]
    pub const fn may_pass_later(&self) -> bool {
        match self {
            Self::Timestamp(error) => error.may_pass_later(),
            _ => false,
        }
    }

    /// Whether the block breaks a rule of the chain it extends, so that no
    /// later clock reading and no order of arrival can make it valid there.
    ///
    /// Only a timestamp that is not after the median time past does that. A
    /// block at the wrong height is not the next block of this chain, which
    /// says nothing about the block: one whose parent has not been accepted
    /// yet passes once it is. Errors about the context itself are not about
    /// the block either.
    #[must_use]
    pub const fn is_invalid_block(&self) -> bool {
        matches!(
            self,
            Self::Timestamp(TimestampError::NotAfterMedianTimePast { .. })
        )
    }
}

impl From<AsertError> for ContextError {
    fn from(error: AsertError) -> Self {
        Self::Asert(error)
    }
}

impl From<TimestampError> for ContextError {
    fn from(error: TimestampError) -> Self {
        Self::Timestamp(error)
    }
}

impl fmt::Display for ContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AnchorNotGenesis => write!(f, "the difficulty anchor is not the genesis block"),
            Self::Asert(error) => write!(f, "{error}"),
            Self::TimestampCount { expected, actual } => write!(
                f,
                "expected the last {expected} block timestamps, got {actual}"
            ),
            Self::GenesisTimestampMismatch => write!(
                f,
                "the stored genesis timestamp is not the difficulty anchor's"
            ),
            Self::WindowOutOfOrder { expected, actual } => write!(
                f,
                "the stored blocks are out of height order: expected height {expected}, got {actual}"
            ),
            Self::HeightOutOfOrder { expected, actual } => {
                write!(f, "expected the block at height {expected}, got {actual}")
            }
            Self::HeightOverflow => write!(f, "the chain is at the largest height there is"),
            Self::Timestamp(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for ContextError {
    /// `Asert` and `Timestamp` show the wrapped error's own message, so they
    /// pass on that error's source rather than the error itself. A report
    /// that prints the chain of causes then does not print one message twice.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Asert(error) => std::error::Error::source(error),
            Self::Timestamp(error) => std::error::Error::source(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BlockTime, ChainContext, ContextError};
    use crate::asert::{Anchor, Asert, AsertError, AsertParams};
    use crate::timestamp::{TimestampError, MEDIAN_TIME_PAST_WINDOW};
    use crate::uint256::U256;

    const GENESIS_TIME: u64 = 1_800_000_000;
    const BLOCK_TIME: u64 = 120;
    /// A clock far enough ahead that the future-time limit never binds.
    const LATE_CLOCK: u64 = GENESIS_TIME + 1_000_000_000;

    fn start() -> U256 {
        U256::ONE.checked_shl(230).expect("below 2^256")
    }

    fn rule() -> Asert {
        Asert::testnet_genesis(GENESIS_TIME, start()).expect("rule")
    }

    fn at_genesis() -> ChainContext {
        ChainContext::testnet_genesis(GENESIS_TIME, start()).expect("context")
    }

    fn block(height: u64, timestamp: u64) -> BlockTime {
        BlockTime { height, timestamp }
    }

    /// The blocks a context keeps, in the form `resume` takes.
    fn window(context: &ChainContext) -> Vec<BlockTime> {
        context.recent_blocks().collect()
    }

    /// A chain of `blocks` blocks after genesis, each exactly on schedule.
    fn on_schedule(blocks: u64) -> ChainContext {
        let mut context = at_genesis();
        for height in 1..=blocks {
            context
                .accept(
                    block(height, GENESIS_TIME + BLOCK_TIME * height),
                    LATE_CLOCK,
                )
                .expect("on-schedule block");
        }
        context
    }

    #[test]
    fn a_new_chain_holds_the_genesis_block_only() {
        let context = at_genesis();
        assert_eq!(context.tip_height(), 0);
        assert_eq!(context.tip_timestamp(), GENESIS_TIME);
        assert_eq!(context.recent_timestamps(), &[GENESIS_TIME]);
        assert_eq!(context.median_time_past(), GENESIS_TIME);
        assert_eq!(context.rule(), rule());
        assert_eq!(ChainContext::genesis(rule()), Ok(context.clone()));
        // The block after the anchor has the anchor's target.
        assert_eq!(context.required_target(), start());
    }

    #[test]
    fn the_trivial_testnet_target_is_a_valid_start() {
        let context = ChainContext::testnet_genesis(GENESIS_TIME, U256::MAX).expect("context");
        assert_eq!(context.required_target(), U256::MAX);
    }

    #[test]
    fn a_rule_that_cannot_be_built_is_reported() {
        assert_eq!(
            ChainContext::testnet_genesis(GENESIS_TIME, U256::ZERO),
            Err(ContextError::Asert(AsertError::ZeroAnchorTarget))
        );
    }

    #[test]
    fn the_anchor_must_be_the_genesis_block() {
        let anchor = Anchor {
            height: 7,
            timestamp: GENESIS_TIME,
            target: start(),
        };
        let above = Asert::new(AsertParams::testnet(), anchor).expect("rule");
        assert_eq!(
            ChainContext::genesis(above),
            Err(ContextError::AnchorNotGenesis)
        );
        assert_eq!(
            ChainContext::resume(above, 7, &window(&on_schedule(7))),
            Err(ContextError::AnchorNotGenesis)
        );
        // The anchor is checked first, before the missing blocks.
        assert_eq!(
            ChainContext::resume(above, 7, &[]),
            Err(ContextError::AnchorNotGenesis)
        );
    }

    #[test]
    fn blocks_must_arrive_in_height_order() {
        let mut context = at_genesis();
        let before = context.clone();
        for height in [0u64, 2, 3, u64::MAX] {
            assert_eq!(
                context.accept(block(height, GENESIS_TIME + 120), LATE_CLOCK),
                Err(ContextError::HeightOutOfOrder {
                    expected: 1,
                    actual: height,
                })
            );
        }
        assert_eq!(context, before);
        context
            .accept(block(1, GENESIS_TIME + 120), LATE_CLOCK)
            .expect("block 1");
        assert_eq!(context.tip_height(), 1);
        assert_eq!(context.tip_timestamp(), GENESIS_TIME + 120);
    }

    #[test]
    fn a_timestamp_at_the_median_is_refused_and_changes_nothing() {
        let mut context = on_schedule(20);
        let before = context.clone();
        let median = context.median_time_past();
        // The window is blocks 10..=20, so the median is block 15's timestamp.
        assert_eq!(median, GENESIS_TIME + BLOCK_TIME * 15);
        let stale = context
            .accept(block(21, median), LATE_CLOCK)
            .expect_err("at the median");
        assert_eq!(
            stale,
            ContextError::Timestamp(TimestampError::NotAfterMedianTimePast {
                timestamp: median,
                median_time_past: median,
            })
        );
        assert!(!stale.may_pass_later());
        assert!(stale.is_invalid_block());
        assert_eq!(context, before);
        assert_eq!(context.required_target(), before.required_target());
        // One second later is enough, even though it is before the tip's time.
        context
            .accept(block(21, median + 1), LATE_CLOCK)
            .expect("after the median");
        assert!(context.tip_timestamp() < before.tip_timestamp());
    }

    #[test]
    fn the_median_rule_binds_from_the_first_block() {
        // While the chain is shorter than eleven blocks, the median is taken
        // over the blocks there are. Empty slots never count.
        let mut context = at_genesis();
        assert_eq!(
            context.accept(block(1, GENESIS_TIME), LATE_CLOCK),
            Err(ContextError::Timestamp(
                TimestampError::NotAfterMedianTimePast {
                    timestamp: GENESIS_TIME,
                    median_time_past: GENESIS_TIME,
                }
            ))
        );
        context
            .accept(block(1, GENESIS_TIME + 100), LATE_CLOCK)
            .expect("block 1");
        // Two timestamps: the later of the two middle values.
        assert_eq!(context.median_time_past(), GENESIS_TIME + 100);
        assert!(context
            .accept(block(2, GENESIS_TIME + 100), LATE_CLOCK)
            .is_err());
        context
            .accept(block(2, GENESIS_TIME + 300), LATE_CLOCK)
            .expect("block 2");
        // Three timestamps: the middle one, which is below the tip's.
        assert_eq!(context.median_time_past(), GENESIS_TIME + 100);
        assert!(context
            .accept(block(3, GENESIS_TIME + 100), LATE_CLOCK)
            .is_err());
        context
            .accept(block(3, GENESIS_TIME + 101), LATE_CLOCK)
            .expect("block 3, earlier than the tip");
        assert_eq!(context.tip_timestamp(), GENESIS_TIME + 101);
    }

    #[test]
    fn a_wrong_height_is_reported_before_the_timestamp() {
        // This block is at the wrong height and too far ahead of the clock.
        // The height is checked first, so the error does not invite a retry.
        let context = at_genesis();
        let error = context
            .check_next(block(5, GENESIS_TIME + 10_000), GENESIS_TIME)
            .expect_err("wrong height");
        assert_eq!(
            error,
            ContextError::HeightOutOfOrder {
                expected: 1,
                actual: 5,
            }
        );
        assert!(!error.may_pass_later());
        assert!(!error.is_invalid_block());
        // The same timestamp at the right height is only too early to accept.
        let early = context
            .check_next(block(1, GENESIS_TIME + 10_000), GENESIS_TIME)
            .expect_err("too far ahead");
        assert!(early.may_pass_later());
        assert!(!early.is_invalid_block());
    }

    #[test]
    fn a_block_whose_parent_is_missing_is_not_invalid() {
        // No clock reading lets block 7 in before block 6, but it is not
        // invalid: once its parent is accepted, it passes.
        let mut context = on_schedule(5);
        let child = block(7, GENESIS_TIME + BLOCK_TIME * 7);
        let error = context
            .check_next(child, LATE_CLOCK)
            .expect_err("parent missing");
        assert_eq!(
            error,
            ContextError::HeightOutOfOrder {
                expected: 6,
                actual: 7,
            }
        );
        assert!(!error.may_pass_later());
        assert!(!error.is_invalid_block());
        context
            .accept(block(6, GENESIS_TIME + BLOCK_TIME * 6), LATE_CLOCK)
            .expect("the parent");
        context
            .accept(child, LATE_CLOCK)
            .expect("the same block, after its parent");
    }

    #[test]
    fn a_timestamp_too_far_ahead_can_pass_later() {
        let mut context = on_schedule(3);
        let before = context.clone();
        let now = context.tip_timestamp();
        let ahead = block(4, now + 7_201);
        let early = context.accept(ahead, now).expect_err("too far ahead");
        assert_eq!(
            early,
            ContextError::Timestamp(TimestampError::TooFarAhead {
                timestamp: now + 7_201,
                latest: now + 7_200,
            })
        );
        assert!(early.may_pass_later());
        assert!(!early.is_invalid_block());
        assert_eq!(context, before);
        assert_eq!(context.check_next(ahead, now + 1), Ok(()));
        context.accept(ahead, now + 1).expect("one second later");
        assert_eq!(context.tip_height(), 4);
    }

    #[test]
    fn the_window_keeps_the_last_eleven_timestamps() {
        let mut context = at_genesis();
        for height in 1..=30u64 {
            let timestamp = GENESIS_TIME + BLOCK_TIME * height;
            context
                .accept(block(height, timestamp), LATE_CLOCK)
                .expect("block");
            let kept = context.recent_timestamps();
            let blocks = usize::try_from(height).expect("small") + 1;
            assert_eq!(kept.len(), blocks.min(MEDIAN_TIME_PAST_WINDOW));
            assert_eq!(kept.last(), Some(&timestamp));
            let oldest = (height + 1).saturating_sub(MEDIAN_TIME_PAST_WINDOW as u64);
            assert_eq!(kept.first(), Some(&(GENESIS_TIME + BLOCK_TIME * oldest)));
            assert_eq!(context.tip_timestamp(), timestamp);
        }
    }

    #[test]
    fn steady_blocks_keep_the_starting_target() {
        let mut context = at_genesis();
        for height in 1..=5_000u64 {
            assert_eq!(context.required_target(), start());
            context
                .accept(
                    block(height, GENESIS_TIME + BLOCK_TIME * height),
                    LATE_CLOCK,
                )
                .expect("block");
        }
        assert_eq!(context.required_target(), start());
    }

    #[test]
    fn the_target_follows_the_tip_and_matches_the_rule() {
        let mut context = at_genesis();
        let mut timestamp = GENESIS_TIME;
        for height in 1..=3_000u64 {
            // Blocks come every 60 seconds for a while, then every 240.
            timestamp += if height <= 1_500 { 60 } else { 240 };
            context
                .accept(block(height, timestamp), LATE_CLOCK)
                .expect("block");
            assert_eq!(
                Ok(context.required_target()),
                rule().next_target(height, timestamp)
            );
            if height == 1_440 {
                // 1,440 blocks in half their time: 86,400 seconds ahead.
                assert_eq!(rule().drift_seconds(height, timestamp), Ok(-86_400));
                assert!(context.required_target() < start());
            }
        }
        // 1,500 blocks 60 seconds early, then 1,500 blocks 120 seconds late.
        assert_eq!(rule().drift_seconds(3_000, timestamp), Ok(90_000));
        assert!(context.required_target() > start());
    }

    #[test]
    fn a_late_first_block_starts_the_chain_behind_schedule() {
        // The schedule runs from the genesis timestamp, whenever mining
        // starts. Block 1 here is one half-life late.
        let mut context = at_genesis();
        let late = GENESIS_TIME + BLOCK_TIME + 172_800;
        assert_eq!(context.required_target(), start());
        context.accept(block(1, late), LATE_CLOCK).expect("block 1");
        assert_eq!(
            context.required_target(),
            start().checked_shl(1).expect("fits")
        );

        // From the easiest target there is nowhere easier to go.
        let mut trivial = ChainContext::testnet_genesis(GENESIS_TIME, U256::MAX).expect("context");
        trivial.accept(block(1, late), LATE_CLOCK).expect("block 1");
        assert_eq!(trivial.required_target(), U256::MAX);

        // The exponent division truncates, so one or two seconds late change
        // nothing. From three seconds on, block 2's target is easier.
        for (lateness, easier) in [(1, false), (2, false), (3, true)] {
            let mut context = at_genesis();
            let timestamp = GENESIS_TIME + BLOCK_TIME + lateness;
            context
                .accept(block(1, timestamp), LATE_CLOCK)
                .expect("block 1");
            assert_eq!(context.required_target() > start(), easier, "{lateness}");
            assert!(context.required_target() >= start());
        }
    }

    #[test]
    fn a_rejected_timestamp_does_not_move_the_target() {
        let mut context = on_schedule(50);
        let target = context.required_target();
        let now = context.tip_timestamp();
        // Far in the future: it would raise the target if it were let in.
        assert!(context.accept(block(51, now + 1_000_000), now).is_err());
        // At the median: it would lower the target.
        let median = context.median_time_past();
        assert!(context.accept(block(51, median), now).is_err());
        assert_eq!(context.required_target(), target);
        assert_eq!(context.tip_height(), 50);
    }

    #[test]
    fn resume_matches_a_walk_from_genesis() {
        for blocks in [0u64, 1, 5, 9, 10, 11, 12, 40] {
            let walked = on_schedule(blocks);
            let window = window(&walked);
            assert_eq!(window.len(), walked.recent_timestamps().len());
            assert_eq!(window.last(), Some(&block(blocks, walked.tip_timestamp())));
            let resumed = ChainContext::resume(rule(), blocks, &window).expect("resume");
            assert_eq!(resumed, walked, "{blocks} blocks");
            assert_eq!(resumed.required_target(), walked.required_target());
            assert_eq!(resumed.median_time_past(), walked.median_time_past());
        }
    }

    #[test]
    fn resume_checks_the_block_count() {
        let eleven = window(&on_schedule(40));
        assert_eq!(
            ChainContext::resume(rule(), 40, &eleven[1..]),
            Err(ContextError::TimestampCount {
                expected: 11,
                actual: 10,
            })
        );
        assert_eq!(
            ChainContext::resume(rule(), 40, &[]),
            Err(ContextError::TimestampCount {
                expected: 11,
                actual: 0,
            })
        );
        // A chain of four blocks has four timestamps, not eleven.
        assert_eq!(
            ChainContext::resume(rule(), 3, &eleven),
            Err(ContextError::TimestampCount {
                expected: 4,
                actual: 11,
            })
        );
    }

    #[test]
    fn resume_refuses_blocks_out_of_height_order() {
        let walked = on_schedule(40);
        let blocks = window(&walked);
        // Newest first, the order a walk back from the tip collects them in.
        // Every median would still come out right, since the median sorts,
        // but the tip and the window's next shift would be wrong.
        let mut newest_first = blocks.clone();
        newest_first.reverse();
        assert_eq!(
            ChainContext::resume(rule(), 40, &newest_first),
            Err(ContextError::WindowOutOfOrder {
                expected: 30,
                actual: 40,
            })
        );
        // A window that ends below the tip it is given.
        assert_eq!(
            ChainContext::resume(rule(), 41, &blocks),
            Err(ContextError::WindowOutOfOrder {
                expected: 31,
                actual: 30,
            })
        );
        // A gap in the middle.
        let mut gap = blocks.clone();
        gap[5].height += 1;
        assert_eq!(
            ChainContext::resume(rule(), 40, &gap),
            Err(ContextError::WindowOutOfOrder {
                expected: 35,
                actual: 36,
            })
        );
        // On a short chain the heights are checked before the genesis block.
        let mut short = window(&on_schedule(5));
        short.reverse();
        assert_eq!(
            ChainContext::resume(rule(), 5, &short),
            Err(ContextError::WindowOutOfOrder {
                expected: 0,
                actual: 5,
            })
        );
        assert_eq!(ChainContext::resume(rule(), 40, &blocks), Ok(walked));
    }

    #[test]
    fn resume_checks_the_genesis_timestamp_while_it_is_in_the_window() {
        let mut blocks = window(&on_schedule(10));
        assert_eq!(blocks.len(), 11);
        blocks[0].timestamp += 1;
        assert_eq!(
            ChainContext::resume(rule(), 10, &blocks),
            Err(ContextError::GenesisTimestampMismatch)
        );
        // At height 11 the genesis block has left the window.
        let later: Vec<BlockTime> = blocks
            .iter()
            .map(|stored| block(stored.height + 1, stored.timestamp))
            .collect();
        assert!(ChainContext::resume(rule(), 11, &later).is_ok());
    }

    #[test]
    fn the_last_height_has_no_successor() {
        let blocks: Vec<BlockTime> = (u64::MAX - 10..=u64::MAX)
            .map(|height| block(height, GENESIS_TIME))
            .collect();
        assert_eq!(blocks.len(), MEDIAN_TIME_PAST_WINDOW);
        let mut context = ChainContext::resume(rule(), u64::MAX, &blocks).expect("resume");
        assert_eq!(window(&context), blocks);
        // So far ahead of schedule that the target is at its floor.
        assert_eq!(context.required_target(), U256::ONE);
        assert_eq!(
            context.accept(block(0, GENESIS_TIME + 1), LATE_CLOCK),
            Err(ContextError::HeightOverflow)
        );
    }

    #[test]
    fn errors_have_messages_and_no_repeated_source() {
        use std::error::Error as _;
        // A wrapped error shows the inner error's message, so it does not
        // also give the inner error as its source.
        let too_far = TimestampError::TooFarAhead {
            timestamp: 2,
            latest: 1,
        };
        let wrapped = [
            (
                ContextError::from(AsertError::ZeroAnchorTarget),
                AsertError::ZeroAnchorTarget.to_string(),
            ),
            (ContextError::from(too_far), too_far.to_string()),
        ];
        for (error, message) in wrapped {
            assert!(error.source().is_none());
            assert_eq!(error.to_string(), message);
            assert!(!error.is_invalid_block());
        }
        let plain = [
            (
                ContextError::AnchorNotGenesis,
                "the difficulty anchor is not the genesis block",
            ),
            (
                ContextError::TimestampCount {
                    expected: 11,
                    actual: 0,
                },
                "expected the last 11 block timestamps, got 0",
            ),
            (
                ContextError::GenesisTimestampMismatch,
                "the stored genesis timestamp is not the difficulty anchor's",
            ),
            (
                ContextError::WindowOutOfOrder {
                    expected: 30,
                    actual: 40,
                },
                "the stored blocks are out of height order: expected height 30, got 40",
            ),
            (
                ContextError::HeightOutOfOrder {
                    expected: 1,
                    actual: 2,
                },
                "expected the block at height 1, got 2",
            ),
            (
                ContextError::HeightOverflow,
                "the chain is at the largest height there is",
            ),
        ];
        for (error, message) in plain {
            assert!(error.source().is_none());
            assert_eq!(error.to_string(), message);
            assert!(!error.may_pass_later());
            assert!(!error.is_invalid_block());
        }
    }
}
