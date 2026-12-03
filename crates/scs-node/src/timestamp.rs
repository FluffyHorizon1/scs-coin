//! Block timestamp rules.
//!
//! The difficulty rule reads block timestamps, so the bounds on a timestamp
//! are part of that rule (`docs/specs/consensus-parameters.md`). There are
//! two:
//!
//! - **Median time past.** A block's timestamp is strictly greater than the
//!   median of the 11 timestamps before it.
//! - **Future-time limit.** A block's timestamp is at most 7,200 seconds
//!   ahead of the validating node's clock.
//!
//! The first rule depends only on the chain, so a block that breaks it stays
//! invalid. The second depends on the local clock, so the same block can pass
//! later. The two checks are separate functions for that reason.
//!
//! Timestamps are whole seconds in a `u64`. This module does not read a
//! clock. The caller passes the current time in.

use core::fmt;

use scs_emission::network;

/// Number of earlier timestamps in the median-time-past sample.
pub const MEDIAN_TIME_PAST_WINDOW: usize = network::MEDIAN_TIME_PAST_BLOCKS as usize;

/// Median time past of a chain whose block timestamps, oldest first, are
/// `previous_timestamps`.
///
/// The sample is the last [`MEDIAN_TIME_PAST_WINDOW`] entries. Close to
/// genesis there are fewer, and the sample is every block there is. The
/// median is the element at index `len / 2` of the sorted sample: the
/// middle one for an odd count, the later of the two middle ones for an
/// even count. That is the definition Bitcoin uses.
///
/// Returns `None` for an empty slice. The genesis block has no earlier
/// block and no median time past.
#[must_use]
pub fn median_time_past(previous_timestamps: &[u64]) -> Option<u64> {
    let start = previous_timestamps
        .len()
        .saturating_sub(MEDIAN_TIME_PAST_WINDOW);
    let mut sample = [0u64; MEDIAN_TIME_PAST_WINDOW];
    let count = previous_timestamps.len() - start;
    sample[..count].copy_from_slice(&previous_timestamps[start..]);
    let sample = &mut sample[..count];
    sample.sort_unstable();
    sample.get(count / 2).copied()
}

/// Check that `timestamp` is strictly greater than the median time past.
///
/// `previous_timestamps` are the timestamps of the blocks before this one,
/// oldest first. An empty slice passes: the genesis block has no median.
pub fn check_after_median_time_past(
    timestamp: u64,
    previous_timestamps: &[u64],
) -> Result<(), TimestampError> {
    match median_time_past(previous_timestamps) {
        Some(median) if timestamp <= median => Err(TimestampError::NotAfterMedianTimePast {
            timestamp,
            median_time_past: median,
        }),
        _ => Ok(()),
    }
}

/// The latest timestamp a node whose clock reads `now` accepts.
///
/// `now + 7200`, or `u64::MAX` if that sum does not fit.
#[must_use]
pub const fn latest_acceptable(now: u64) -> u64 {
    now.saturating_add(network::FUTURE_TIME_LIMIT_SECONDS)
}

/// Check that `timestamp` is at most 7,200 seconds ahead of `now`.
pub fn check_not_too_far_ahead(timestamp: u64, now: u64) -> Result<(), TimestampError> {
    let latest = latest_acceptable(now);
    if timestamp > latest {
        return Err(TimestampError::TooFarAhead { timestamp, latest });
    }
    Ok(())
}

/// Both timestamp rules. The median rule is checked first.
pub fn check_timestamp(
    timestamp: u64,
    previous_timestamps: &[u64],
    now: u64,
) -> Result<(), TimestampError> {
    check_after_median_time_past(timestamp, previous_timestamps)?;
    check_not_too_far_ahead(timestamp, now)
}

/// A timestamp that breaks one of the two rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimestampError {
    /// The timestamp is not greater than the median time past. The block is
    /// invalid on this chain whatever the clock says.
    NotAfterMedianTimePast {
        timestamp: u64,
        median_time_past: u64,
    },
    /// The timestamp is more than the future-time limit ahead of the clock
    /// that was passed in. A later clock may accept the same block.
    TooFarAhead { timestamp: u64, latest: u64 },
}

impl TimestampError {
    /// Whether a later clock reading could accept the same timestamp.
    #[must_use]
    pub const fn may_pass_later(&self) -> bool {
        matches!(self, Self::TooFarAhead { .. })
    }
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAfterMedianTimePast {
                timestamp,
                median_time_past,
            } => write!(
                f,
                "timestamp {timestamp} is not after the median time past {median_time_past}"
            ),
            Self::TooFarAhead { timestamp, latest } => write!(
                f,
                "timestamp {timestamp} is ahead of the latest acceptable time {latest}"
            ),
        }
    }
}

impl std::error::Error for TimestampError {}

const _: () = assert!(MEDIAN_TIME_PAST_WINDOW == 11);
const _: () = assert!(network::FUTURE_TIME_LIMIT_SECONDS == 7_200);

#[cfg(test)]
mod tests {
    use super::{
        check_after_median_time_past, check_not_too_far_ahead, check_timestamp, latest_acceptable,
        median_time_past, TimestampError, MEDIAN_TIME_PAST_WINDOW,
    };

    #[test]
    fn no_previous_block_has_no_median() {
        assert_eq!(median_time_past(&[]), None);
        assert_eq!(check_after_median_time_past(0, &[]), Ok(()));
    }

    #[test]
    fn short_chains_use_every_timestamp() {
        assert_eq!(median_time_past(&[100]), Some(100));
        // Even count: the later of the two middle values.
        assert_eq!(median_time_past(&[100, 220]), Some(220));
        assert_eq!(median_time_past(&[100, 220, 340]), Some(220));
        assert_eq!(median_time_past(&[100, 220, 340, 460]), Some(340));
        let ten: Vec<u64> = (1..=10).map(|block| block * 120).collect();
        assert_eq!(median_time_past(&ten), Some(6 * 120));
    }

    #[test]
    fn the_sample_is_the_last_eleven_blocks() {
        let eleven: Vec<u64> = (1..=11).map(|block| block * 120).collect();
        assert_eq!(eleven.len(), MEDIAN_TIME_PAST_WINDOW);
        assert_eq!(median_time_past(&eleven), Some(6 * 120));
        // A twelfth block pushes the first one out of the sample.
        let twelve: Vec<u64> = (1..=12).map(|block| block * 120).collect();
        assert_eq!(median_time_past(&twelve), Some(7 * 120));
        // Old timestamps outside the window do not matter, however large.
        let mut long = vec![u64::MAX; 50];
        long.extend_from_slice(&eleven);
        assert_eq!(median_time_past(&long), Some(6 * 120));
    }

    #[test]
    fn the_median_ignores_the_order_blocks_arrived_in() {
        // Timestamps need not rise from block to block.
        let shuffled = [700, 100, 900, 300, 1_100, 500, 200, 1_000, 400, 800, 600];
        assert_eq!(median_time_past(&shuffled), Some(600));
        let repeated = [5, 5, 5, 5, 5, 5, 9, 9, 9, 9, 9];
        assert_eq!(median_time_past(&repeated), Some(5));
        let repeated = [5, 5, 5, 5, 5, 9, 9, 9, 9, 9, 9];
        assert_eq!(median_time_past(&repeated), Some(9));
    }

    #[test]
    fn a_timestamp_must_be_strictly_after_the_median() {
        let previous = [100, 200, 300];
        assert_eq!(
            check_after_median_time_past(199, &previous),
            Err(TimestampError::NotAfterMedianTimePast {
                timestamp: 199,
                median_time_past: 200,
            })
        );
        assert_eq!(
            check_after_median_time_past(200, &previous),
            Err(TimestampError::NotAfterMedianTimePast {
                timestamp: 200,
                median_time_past: 200,
            })
        );
        assert_eq!(check_after_median_time_past(201, &previous), Ok(()));
        // Earlier than the parent is allowed. Only the median binds.
        assert_eq!(check_after_median_time_past(250, &previous), Ok(()));
    }

    #[test]
    fn the_future_limit_is_two_hours_inclusive() {
        let now = 1_800_000_000;
        assert_eq!(latest_acceptable(now), now + 7_200);
        assert_eq!(check_not_too_far_ahead(now + 7_200, now), Ok(()));
        assert_eq!(
            check_not_too_far_ahead(now + 7_201, now),
            Err(TimestampError::TooFarAhead {
                timestamp: now + 7_201,
                latest: now + 7_200,
            })
        );
        assert_eq!(check_not_too_far_ahead(0, now), Ok(()));
        // The sum saturates instead of wrapping.
        assert_eq!(latest_acceptable(u64::MAX - 10), u64::MAX);
        assert_eq!(check_not_too_far_ahead(u64::MAX, u64::MAX - 10), Ok(()));
    }

    #[test]
    fn the_combined_check_reports_the_median_rule_first() {
        let previous = [1_000, 2_000, 3_000];
        let now = 2_500;
        assert_eq!(check_timestamp(2_001, &previous, now), Ok(()));
        let stale = check_timestamp(2_000, &previous, now).expect_err("median");
        assert!(!stale.may_pass_later());
        let early = check_timestamp(now + 7_201, &previous, now).expect_err("future");
        assert!(early.may_pass_later());
        assert_eq!(check_timestamp(now + 7_201, &previous, now + 1), Ok(()));
        // A clock far behind the chain can break both rules at once. The
        // median rule is the one reported.
        let previous = [10_000, 20_000, 30_000];
        assert!(check_not_too_far_ahead(20_000, 0).is_err());
        assert_eq!(
            check_timestamp(20_000, &previous, 0),
            Err(TimestampError::NotAfterMedianTimePast {
                timestamp: 20_000,
                median_time_past: 20_000,
            })
        );
        assert!(!stale.to_string().is_empty());
        assert!(!early.to_string().is_empty());
    }

    #[test]
    fn errors_say_which_rule_and_which_times() {
        assert_eq!(
            TimestampError::NotAfterMedianTimePast {
                timestamp: 5,
                median_time_past: 7,
            }
            .to_string(),
            "timestamp 5 is not after the median time past 7"
        );
        assert_eq!(
            TimestampError::TooFarAhead {
                timestamp: 9,
                latest: 8,
            }
            .to_string(),
            "timestamp 9 is ahead of the latest acceptable time 8"
        );
    }
}
