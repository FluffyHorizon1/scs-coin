//! Property tests for the ASERT difficulty rule (QA, test-only).
//!
//! Lightweight invariants over random anchors, heights and timestamps,
//! including the extremes of `u64` and `i128`. The pinned aserti3-2d and
//! reference vectors stay the source of truth for exact values.

use proptest::prelude::*;
use scs_node::{Anchor, Asert, AsertError, AsertParams, U256};

/// A non-zero 256-bit target, biased towards the clamps.
fn target() -> impl Strategy<Value = U256> {
    prop_oneof![
        3 => any::<[u8; 32]>().prop_map(U256::from_be_bytes),
        1 => (0u32..256).prop_map(|s| U256::ONE.checked_shl(s).unwrap()),
        1 => Just(U256::MAX),
        1 => Just(U256::ONE),
    ]
    .prop_filter("a target is non-zero", |t| !t.is_zero())
}

fn timestamp() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => 1_700_000_000u64..1_900_000_000,
        1 => any::<u64>(),
        1 => Just(0u64),
        1 => Just(u64::MAX),
    ]
}

fn drift() -> impl Strategy<Value = i128> {
    prop_oneof![
        3 => -100_000_000i128..100_000_000,
        1 => any::<i128>(),
        1 => Just(i128::MIN),
        1 => Just(i128::MAX),
    ]
}

fn rule(anchor_height: u64, anchor_time: u64, anchor_target: U256) -> Asert {
    Asert::new(
        AsertParams::testnet(),
        Anchor {
            height: anchor_height,
            timestamp: anchor_time,
            target: anchor_target,
        },
    )
    .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Every target is in 1..=max_target, for every height at or above the
    /// anchor and every timestamp, with no panic or overflow.
    #[test]
    fn next_target_is_always_in_range(
        anchor_height in any::<u64>(),
        anchor_time in timestamp(),
        anchor_target in target(),
        above in any::<u64>(),
        ts in timestamp(),
    ) {
        let asert = rule(anchor_height, anchor_time, anchor_target);
        let height = anchor_height.saturating_add(above);
        let t = asert.next_target(height, ts).unwrap();
        prop_assert!(!t.is_zero());
        prop_assert!(t <= asert.params().max_target());
    }

    /// A later timestamp never makes the next block harder, and more blocks
    /// at the same timestamp never make it easier.
    #[test]
    fn next_target_is_monotonic(
        anchor_time in 1_700_000_000u64..1_800_000_000,
        anchor_target in target(),
        h1 in 0u64..2_000_000,
        dh in 0u64..2_000_000,
        t1 in timestamp(),
        dt in 0u64..1_000_000_000,
    ) {
        let asert = rule(0, anchor_time, anchor_target);
        let t2 = t1.saturating_add(dt);
        prop_assert!(asert.next_target(h1, t1).unwrap() <= asert.next_target(h1, t2).unwrap());
        let h2 = h1 + dh;
        prop_assert!(asert.next_target(h2, t1).unwrap() <= asert.next_target(h1, t1).unwrap());
    }

    /// On schedule the target is the anchor target; one half-life behind
    /// doubles it (clamped), one half-life ahead halves it (floor, never 0).
    #[test]
    fn scale_is_exact_at_whole_half_lives(anchor_target in target()) {
        let p = AsertParams::testnet();
        let hl = i128::from(p.half_life_seconds());
        prop_assert_eq!(p.scale(anchor_target, 0).unwrap(), anchor_target);
        let doubled = anchor_target.checked_shl(1).unwrap_or(p.max_target());
        prop_assert_eq!(p.scale(anchor_target, hl).unwrap(), doubled);
        let halved = p.scale(anchor_target, -hl).unwrap();
        if anchor_target == U256::ONE {
            prop_assert_eq!(halved, U256::ONE);
        } else {
            prop_assert_eq!(halved.checked_shl(1).unwrap_or(p.max_target()) <= anchor_target, true);
            prop_assert!(halved < anchor_target);
        }
    }

    /// `scale` is total over i128 drift, monotonic in drift, and clamps at the
    /// extremes.
    #[test]
    fn scale_is_total_monotonic_and_clamped(anchor_target in target(), d1 in drift(), d2 in drift()) {
        let p = AsertParams::testnet();
        let (lo, hi) = if d1 <= d2 { (d1, d2) } else { (d2, d1) };
        let a = p.scale(anchor_target, lo).unwrap();
        let b = p.scale(anchor_target, hi).unwrap();
        prop_assert!(!a.is_zero() && a <= b && b <= p.max_target());
        prop_assert_eq!(p.scale(anchor_target, i128::MAX).unwrap(), p.max_target());
        prop_assert_eq!(p.scale(anchor_target, i128::MIN).unwrap(), U256::ONE);
    }

    /// A query below the anchor height is an error, not a wrap-around.
    #[test]
    fn heights_below_the_anchor_are_refused(anchor_height in 1u64.., below in 1u64.., ts in timestamp(), anchor_target in target()) {
        let asert = rule(anchor_height, 1_750_000_000, anchor_target);
        let height = anchor_height.saturating_sub(below);
        prop_assert_eq!(asert.next_target(height, ts), Err(AsertError::HeightBelowAnchor));
        prop_assert_eq!(asert.drift_seconds(height, ts), Err(AsertError::HeightBelowAnchor));
    }

    /// Parameter and anchor validation: zero values and an anchor target
    /// above the easiest target are refused.
    #[test]
    fn parameters_are_validated(max in target(), bt in 1u64..=u64::from(u32::MAX), hl in 1u64..) {
        prop_assert_eq!(AsertParams::new(0, hl, max), Err(AsertError::BlockTimeOutOfRange));
        prop_assert_eq!(AsertParams::new(u64::from(u32::MAX) + 1, hl, max), Err(AsertError::BlockTimeOutOfRange));
        prop_assert_eq!(AsertParams::new(bt, 0, max), Err(AsertError::ZeroHalfLife));
        prop_assert_eq!(AsertParams::new(bt, hl, U256::ZERO), Err(AsertError::ZeroMaxTarget));
        let p = AsertParams::new(bt, hl, max).unwrap();
        prop_assert_eq!(p.scale(U256::ZERO, 0), Err(AsertError::ZeroAnchorTarget));
        if let Some(above) = max.checked_shl(1) {
            if above > max {
                prop_assert_eq!(p.scale(above, 0), Err(AsertError::AnchorTargetAboveMax));
                prop_assert_eq!(
                    Asert::new(p, Anchor { height: 0, timestamp: 0, target: above }),
                    Err(AsertError::AnchorTargetAboveMax)
                );
            }
        }
    }
}
