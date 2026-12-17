//! Emission schedule: no panics, and the schedule invariants hold for any input.
//!
//! `Schedule::ratio_millis_percent` is deliberately not fuzzed here. It has a
//! known unchecked addition (see the ignored test in
//! `crates/scs-emission/tests/properties.rs`) and would stop every run
//! on a bug that is already reported.
#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use scs_emission::atomic::{format_coins, format_coins_rounded, Atomic};
use scs_emission::params::{years_hundredths, TAIL_EMISSION_ATOMIC};
use scs_emission::schedule::{EmissionError, Schedule};

#[derive(Debug, Arbitrary)]
struct Input {
    height: u64,
    blocks: u64,
    fees: u128,
    coinbase: u128,
    target: u128,
    places: u32,
}

fuzz_target!(|input: Input| {
    let schedule = Schedule::proposed();
    let height = input.height;

    // Subsidy: always defined, never below the tail after genesis.
    let subsidy = schedule.subsidy(height).expect("subsidy is total").get();
    if height == 0 {
        assert_eq!(subsidy, 0);
    } else {
        assert!(subsidy >= TAIL_EMISSION_ATOMIC);
        if let Some(next) = height.checked_add(1) {
            assert!(schedule.subsidy(next).unwrap().get() <= subsidy);
        }
    }

    // Cumulative supply: Ok or Overflow, monotonic, steps by the subsidy.
    match schedule.cumulative_issued(height) {
        Ok(now) => {
            if let Some(next) = height.checked_add(1) {
                match schedule.cumulative_issued(next) {
                    Ok(after) => {
                        let step = schedule.scheduled_issuance(next).unwrap().get();
                        assert_eq!(after.get() - now.get(), step);
                    }
                    Err(EmissionError::Overflow) => {}
                    Err(other) => panic!("unexpected error {other:?}"),
                }
            }
        }
        Err(EmissionError::Overflow) => {
            if let Some(next) = height.checked_add(1) {
                assert_eq!(
                    schedule.cumulative_issued(next),
                    Err(EmissionError::Overflow)
                );
            }
        }
        Err(other) => panic!("unexpected error {other:?}"),
    }

    // Coinbase: accepted exactly when it equals issuance plus fees.
    let fees = Atomic::new(input.fees);
    let coinbase = Atomic::new(input.coinbase);
    match schedule.expected_coinbase(height, fees) {
        Ok(expected) => {
            let issuance = schedule.scheduled_issuance(height).unwrap();
            assert_eq!(Some(expected), issuance.checked_add(fees));
            assert_eq!(
                schedule.check_coinbase(height, coinbase, fees).is_ok(),
                coinbase == expected
            );
        }
        Err(EmissionError::GenesisFees) => assert!(height == 0 && input.fees != 0),
        Err(EmissionError::Overflow) => {
            let issuance = schedule.scheduled_issuance(height).unwrap();
            assert!(issuance.checked_add(fees).is_none());
        }
        Err(other) => panic!("unexpected error {other:?}"),
    }

    // Issuance over a window: Ok or Overflow, never a panic.
    if let Err(error) = schedule.issuance_over_following(height, input.blocks) {
        assert_eq!(error, EmissionError::Overflow);
    }

    // Crossing height: an exact crossing point whenever one is reported.
    let target = Atomic::new(input.target);
    if let Ok(Some(found)) = schedule.first_height_issued_exceeds(target) {
        match schedule.cumulative_issued(found) {
            Ok(supply) => assert!(supply > target),
            Err(error) => assert_eq!(error, EmissionError::Overflow),
        }
        if found > 0 {
            let before = schedule
                .cumulative_issued(found - 1)
                .expect("the block before the crossing does not overflow");
            assert!(before <= target);
        }
    }

    // Formatting and rounding helpers.
    let text = format_coins(input.target);
    assert_eq!(text.split_once('.').map(|(_, frac)| frac.len()), Some(15));
    let places = input.places % 20;
    let rounded = Atomic::new(input.target).round_half_up(places);
    if places > 15 {
        assert!(rounded.is_none());
        assert!(format_coins_rounded(input.target, places).is_none());
    } else {
        let half = 10u128.pow(15 - places) / 2;
        match rounded {
            Some(rounded) => {
                assert!(rounded.get().abs_diff(input.target) <= half);
                assert!(format_coins_rounded(input.target, places).is_some());
            }
            None => assert!(input.target.checked_add(half).is_none()),
        }
    }
    let _ = years_hundredths(height);
});
