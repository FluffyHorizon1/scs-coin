//! Property tests for the emission schedule (QA, test-only).
//!
//! These check invariants over random heights and amounts. They do not pin
//! consensus numbers beyond the milestones already agreed in the spec, and
//! they assert no supply cap: 18,000,000 coins is a curve target and the
//! tail is uncapped.

use proptest::prelude::*;
use scs_emission::atomic::{format_coins, format_coins_rounded, Atomic};
use scs_emission::genesis::{
    fake_treasury_spend_key, record_magic_matches_testnet, TestnetGenesis, TreasurySpendKey,
    GENESIS_RECORD_PREFIX,
};
use scs_emission::network::TESTNET_MAGIC;
use scs_emission::params::{
    years_hundredths, ATOMIC_PER_COIN, EMISSION_CURVE_TARGET, HALVING_INTERVAL, PREMINE,
    PREMINE_ATOMIC, R0_ATOMIC, TAIL_EMISSION_ATOMIC,
};
use scs_emission::schedule::{EmissionError, Schedule};

const SCHED: Schedule = Schedule;

/// `PROPTEST_CASES`, when it is a positive `u32`. Otherwise 512.
fn proptest_config() -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|cases| *cases > 0)
        .unwrap_or(512);
    ProptestConfig {
        cases,
        ..ProptestConfig::default()
    }
}

/// Heights that cover the early eras, the tail, and the far tail.
fn height() -> impl Strategy<Value = u64> {
    prop_oneof![
        4 => 0u64..30_000_000,
        2 => 0u64..(HALVING_INTERVAL * 10),
        1 => any::<u64>(),
    ]
}

/// Heights within a few blocks of a halving boundary or the tail switch.
fn boundary_height() -> impl Strategy<Value = u64> {
    (0u64..200, -3i64..=3).prop_map(|(era, delta)| {
        let base = era * HALVING_INTERVAL;
        base.saturating_add_signed(delta)
    })
}

/// Independent re-implementation of the subsidy. Uses only `u128` shifts.
fn model_subsidy(height: u64) -> u128 {
    if height == 0 {
        return 0;
    }
    let era = (height - 1) / HALVING_INTERVAL;
    let halving = if era >= 128 { 0 } else { R0_ATOMIC >> era };
    halving.max(TAIL_EMISSION_ATOMIC)
}

/// Independent re-implementation of cumulative issuance, era by era, with
/// checked arithmetic. `None` means the true total does not fit in a `u128`.
fn model_cumulative(height: u64) -> Option<u128> {
    let mut total = PREMINE_ATOMIC;
    let mut cursor = 1u64;
    while cursor <= height {
        let era = (cursor - 1) / HALVING_INTERVAL;
        let last = (era + 1).saturating_mul(HALVING_INTERVAL).min(height);
        let count = u128::from(last - cursor + 1);
        let reward = model_subsidy(cursor);
        total = total.checked_add(reward.checked_mul(count)?)?;
        if era >= 128 {
            // Constant tail from here on: jump straight to the end.
            let remaining = u128::from(height - last);
            return total.checked_add(reward.checked_mul(remaining)?);
        }
        cursor = last + 1;
    }
    Some(total)
}

proptest! {
    #![proptest_config(proptest_config())]

    /// The subsidy matches an independent model, is never below the tail for
    /// a PoW block, and never exceeds the first-era reward.
    #[test]
    fn subsidy_matches_model_and_stays_in_bounds(h in height()) {
        let subsidy = SCHED.subsidy(h).unwrap().get();
        prop_assert_eq!(subsidy, model_subsidy(h));
        if h == 0 {
            prop_assert_eq!(subsidy, 0);
        } else {
            prop_assert!(subsidy >= TAIL_EMISSION_ATOMIC);
            prop_assert!(subsidy <= R0_ATOMIC);
        }
    }

    /// The subsidy never increases with height, and is constant inside an era.
    #[test]
    fn subsidy_is_non_increasing(h in 1u64..u64::MAX) {
        let now = SCHED.subsidy(h).unwrap().get();
        let next = SCHED.subsidy(h + 1).unwrap().get();
        prop_assert!(next <= now);
        if h % HALVING_INTERVAL != 0 {
            prop_assert_eq!(next, now);
        }
    }

    /// Once the subsidy has reached the tail it stays exactly on the tail.
    #[test]
    fn tail_is_constant_after_the_switch(offset in 0u64..(u64::MAX - 4_134_241)) {
        let switch = SCHED.tail_switch_height();
        prop_assert_eq!(SCHED.subsidy(switch + offset).unwrap().get(), TAIL_EMISSION_ATOMIC);
    }

    /// Supply never decreases, and each step adds exactly that block's subsidy.
    #[test]
    fn cumulative_supply_is_monotonic_and_steps_by_the_subsidy(h in height()) {
        prop_assume!(h < u64::MAX);
        let now = SCHED.cumulative_issued(h);
        let next = SCHED.cumulative_issued(h + 1);
        match (now, next) {
            (Ok(now), Ok(next)) => {
                prop_assert!(next >= now);
                let step = next.get() - now.get();
                prop_assert_eq!(step, SCHED.scheduled_issuance(h + 1).unwrap().get());
                prop_assert!(step > 0, "every block issues something, tail included");
            }
            (Err(EmissionError::Overflow), Err(EmissionError::Overflow)) => {}
            (Ok(_), Err(EmissionError::Overflow)) => {}
            (now, next) => prop_assert!(false, "unexpected results {now:?} / {next:?}"),
        }
    }

    /// Closed form equals the independent era walk, at random heights and at
    /// heights next to every boundary. Overflow is reported exactly when the
    /// true total does not fit in a `u128`. The call never panics.
    #[test]
    fn closed_form_matches_the_model_including_overflow(
        h in prop_oneof![height(), boundary_height()]
    ) {
        match (SCHED.cumulative_issued(h), model_cumulative(h)) {
            (Ok(actual), Some(expected)) => prop_assert_eq!(actual.get(), expected),
            (Err(EmissionError::Overflow), None) => {}
            (actual, expected) => {
                prop_assert!(false, "height {h}: code {actual:?} vs model {expected:?}")
            }
        }
    }

    /// Supply at any realistic height is at least the pre-mine and has no
    /// overflow: 10,000 years of blocks is far below the `u128` limit.
    #[test]
    fn no_u128_overflow_for_ten_thousand_years(h in 0u64..2_630_000_000) {
        let supply = SCHED.cumulative_issued(h).unwrap();
        prop_assert!(supply >= PREMINE);
    }

    /// Once overflow starts it never stops: if `h` overflows, so does any
    /// larger height.
    #[test]
    fn overflow_is_sticky(a in any::<u64>(), b in any::<u64>()) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        if SCHED.cumulative_issued(lo).is_err() {
            prop_assert_eq!(SCHED.cumulative_issued(hi), Err(EmissionError::Overflow));
        }
    }

    /// The per-block check accepts exactly `issuance + fees` and rejects a
    /// coinbase that is one atomic unit too low or too high.
    #[test]
    fn coinbase_check_is_exact(h in 0u64..30_000_000, fees in 0u128..(1u128 << 100)) {
        let fees = if h == 0 { 0 } else { fees };
        let fees = Atomic::new(fees);
        let expected = SCHED.expected_coinbase(h, fees).unwrap();
        prop_assert_eq!(
            expected.get(),
            SCHED.scheduled_issuance(h).unwrap().get() + fees.get()
        );
        prop_assert!(SCHED.check_coinbase(h, expected, fees).is_ok());
        for wrong in [expected.get() - 1, expected.get() + 1] {
            let rejected = matches!(
                SCHED.check_coinbase(h, Atomic::new(wrong), fees),
                Err(EmissionError::CoinbaseMismatch { .. })
            );
            prop_assert!(rejected, "height {} accepted coinbase {}", h, wrong);
        }
    }

    /// Fees that overflow `u128` are an error, never a wrapped coinbase.
    #[test]
    fn coinbase_fee_overflow_is_an_error(h in 1u64..30_000_000, slack in 0u128..1_000) {
        let subsidy = SCHED.subsidy(h).unwrap().get();
        let fees = u128::MAX - subsidy + 1 + slack.min(subsidy - 1);
        prop_assert_eq!(
            SCHED.expected_coinbase(h, Atomic::new(fees)),
            Err(EmissionError::Overflow)
        );
    }

    /// The genesis block never accepts fees.
    #[test]
    fn genesis_rejects_any_fee(fee in 1u128..) {
        prop_assert_eq!(
            SCHED.expected_coinbase(0, Atomic::new(fee)),
            Err(EmissionError::GenesisFees)
        );
    }

    /// `issuance_over_following` equals the sum of per-block subsidies.
    #[test]
    fn following_issuance_is_the_sum_of_subsidies(
        start in boundary_height(),
        blocks in 0u64..300,
    ) {
        let direct: u128 = (1..=blocks)
            .map(|i| SCHED.scheduled_issuance(start + i).unwrap().get())
            .sum();
        prop_assert_eq!(
            SCHED.issuance_over_following(start, blocks).unwrap().get(),
            direct
        );
    }

    /// `first_height_issued_exceeds` returns the exact crossing point for a
    /// random target: supply is above the target there and not above it one
    /// block earlier.
    #[test]
    fn first_height_exceeds_is_the_exact_crossing(target in 0u128..(40_000_000 * ATOMIC_PER_COIN)) {
        let target = Atomic::new(target);
        let found = SCHED.first_height_issued_exceeds(target).unwrap();
        let h = found.expect("a target below 40M coins is reached");
        prop_assert!(SCHED.cumulative_issued(h).unwrap() > target);
        if h > 0 {
            prop_assert!(SCHED.cumulative_issued(h - 1).unwrap() <= target);
        }
    }

    /// The crossing height is monotonic in the target.
    #[test]
    fn first_height_exceeds_is_monotonic(
        a in 0u128..(40_000_000 * ATOMIC_PER_COIN),
        b in 0u128..(40_000_000 * ATOMIC_PER_COIN),
    ) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        let h_lo = SCHED.first_height_issued_exceeds(Atomic::new(lo)).unwrap().unwrap();
        let h_hi = SCHED.first_height_issued_exceeds(Atomic::new(hi)).unwrap().unwrap();
        prop_assert!(h_lo <= h_hi);
    }

    /// `years_hundredths` is monotonic and never panics.
    #[test]
    fn years_hundredths_is_monotonic(a in any::<u64>(), b in any::<u64>()) {
        let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
        prop_assert!(years_hundredths(lo) <= years_hundredths(hi));
    }
}

#[test]
fn spec_milestones_agree_with_the_code() {
    // Milestones from OPTIONS v0.8 s2A.2a. 18M and 21M are targets crossed on
    // the way, not caps: supply keeps growing past both.
    let tail_switch = SCHED.tail_switch_height();
    assert_eq!(tail_switch, 4_134_241);

    let first_18m = SCHED
        .first_height_issued_exceeds(EMISSION_CURVE_TARGET)
        .unwrap();
    assert_eq!(first_18m, Some(4_988_407));

    let twenty_one_m = Atomic::from_coins(21_000_000).unwrap();
    let first_21m = SCHED.first_height_issued_exceeds(twenty_one_m).unwrap();
    assert_eq!(first_21m, Some(14_988_407));
    assert_eq!(
        format_coins(SCHED.cumulative_issued(14_988_406).unwrap().get()),
        "20999999.799999997534720"
    );
    assert_eq!(
        format_coins(SCHED.cumulative_issued(14_988_407).unwrap().get()),
        "21000000.099999997534720"
    );

    // No cap: supply is still strictly increasing well past both targets.
    let past = SCHED.cumulative_issued(14_988_407 + 1_000_000).unwrap();
    assert!(past > twenty_one_m);
}

proptest! {
    #![proptest_config(proptest_config())]

    /// `format_coins` parses back to the same value and always has exactly 15
    /// fractional digits.
    #[test]
    fn format_coins_round_trips(atomic in any::<u128>()) {
        let text = format_coins(atomic);
        let (whole, frac) = text.split_once('.').unwrap();
        prop_assert_eq!(frac.len(), 15);
        prop_assert!(frac.bytes().all(|b| b.is_ascii_digit()));
        prop_assert!(whole.bytes().all(|b| b.is_ascii_digit()));
        prop_assert!(whole == "0" || !whole.starts_with('0'), "canonical: no leading zeros");
        let whole: u128 = whole.parse().unwrap();
        let frac: u128 = frac.parse().unwrap();
        prop_assert_eq!(whole * ATOMIC_PER_COIN + frac, atomic);
    }

    /// Display and Debug agree with `format_coins`, and `from_coins` is the
    /// exact inverse of the whole part.
    #[test]
    fn atomic_display_and_from_coins(coins in any::<u128>(), atomic in any::<u128>()) {
        prop_assert_eq!(Atomic::new(atomic).to_string(), format_coins(atomic));
        match Atomic::from_coins(coins) {
            Some(value) => {
                prop_assert_eq!(value.get(), coins * ATOMIC_PER_COIN);
                prop_assert_eq!(value.get() % ATOMIC_PER_COIN, 0);
            }
            None => prop_assert!(coins.checked_mul(ATOMIC_PER_COIN).is_none()),
        }
    }

    /// Checked arithmetic on `Atomic` is exactly checked `u128` arithmetic.
    #[test]
    fn atomic_checked_ops_match_u128(a in any::<u128>(), b in any::<u128>(), f in any::<u64>()) {
        prop_assert_eq!(Atomic::new(a).checked_add(Atomic::new(b)).map(Atomic::get), a.checked_add(b));
        prop_assert_eq!(Atomic::new(a).checked_sub(Atomic::new(b)).map(Atomic::get), a.checked_sub(b));
        prop_assert_eq!(
            Atomic::new(a).checked_mul_u64(f).map(Atomic::get),
            a.checked_mul(u128::from(f))
        );
    }

    /// Rounding to `places` digits gives a multiple of the unit, within half a
    /// unit of the input (ties go up), and is idempotent.
    #[test]
    fn round_half_up_properties(atomic in any::<u128>(), places in 0u32..=15) {
        let scale = 10u128.pow(15 - places);
        let rounded = Atomic::new(atomic).round_half_up(places);
        if atomic.checked_add(scale / 2).is_none() {
            prop_assert!(rounded.is_none(), "overflow must be reported, not wrapped");
        } else {
            let rounded = rounded.unwrap().get();
            prop_assert_eq!(rounded % scale, 0);
            let diff = rounded.abs_diff(atomic);
            prop_assert!(diff <= scale / 2);
            if rounded < atomic {
                prop_assert!(diff < scale / 2, "a tie must round up");
            }
            prop_assert_eq!(Atomic::new(rounded).round_half_up(places).unwrap().get(), rounded);
        }
    }

    /// More than 15 places is rejected.
    #[test]
    fn round_half_up_rejects_too_many_places(atomic in any::<u128>(), places in 16u32..) {
        prop_assert!(Atomic::new(atomic).round_half_up(places).is_none());
        prop_assert!(format_coins_rounded(atomic, places).is_none());
    }

    /// The rounded text has exactly `places` fractional digits and parses back
    /// to the rounded value.
    #[test]
    fn format_coins_rounded_round_trips(atomic in 0u128..(u128::MAX / 2), places in 0u32..=15) {
        let text = format_coins_rounded(atomic, places).unwrap();
        let rounded = Atomic::new(atomic).round_half_up(places).unwrap().get();
        let (whole, frac) = match text.split_once('.') {
            Some((w, f)) => (w, f),
            None => (text.as_str(), ""),
        };
        prop_assert_eq!(frac.len(), places as usize);
        let whole: u128 = whole.parse().unwrap();
        let frac_value: u128 = if frac.is_empty() { 0 } else { frac.parse().unwrap() };
        let unit = 10u128.pow(15 - places);
        prop_assert_eq!(whole * ATOMIC_PER_COIN + frac_value * unit, rounded);
    }
}

// ---- genesis record: layout, roundtrip, canonicality -----------------------

/// Strict parser for the 98-byte genesis record. Mirrors the layout in the
/// `canonical_record` docs. Rejects wrong length, prefix, or magic.
fn parse_record(bytes: &[u8]) -> Option<(u64, u128, u128, [u8; 32])> {
    if bytes.len() != 98 || &bytes[..22] != GENESIS_RECORD_PREFIX || bytes[22..26] != TESTNET_MAGIC
    {
        return None;
    }
    let height = u64::from_le_bytes(bytes[26..34].try_into().ok()?);
    let amount = u128::from_le_bytes(bytes[34..50].try_into().ok()?);
    let subsidy = u128::from_le_bytes(bytes[50..66].try_into().ok()?);
    let key: [u8; 32] = bytes[66..98].try_into().ok()?;
    Some((height, amount, subsidy, key))
}

proptest! {
    #![proptest_config(proptest_config())]

    /// The record is 98 bytes, parses back to the same fields, and the magic
    /// helper accepts it.
    #[test]
    fn genesis_record_round_trips(key in any::<[u8; 32]>()) {
        let genesis = TestnetGenesis::build(TreasurySpendKey::from_bytes(key));
        let record = genesis.canonical_record();
        prop_assert_eq!(record.len(), 98);
        prop_assert!(record_magic_matches_testnet(&record));
        let (height, amount, subsidy, parsed_key) = parse_record(&record).unwrap();
        prop_assert_eq!(height, 0);
        prop_assert_eq!(amount, PREMINE_ATOMIC);
        prop_assert_eq!(subsidy, 0);
        prop_assert_eq!(parsed_key, key);
        prop_assert!(genesis.check_emission(SCHED).is_ok());
    }

    /// Different treasury keys give different records, and any single-byte
    /// change to a valid record is either rejected by the strict parser or
    /// changes a parsed field. The record has no slack bytes.
    #[test]
    fn genesis_record_has_no_malleable_bytes(
        key in any::<[u8; 32]>(),
        index in 0usize..98,
        flip in 1u8..=255,
    ) {
        let record = TestnetGenesis::build(TreasurySpendKey::from_bytes(key)).canonical_record();
        let mut mutated = record.clone();
        mutated[index] ^= flip;
        prop_assert_ne!(&mutated, &record);
        match parse_record(&mutated) {
            None => {}
            Some(fields) => prop_assert_ne!(Some(fields), parse_record(&record)),
        }
    }

    /// `record_magic_matches_testnet` never panics on arbitrary bytes and
    /// agrees with a direct slice comparison.
    #[test]
    fn magic_check_matches_direct_comparison(bytes in proptest::collection::vec(any::<u8>(), 0..128)) {
        let expected = bytes.len() >= 26 && bytes[22..26] == TESTNET_MAGIC;
        prop_assert_eq!(record_magic_matches_testnet(&bytes), expected);
    }

    /// The fixture key builder never panics, always has the fixed prefix and
    /// final byte, and copies at most 23 label bytes.
    #[test]
    fn fake_key_layout(label in proptest::collection::vec(any::<u8>(), 0..64)) {
        let bytes = fake_treasury_spend_key(&label).as_bytes();
        prop_assert_eq!(&bytes[..8], b"FAKEKEY!");
        prop_assert_eq!(bytes[31], 0xFF);
        let take = label.len().min(23);
        prop_assert_eq!(&bytes[8..8 + take], &label[..take]);
        prop_assert!(bytes[8 + take..31].iter().all(|b| *b == 0));
    }
}

// ---- ratio_millis_percent ---------------------------------------------------

proptest! {
    #![proptest_config(proptest_config())]

    /// For amounts up to 10^30 atomic units (a billion times the 18M target)
    /// the ratio equals exact half-up integer division, never exceeds
    /// 100,000 when `part <= whole`, and is monotonic in `part`.
    #[test]
    fn ratio_matches_exact_division_in_the_realistic_range(
        part in 0u128..=1_000_000_000_000_000_000_000_000_000_000u128,
        whole in 1u128..=1_000_000_000_000_000_000_000_000_000_000u128,
    ) {
        let got = Schedule::ratio_millis_percent(Atomic::new(part), Atomic::new(whole)).unwrap();
        let expected = (part * 100_000 + whole / 2) / whole;
        prop_assert_eq!(u128::from(got), expected);
        if part <= whole {
            prop_assert!(got <= 100_000);
        }
    }

    /// A zero denominator is an error, not a panic.
    #[test]
    fn ratio_zero_whole_is_an_error(part in any::<u128>()) {
        prop_assert_eq!(
            Schedule::ratio_millis_percent(Atomic::new(part), Atomic::ZERO),
            Err(EmissionError::DivideByZero)
        );
    }
}

/// KNOWN BUG, test ignored on purpose (QA found it, QA does not fix non-test
/// code). `ratio_millis_percent` guards `part * 100_000` with `checked_mul`
/// but then computes `numerator + whole / 2` with an unchecked `+`. With
/// `part = u128::MAX / 100_000` and `whole = u128::MAX` the product fits, the
/// sum does not, and the call panics in debug builds (wraps to a wrong answer
/// in release builds) instead of returning `Err(EmissionError::Overflow)` as
/// its signature promises. Real supply values (about 10^22 atomic units) are
/// nowhere near this range, so impact is low: it is an API-contract bug, not
/// a consensus-path bug today. Un-ignore once the function uses a checked add.
#[test]
#[ignore = "known bug: unchecked `numerator + whole / 2` in Schedule::ratio_millis_percent"]
fn ratio_reports_overflow_instead_of_panicking() {
    let part = Atomic::new(u128::MAX / 100_000);
    let whole = Atomic::new(u128::MAX);
    assert_eq!(
        Schedule::ratio_millis_percent(part, whole),
        Err(EmissionError::Overflow)
    );
}
