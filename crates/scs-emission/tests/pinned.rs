//! Pins computed with integer arithmetic before the Rust schedule was written.
//! The literals are the oracle. Do not replace them with a call that only
//! echoes the function under test.

use scs_emission::atomic::{format_coins, format_coins_rounded, Atomic};
use scs_emission::params::{
    years_hundredths, BLOCKS_PER_YEAR, EMISSION_CURVE_TARGET, HALVING_INTERVAL, PREMINE,
    PREMINE_ATOMIC, R0_ATOMIC, TAIL_EMISSION, TAIL_EMISSION_ATOMIC, TAIL_EMISSION_STATUS,
};
use scs_emission::schedule::{EmissionError, Schedule};

const R0: u128 = 11_900_615_348_891_210;

#[test]
fn tail_parameter_is_marked_proposed_pending_finnian() {
    assert_eq!(TAIL_EMISSION_STATUS, "proposed, pending Finnian");
    assert_eq!(TAIL_EMISSION_ATOMIC, 600_000_000_000_000);
    assert_eq!(Schedule::proposed().tail(), TAIL_EMISSION);
    assert_eq!(
        Schedule::alternative_tail().tail().get(),
        300_000_000_000_000
    );
}

#[test]
fn first_era_reward_is_the_exact_decimal() {
    assert_eq!(R0_ATOMIC, R0);
    assert_eq!(format_coins(R0_ATOMIC), "11.900615348891210");
    let schedule = Schedule::proposed();
    assert_eq!(schedule.subsidy(1).unwrap().get(), R0);
    assert_eq!(schedule.subsidy(HALVING_INTERVAL).unwrap().get(), R0);
    assert_eq!(schedule.subsidy(0).unwrap(), Atomic::ZERO);
    assert_eq!(schedule.scheduled_issuance(0).unwrap(), PREMINE);
}

#[test]
fn era_boundary_subsidies_follow_the_shift() {
    let schedule = Schedule::proposed();
    let tail = TAIL_EMISSION_ATOMIC;
    // Eras 1..=5 pay the shifted halving subsidy. Era 6 is the first tail era.
    let expected = [
        (1u64, R0),
        (2, R0 >> 1),
        (3, R0 >> 2),
        (4, R0 >> 3),
        (5, R0 >> 4),
        (6, tail),
        (7, tail),
        (8, tail),
    ];
    for (era, reward) in expected {
        let first = (era - 1) * HALVING_INTERVAL + 1;
        let last = era * HALVING_INTERVAL;
        assert_eq!(
            schedule.subsidy(first).unwrap().get(),
            reward,
            "era {era} first"
        );
        assert_eq!(
            schedule.subsidy(last).unwrap().get(),
            reward,
            "era {era} last"
        );
        assert_eq!(
            schedule.subsidy(first + 1).unwrap().get(),
            reward,
            "era {era} second"
        );
    }
    assert_eq!(R0 >> 1, 5_950_307_674_445_605);
    assert_eq!(R0 >> 2, 2_975_153_837_222_802);
    assert_eq!(R0 >> 3, 1_487_576_918_611_401);
    assert_eq!(R0 >> 4, 743_788_459_305_700);
    assert_eq!(R0 >> 5, 371_894_229_652_850);
    assert!(R0 >> 5 < tail);
    assert!(R0 >> 4 > tail);
}

#[test]
fn tail_starts_at_block_3445201() {
    let schedule = Schedule::proposed();
    assert_eq!(schedule.tail_switch_height(), Some(3_445_201));
    assert_eq!(schedule.subsidy(3_445_200).unwrap().get(), R0 >> 4);
    assert_eq!(
        schedule.subsidy(3_445_201).unwrap().get(),
        TAIL_EMISSION_ATOMIC
    );
    assert_eq!(
        schedule.subsidy(3_445_202).unwrap().get(),
        TAIL_EMISSION_ATOMIC
    );
    assert_eq!(years_hundredths(3_445_201), 1_310);
}

#[test]
fn supply_first_exceeds_18m_at_block_4299367() {
    let schedule = Schedule::proposed();
    let target = EMISSION_CURVE_TARGET;
    assert_eq!(
        schedule.first_height_issued_exceeds(target).unwrap(),
        Some(4_299_367)
    );
    let before = schedule.cumulative_issued(4_299_366).unwrap();
    let at = schedule.cumulative_issued(4_299_367).unwrap();
    assert!(before < target);
    assert!(at > target);
    assert_eq!(before.get(), 17_999_999_599_999_997_770_720);
    assert_eq!(at.get(), 18_000_000_199_999_997_770_720);
    assert_eq!(format_coins(before.get()), "17999999.599999997770720");
    assert_eq!(format_coins(at.get()), "18000000.199999997770720");
    // Whole-coin rounding hides the crossing: both heights display as 18,000,000.
    assert_eq!(format_coins_rounded(before.get(), 0).unwrap(), "18000000");
    assert_eq!(format_coins_rounded(at.get(), 0).unwrap(), "18000000");
    assert_eq!(years_hundredths(4_299_367), 1_635);

    let first = schedule
        .first_height_issued_exceeds(target)
        .unwrap()
        .unwrap();
    let later = schedule.cumulative_issued(4_300_201).unwrap();
    assert!(4_300_201 > first);
    assert!(later > target);
    assert_eq!(later.get(), 18_000_500_599_999_997_770_720);
    assert_eq!(format_coins(later.get()), "18000500.599999997770720");
}

#[test]
fn half_and_ninety_nine_percent_milestones() {
    let schedule = Schedule::proposed();
    let half = Atomic::from_coins(9_000_000).unwrap();
    let ninety_nine = Atomic::from_coins(17_820_000).unwrap();
    assert_eq!(
        schedule.first_height_issued_exceeds(half).unwrap(),
        Some(621_817)
    );
    assert!(schedule.cumulative_issued(621_816).unwrap() < half);
    assert!(schedule.cumulative_issued(621_817).unwrap() > half);
    assert_eq!(
        schedule.cumulative_issued(621_816).unwrap().get(),
        8_999_993_033_786_136_637_360
    );
    assert_eq!(
        schedule.cumulative_issued(621_817).unwrap().get(),
        9_000_004_934_401_485_528_570
    );
    assert_eq!(years_hundredths(621_817), 236);

    assert_eq!(
        schedule.first_height_issued_exceeds(ninety_nine).unwrap(),
        Some(3_999_367)
    );
    assert!(schedule.cumulative_issued(3_999_366).unwrap() < ninety_nine);
    assert!(schedule.cumulative_issued(3_999_367).unwrap() > ninety_nine);
    assert_eq!(
        schedule.cumulative_issued(3_999_366).unwrap().get(),
        17_819_999_599_999_997_770_720
    );
    assert_eq!(
        schedule.cumulative_issued(3_999_367).unwrap().get(),
        17_820_000_199_999_997_770_720
    );
    assert_eq!(years_hundredths(3_999_367), 1_521);
}

#[test]
fn cumulative_supply_at_era_ends_and_checkpoints() {
    let schedule = Schedule::proposed();
    let pins = [
        (689_040u64, 9_799_999_999_999_999_338_400u128),
        (1_378_080, 13_899_999_999_999_999_007_600),
        (2_067_120, 15_949_999_999_999_998_497_680),
        (2_756_160, 16_974_999_999_999_998_242_720),
        (3_445_200, 17_487_499_999_999_997_770_720),
        (3_445_201, 17_487_500_599_999_997_770_720),
        (4_134_240, 17_900_923_999_999_997_770_720),
        (4_823_280, 18_314_347_999_999_997_770_720),
        (5_512_320, 18_727_771_999_999_997_770_720),
        (2_629_800, 16_787_029_780_564_261_612_360),
        (6_075_001, 19_065_380_599_999_997_770_720),
        (13_149_000, 23_309_779_999_999_997_770_720),
        (16_594_201, 25_376_900_599_999_997_770_720),
        (26_298_000, 31_199_179_999_999_997_770_720),
        (BLOCKS_PER_YEAR, 4_729_623_824_451_410_405_800),
    ];
    for (height, supply) in pins {
        assert_eq!(
            schedule.cumulative_issued(height).unwrap().get(),
            supply,
            "height {height}"
        );
    }
    assert_eq!(
        format_coins(schedule.cumulative_issued(689_040).unwrap().get()),
        "9799999.999999999338400"
    );
    assert_eq!(
        format_coins_rounded(pins[0].1, 6).unwrap(),
        "9800000.000000"
    );
    assert_eq!(
        format_coins_rounded(pins[5].1, 6).unwrap(),
        "17487500.600000"
    );
}

#[test]
fn next_year_rates_match_the_integer_rounding() {
    let schedule = Schedule::proposed();
    let rates = [
        (3_445_201u64, 902u64),
        (2_629_800, 1_725),
        (6_075_001, 828),
        (13_149_000, 677),
        (16_594_201, 622),
        (26_298_000, 506),
    ];
    for (height, millis) in rates {
        let supply = schedule.cumulative_issued(height).unwrap();
        let next = schedule
            .issuance_over_following(height, BLOCKS_PER_YEAR)
            .unwrap();
        assert_eq!(
            Schedule::ratio_millis_percent(next, supply).unwrap(),
            millis,
            "height {height}"
        );
    }
    let tail_year = schedule
        .issuance_over_following(3_445_201, BLOCKS_PER_YEAR)
        .unwrap();
    assert_eq!(tail_year, Atomic::from_coins(157_788).unwrap());
}

#[test]
fn alternative_tail_switches_at_block_4134241() {
    let schedule = Schedule::alternative_tail();
    assert_eq!(schedule.tail_switch_height(), Some(4_134_241));
    assert_eq!(years_hundredths(4_134_241), 1_572);
    assert_eq!(schedule.subsidy(4_134_240).unwrap().get(), R0 >> 5);
    assert_eq!(
        schedule.subsidy(4_134_241).unwrap().get(),
        300_000_000_000_000
    );
    assert_eq!(
        schedule.cumulative_issued(4_134_240).unwrap().get(),
        17_743_749_999_999_997_534_720
    );
    assert_eq!(
        schedule.cumulative_issued(4_134_241).unwrap().get(),
        17_743_750_299_999_997_534_720
    );
    let supply = schedule.cumulative_issued(4_134_241).unwrap();
    let next = schedule
        .issuance_over_following(4_134_241, BLOCKS_PER_YEAR)
        .unwrap();
    assert_eq!(Schedule::ratio_millis_percent(next, supply).unwrap(), 445);
}

#[test]
fn equal_tail_does_not_switch_early() {
    let tail = Atomic::new(R0 >> 5);
    let schedule = Schedule::with_tail(tail);
    assert_eq!(
        schedule.tail_switch_height(),
        Some(6 * HALVING_INTERVAL + 1)
    );
    assert_eq!(schedule.subsidy(5 * HALVING_INTERVAL + 1).unwrap(), tail);
}

#[test]
fn per_block_check_rejects_a_cap_and_accepts_tail_growth() {
    let schedule = Schedule::proposed();
    let fees = Atomic::new(1_234);
    let height = 10u64;
    let expected = schedule.expected_coinbase(height, fees).unwrap();
    assert_eq!(
        expected.get(),
        schedule.subsidy(height).unwrap().get() + fees.get()
    );
    schedule.check_coinbase(height, expected, fees).unwrap();
    assert!(matches!(
        schedule.check_coinbase(height, Atomic::new(expected.get() - 1), fees),
        Err(EmissionError::CoinbaseMismatch { .. })
    ));

    assert!(matches!(
        schedule.expected_coinbase(0, fees),
        Err(EmissionError::GenesisFees)
    ));
    schedule.check_coinbase(0, PREMINE, Atomic::ZERO).unwrap();
    schedule.check_issued(0, PREMINE).unwrap();

    let past_target = schedule.cumulative_issued(4_299_367).unwrap();
    assert!(past_target > EMISSION_CURVE_TARGET);
    schedule.check_issued(4_299_367, past_target).unwrap();
    let drifted = Atomic::new(past_target.get() - 1);
    assert!(matches!(
        schedule.check_issued(4_299_367, drifted),
        Err(EmissionError::IssuedMismatch { .. })
    ));

    let issued = schedule.cumulative_issued(height).unwrap();
    schedule.check_issued(height, issued).unwrap();
    assert_ne!(expected.get(), issued.get());
}

#[test]
fn closed_form_matches_an_independent_era_walk() {
    let schedule = Schedule::proposed();
    let mut state = 0x5eed_u64;
    for _ in 0..200 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let height = state % 30_000_000;
        let walked = walk_issuance(schedule.tail().get(), height);
        assert_eq!(
            schedule.cumulative_issued(height).unwrap().get(),
            walked,
            "height {height}"
        );
    }
    for height in [
        0, 1, 2, 10_000, 689_040, 689_041, 3_445_200, 3_445_201, 4_299_367,
    ] {
        assert_eq!(
            schedule.cumulative_issued(height).unwrap().get(),
            walk_issuance(TAIL_EMISSION_ATOMIC, height),
            "height {height}"
        );
    }
}

#[test]
fn premine_share_of_supply() {
    let schedule = Schedule::proposed();
    let year = schedule.cumulative_issued(BLOCKS_PER_YEAR).unwrap();
    let mined = year.get() - PREMINE_ATOMIC;
    assert_eq!(mined, 3_129_623_824_451_410_405_800);
    assert_eq!(
        Schedule::ratio_millis_percent(PREMINE, year).unwrap(),
        33_829
    );
    let era_end = schedule.cumulative_issued(HALVING_INTERVAL).unwrap();
    assert_eq!(
        Schedule::ratio_millis_percent(PREMINE, era_end).unwrap(),
        16_327
    );
    // 1_600_000 / 18_000_000 = 8.888...%. Half-up to 0.001% is 8.889%.
    assert_eq!(
        Schedule::ratio_millis_percent(PREMINE, EMISSION_CURVE_TARGET).unwrap(),
        8_889
    );
}

#[test]
fn premine_does_not_fit_in_u64() {
    assert!(PREMINE_ATOMIC > u128::from(u64::MAX));
    assert_eq!(format_coins(PREMINE_ATOMIC), "1600000.000000000000000");
}

#[test]
fn overflow_is_reported_for_an_impossible_coinbase() {
    let schedule = Schedule::proposed();
    let huge = Atomic::new(u128::MAX);
    assert_eq!(
        schedule.expected_coinbase(1, huge),
        Err(EmissionError::Overflow)
    );
}

/// Second implementation of the schedule, used only as a differential check.
fn walk_issuance(tail: u128, height: u64) -> u128 {
    if height == 0 {
        return PREMINE_ATOMIC;
    }
    let mut total = PREMINE_ATOMIC;
    let mut cursor = 1u64;
    while cursor <= height {
        let era = (cursor - 1) / HALVING_INTERVAL;
        let era_end = era
            .saturating_mul(HALVING_INTERVAL)
            .saturating_add(HALVING_INTERVAL);
        let halving = if era >= 128 {
            0
        } else {
            R0 >> u32::try_from(era).unwrap()
        };
        let reward = if halving < tail { tail } else { halving };
        let last = era_end.min(height);
        let count = u128::from(last - cursor + 1);
        total += reward * count;
        cursor = last + 1;
    }
    total
}

#[test]
fn committed_vectors_match_the_renderer() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/emission-vectors.txt"
    );
    let committed = std::fs::read_to_string(path).expect("research/emission-vectors.txt");
    assert_eq!(committed, scs_emission::vectors::render());
    assert!(committed.contains("r0_coins=11.900615348891210"));
    assert!(committed.contains("first_height_issued_exceeds_18000000=4299367"));
    assert!(committed.contains("tail_switch_height=3445201"));
    assert!(committed.contains("status=proposed, pending Finnian"));
    assert!(!committed.contains("11.900615348891209"));
}
