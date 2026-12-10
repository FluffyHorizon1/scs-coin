//! RandomX through `randomx-rs`: published vectors, the NULL-VM guard, and
//! the nonce search end to end.

use std::time::Duration;

use randomx_rs::RandomXFlag;
use scs_miner::hardware;
use scs_miner::job::{target_with_bits, Job, TargetRule};
use scs_miner::pow::{self, Hasher, HasherOptions, Mode, PowError, TESTNET_KEY};
use scs_miner::search::{self, Outcome, SearchParams};

fn assert_all_pass(results: &[pow::VectorResult]) {
    assert_eq!(results.len(), pow::REFERENCE_VECTORS.len() + 1);
    for r in results {
        assert!(
            r.passed(),
            "{}: expected {}, got {}",
            r.name,
            r.expected_hex,
            r.actual_hex
        );
    }
}

#[test]
fn reference_vectors_light_jit() {
    assert_all_pass(&pow::check_reference_vectors(Mode::Light, true, false).unwrap());
}

#[test]
fn reference_vectors_light_interpreter() {
    assert_all_pass(&pow::check_reference_vectors(Mode::Light, false, false).unwrap());
}

/// Builds a 2 GiB dataset. Run with `cargo test -- --ignored`.
#[test]
#[ignore = "needs about 2.5 GiB of memory and a minute"]
fn reference_vectors_fast() {
    assert_all_pass(&pow::check_reference_vectors(Mode::Fast, true, false).unwrap());
}

fn no_huge_pages_reserved() -> bool {
    let p = hardware::probe();
    p.os == "linux" && p.memory.is_some_and(|m| m.huge_pages_total == 0)
}

#[test]
fn a_normal_vm_is_not_mistaken_for_null() {
    assert_eq!(
        pow::probe_vm_with_flags(TESTNET_KEY, pow::base_flags(true)),
        Ok(true)
    );
    assert_eq!(
        pow::probe_vm_with_flags(TESTNET_KEY, pow::base_flags(false)),
        Ok(true)
    );
}

/// RandomX returns a NULL VM when its scratchpad cannot get large pages.
/// `randomx-rs` passes that pointer on unchecked; the guard must see it.
#[test]
fn a_null_vm_is_detected() {
    if !no_huge_pages_reserved() {
        eprintln!("skipped: needs Linux with no large pages reserved");
        return;
    }
    let flags = pow::base_flags(true) | RandomXFlag::FLAG_LARGE_PAGES;
    assert_eq!(pow::probe_vm_with_flags(TESTNET_KEY, flags), Ok(false));
}

#[test]
fn large_pages_without_a_reservation_fail_cleanly() {
    if !no_huge_pages_reserved() {
        eprintln!("skipped: needs Linux with no large pages reserved");
        return;
    }
    let err = Hasher::new(
        TESTNET_KEY,
        HasherOptions {
            mode: Mode::Light,
            large_pages: true,
            jit: true,
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            PowError::Cache {
                large_pages: true,
                ..
            }
        ),
        "{err:?}"
    );
}

fn params(threads: usize) -> SearchParams {
    SearchParams {
        key: TESTNET_KEY.to_vec(),
        options: HasherOptions::light(),
        threads,
    }
}

#[test]
fn mines_and_the_solution_checks_under_both_rules() {
    let checker = Hasher::testnet_light().unwrap();
    let blob: Vec<u8> = (100u8..176).collect();
    for rule in [TargetRule::LittleEndianAtMost, TargetRule::BigEndianAtMost] {
        let job = Job::new(blob.clone(), 39, target_with_bits(251), rule, 7).unwrap();
        let (outcome, stats) = search::mine(
            &job,
            &params(3),
            Some(Duration::from_secs(300)),
            Duration::from_secs(3600),
            |_, _| {},
        )
        .unwrap();
        let Outcome::Found(s) = outcome else {
            panic!("{rule}: {outcome:?}");
        };
        assert!(s.nonce >= 7);
        assert_eq!(s.blob, job.blob_with_nonce(s.nonce));
        assert_eq!(checker.hash(&s.blob).unwrap(), s.hash);
        assert!(job.meets(&s.hash));
        // 2^251 - 1 starts 0x07 when read big-endian.
        assert!(rule.hash_as_big_endian(&s.hash)[0] <= 0x07);
        assert!(stats.hashes >= 1);
    }
}

#[test]
fn a_search_reports_the_first_solution_in_its_own_stride() {
    // With one thread the search is sequential, so the solution is the
    // lowest nonce that meets the target.
    let checker = Hasher::testnet_light().unwrap();
    let job = Job::new(
        vec![0x5a; 76],
        39,
        target_with_bits(252),
        TargetRule::LittleEndianAtMost,
        0,
    )
    .unwrap();
    let (outcome, _) =
        search::mine(&job, &params(1), None, Duration::from_secs(3600), |_, _| {}).unwrap();
    let Outcome::Found(s) = outcome else {
        panic!("{outcome:?}");
    };
    for earlier in 0..s.nonce {
        let h = checker.hash(&job.blob_with_nonce(earlier)).unwrap();
        assert!(!job.meets(&h), "nonce {earlier} also meets the target");
    }
}

#[test]
fn the_end_of_the_nonce_space_is_reported() {
    // Target 0 cannot be met by a RandomX output in practice.
    let job = Job::new(
        vec![1; 76],
        39,
        [0; 32],
        TargetRule::BigEndianAtMost,
        u32::MAX - 4,
    )
    .unwrap();
    let (outcome, stats) =
        search::mine(&job, &params(2), None, Duration::from_secs(3600), |_, _| {}).unwrap();
    assert_eq!(outcome, Outcome::Exhausted);
    assert_eq!(stats.hashes, 5);
}

#[test]
fn a_time_limit_stops_the_search() {
    let job = Job::new(vec![2; 76], 39, [0; 32], TargetRule::BigEndianAtMost, 0).unwrap();
    let mut reports = 0;
    let (outcome, stats) = search::mine(
        &job,
        &params(1),
        Some(Duration::from_millis(1500)),
        Duration::from_millis(200),
        |_, _| reports += 1,
    )
    .unwrap();
    assert_eq!(outcome, Outcome::TimedOut);
    assert!(stats.hashes > 0);
    assert!(reports >= 1);
}

#[test]
fn bench_counts_hashes() {
    let stats = search::bench(&params(2), Duration::from_millis(1000)).unwrap();
    assert!(stats.hashes > 0);
    assert!(stats.hashes_per_second() > 0.0);
}

#[test]
fn a_hasher_that_cannot_start_fails_the_search() {
    if !no_huge_pages_reserved() {
        eprintln!("skipped: needs Linux with no large pages reserved");
        return;
    }
    let p = SearchParams {
        key: TESTNET_KEY.to_vec(),
        options: HasherOptions {
            mode: Mode::Light,
            large_pages: true,
            jit: true,
        },
        threads: 2,
    };
    let job = Job::new(vec![3; 76], 39, [0xff; 32], TargetRule::BigEndianAtMost, 0).unwrap();
    assert!(search::mine(&job, &p, None, Duration::from_secs(3600), |_, _| {}).is_err());
    assert!(search::bench(&p, Duration::from_millis(100)).is_err());
}
