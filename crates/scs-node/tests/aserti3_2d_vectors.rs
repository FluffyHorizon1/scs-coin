//! The published aserti3-2d test vectors.
//!
//! `tests/data/aserti3-2d/` holds the 12 runs the Bitcoin Cash specification
//! publishes, 14,000 expected targets. Every line is checked here.
//!
//! The vectors are for the Bitcoin Cash deployment, so the tests set its
//! parameters: 600-second blocks, the two-day half-life, and `0x1d00ffff` as
//! the easiest target. They also round each result to compact `nBits`, which
//! is how the vectors write a target. The compact form exists in this file
//! only. SCS targets are full 256-bit numbers.

use std::path::PathBuf;

use scs_node::asert::{Anchor, Asert, AsertParams};
use scs_node::U256;
use sha2::{Digest, Sha256};

const BLOCK_TIME: u64 = 600;
const HALF_LIFE: u64 = 172_800;
const EASIEST_BITS: u32 = 0x1d00_ffff;

const RUNS: u32 = 12;
const TOTAL_LINES: usize = 14_000;

/// The low 64 bits of a value.
fn low_u64(value: U256) -> u64 {
    let bytes = value.to_be_bytes();
    let mut low = [0u8; 8];
    low.copy_from_slice(&bytes[24..]);
    u64::from_be_bytes(low)
}

/// Compact `nBits` to a target. The sign bit is not used by any vector.
fn bits_to_target(bits: u32) -> U256 {
    let size = bits >> 24;
    let word = u64::from(bits & 0x007f_ffff);
    if size <= 3 {
        U256::from_u64(word >> (8 * (3 - size)))
    } else {
        U256::from_u64(word)
            .checked_shl(8 * (size - 3))
            .expect("a vector target fits 256 bits")
    }
}

/// A target to compact `nBits`, rounding down to 24 bits of mantissa.
fn target_to_bits(target: U256) -> u32 {
    let mut size = target.bit_len().div_ceil(8);
    let mut compact = if size <= 3 {
        low_u64(target) << (8 * (3 - size))
    } else {
        low_u64(target >> (8 * (size - 3)))
    };
    // The top mantissa bit is a sign bit, so a mantissa that would set it
    // moves down a byte.
    if compact & 0x0080_0000 != 0 {
        compact >>= 8;
        size += 1;
    }
    assert_eq!(compact & !0x007f_ffff, 0);
    u32::try_from(compact).expect("24 bits") | (size << 24)
}

struct Run {
    description: String,
    anchor_height: u64,
    anchor_parent_time: i128,
    anchor_bits: u32,
    /// `(height, time, expected nBits)` for each line.
    lines: Vec<(u64, i128, u32)>,
}

fn parse_bits(text: &str) -> u32 {
    let digits = text.strip_prefix("0x").expect("nBits has a 0x prefix");
    u32::from_str_radix(digits, 16).expect("nBits is hex")
}

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data/aserti3-2d")
}

fn load_run(index: u32) -> Run {
    let path = data_dir().join(format!("run{index:02}"));
    let text = std::fs::read_to_string(&path).expect("read vector file");

    let mut description = None;
    let mut anchor_height = None;
    let mut anchor_parent_time = None;
    let mut anchor_bits = None;
    let mut iterations = None;
    let mut lines = Vec::new();

    for line in text.lines() {
        let line = line.trim();
        if let Some(header) = line.strip_prefix("##") {
            let (key, value) = header.split_once(':').expect("header has a colon");
            let value = value.trim();
            match key.trim() {
                "description" => description = Some(value.to_owned()),
                "anchor height" => anchor_height = Some(value.parse().expect("height")),
                "anchor parent time" => anchor_parent_time = Some(value.parse().expect("time")),
                "anchor nBits" => anchor_bits = Some(parse_bits(value)),
                "iterations" => iterations = Some(value.parse::<usize>().expect("count")),
                "start height" | "start time" => {}
                other => panic!("unknown header {other:?} in run{index:02}"),
            }
        } else if !line.is_empty() && !line.starts_with('#') {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [iteration, height, time, bits] = fields[..] else {
                panic!("run{index:02}: expected four fields in {line:?}");
            };
            assert_eq!(
                iteration.parse::<usize>().expect("iteration"),
                lines.len() + 1
            );
            lines.push((
                height.parse().expect("height"),
                time.parse().expect("time"),
                parse_bits(bits),
            ));
        }
    }

    assert_eq!(iterations, Some(lines.len()), "run{index:02} is incomplete");
    Run {
        description: description.expect("description"),
        anchor_height: anchor_height.expect("anchor height"),
        anchor_parent_time: anchor_parent_time.expect("anchor parent time"),
        anchor_bits: anchor_bits.expect("anchor nBits"),
        lines,
    }
}

fn bitcoin_cash() -> AsertParams {
    AsertParams::new(BLOCK_TIME, HALF_LIFE, bits_to_target(EASIEST_BITS)).expect("parameters")
}

#[test]
fn compact_targets_round_trip() {
    // Values the vectors use, and the edges of the encoding.
    for bits in [
        0x1d00_ffff_u32,
        0x1802_aee8,
        0x1a2b_3c4d,
        0x0101_0000,
        0x0100_0000 | 0x7f_0000,
        0x0200_8000,
        0x0300_8000,
        0x0400_8000,
        0x1c7f_ffff,
    ] {
        assert_eq!(target_to_bits(bits_to_target(bits)), bits, "{bits:#010x}");
    }
    assert_eq!(bits_to_target(0x0101_0000), U256::ONE);
    assert_eq!(
        bits_to_target(EASIEST_BITS),
        U256::from_u64(0xffff).checked_shl(208).expect("fits")
    );
    // Rounding keeps the top 24 bits and drops the rest.
    let rounded = target_to_bits(U256::from_u64(0x0123_4567_89ab));
    assert_eq!(rounded, 0x0601_2345);
    // A mantissa with its top bit set moves down a byte.
    assert_eq!(target_to_bits(U256::from_u64(0x80)), 0x0200_8000);
    assert_eq!(target_to_bits(U256::from_u64(0xff_ffff)), 0x0400_ffff);
}

#[test]
fn every_published_vector_matches() {
    let params = bitcoin_cash();
    let mut total = 0;
    for index in 1..=RUNS {
        let run = load_run(index);
        let anchor_target = bits_to_target(run.anchor_bits);
        for (iteration, (height, time, expected)) in run.lines.iter().enumerate() {
            // The specification measures time from the anchor's parent and
            // schedules one block more than the height difference from there.
            let blocks = i128::from(*height) - i128::from(run.anchor_height) + 1;
            let drift = (time - run.anchor_parent_time) - i128::from(BLOCK_TIME) * blocks;
            let target = params.scale(anchor_target, drift).expect("target");
            assert_eq!(
                target_to_bits(target),
                *expected,
                "run{index:02} ({}) iteration {}",
                run.description,
                iteration + 1
            );
        }
        total += run.lines.len();
    }
    assert_eq!(total, TOTAL_LINES);
}

/// SCS measures the schedule from the anchor's own timestamp and schedules
/// exactly the height difference. That is the specification's formula with
/// the anchor's parent one block time earlier, so the same vectors apply.
#[test]
fn the_anchored_rule_matches_the_published_vectors() {
    let params = bitcoin_cash();
    let mut checked = 0;
    for index in 1..=RUNS {
        let run = load_run(index);
        let anchor = Anchor {
            height: run.anchor_height,
            timestamp: u64::try_from(run.anchor_parent_time).expect("anchor time") + BLOCK_TIME,
            target: bits_to_target(run.anchor_bits),
        };
        let rule = Asert::new(params, anchor).expect("rule");
        for (iteration, (height, time, expected)) in run.lines.iter().enumerate() {
            // Block timestamps are unsigned here. No published time is below
            // zero: `run11` and `run12` have blocks timed before their
            // parents, which is a negative solve time, not a negative time.
            let time = u64::try_from(*time).expect("published times are not negative");
            let target = rule.next_target(*height, time).expect("target");
            assert_eq!(
                target_to_bits(target),
                *expected,
                "run{index:02} iteration {}",
                iteration + 1
            );
            checked += 1;
        }
    }
    assert_eq!(checked, TOTAL_LINES);
}

/// The files are the published bytes: each one's SHA-256 is the sum the
/// data README records. A test reading the lines could not tell a changed
/// line ending or trailing space from the original.
#[test]
fn the_vector_files_have_their_recorded_checksums() {
    let readme = std::fs::read_to_string(data_dir().join("README.md")).expect("read README");
    let sums = readme
        .split_once("```text\n")
        .and_then(|(_, rest)| rest.split_once("```"))
        .map(|(block, _)| block)
        .expect("checksum block");
    let mut names = Vec::new();
    for line in sums.lines() {
        let (sum, name) = line.split_once("  ").expect("a sum and a file name");
        let bytes = std::fs::read(data_dir().join(name)).expect("read listed file");
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(digest, sum, "{name}");
        names.push(name);
    }
    let mut expected: Vec<String> = (1..=RUNS).map(|index| format!("run{index:02}")).collect();
    expected.push("LICENSE".to_owned());
    assert_eq!(names, expected);
}
