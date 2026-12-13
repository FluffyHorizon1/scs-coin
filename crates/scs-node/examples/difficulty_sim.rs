//! Print how the difficulty rule follows a change in hashrate.
//!
//! ```text
//! cargo run -p scs-node --example difficulty_sim
//! ```
//!
//! Nothing is hashed. The miner is a model: it finds each block after exactly
//! the expected number of hashes for the block's target. The chain is the
//! private testnet's rules with a starting target of 2^240.

use scs_emission::params::ATOMIC_PER_COIN;
use scs_emission::{Atomic, Schedule};
use scs_node::{BlockSupply, BlockTime, ChainContext, SupplyLedger, U256};

const GENESIS_TIME: u64 = 1_800_000_000;
const START_TARGET_LOG2: u32 = 240;
/// The hashrate the starting target suits: 2^16 hashes per 120 seconds.
const START_HASHRATE_LOG2: u32 = 256 - START_TARGET_LOG2;
/// Blocks in one day at 120 seconds each.
const BLOCKS_PER_DAY: u64 = 720;

/// The highest 64 bits of a target, and its bit length.
fn top_bits(target: U256) -> (u64, u32) {
    let bits = target.bit_len();
    assert!(bits >= 64, "the model needs a target of 64 bits or more");
    let bytes = (target >> (bits - 64)).to_be_bytes();
    let mut low = [0u8; 8];
    low.copy_from_slice(&bytes[24..]);
    (u64::from_be_bytes(low), bits)
}

/// Seconds, with 16 fractional bits, to find a block at `target` with
/// `2^hashrate_log2` hashes per 120 seconds.
fn solve_time(target: U256, hashrate_log2: u32) -> u128 {
    // 120 × 2^(256 - hashrate_log2) / target, with the target written as
    // its highest 64 bits times a power of two.
    let (top, bits) = top_bits(target);
    (120u128 << (336 - bits - hashrate_log2)) / u128::from(top)
}

/// `2^240 / target`, in thousandths.
fn difficulty_thousandths(target: U256) -> u128 {
    let (top, bits) = top_bits(target);
    (1_000u128 << (START_TARGET_LOG2 + 64 - bits)) / u128::from(top)
}

fn main() {
    let schedule = Schedule::proposed();
    let start = U256::ONE
        .checked_shl(START_TARGET_LOG2)
        .expect("below 2^256");
    let mut context = ChainContext::testnet_genesis(GENESIS_TIME, start).expect("context");
    let mut ledger = SupplyLedger::new();
    let mut clock = 0u128;
    let mut timestamps = vec![GENESIS_TIME];

    let coinbase = |height| {
        schedule
            .expected_coinbase(height, Atomic::ZERO)
            .expect("coinbase")
    };
    let supply = |height| BlockSupply {
        height,
        coinbase: coinbase(height),
        fees: Atomic::ZERO,
        burned: Atomic::ZERO,
    };
    ledger.apply(supply(0)).expect("genesis supply");

    // (what happens, hashrate as a power of two, blocks, blocks per row)
    let phases: [(&str, u32, u64, u64); 3] = [
        (
            "Hashrate matches the starting target",
            START_HASHRATE_LOG2,
            2 * BLOCKS_PER_DAY,
            2 * BLOCKS_PER_DAY,
        ),
        (
            "Hashrate rises to 4 times the start",
            START_HASHRATE_LOG2 + 2,
            20 * BLOCKS_PER_DAY,
            2 * BLOCKS_PER_DAY,
        ),
        (
            "Hashrate falls back to the start",
            START_HASHRATE_LOG2,
            12 * BLOCKS_PER_DAY,
            BLOCKS_PER_DAY,
        ),
    ];

    println!("SCS Coin difficulty simulation. Private testnet rules, modelled miner, no hashing.");
    println!("Blocks aim for 120 seconds. The target doubles or halves for each 2 days of drift.");
    println!("Block time is the mean of the last 100 blocks. Difficulty is relative to the start.");
    for (what, hashrate_log2, blocks, blocks_per_row) in phases {
        println!();
        println!("{what}:");
        println!("    day   height  block time  difficulty  ahead of schedule   coins issued");
        for block in 1..=blocks {
            let target = context.required_target();
            clock += solve_time(target, hashrate_log2);
            let timestamp = GENESIS_TIME + u64::try_from(clock >> 16).expect("clock fits");
            let height = context.tip_height() + 1;
            // The validating node's clock reads the time the block was found.
            context
                .accept(BlockTime { height, timestamp }, timestamp)
                .expect("block");
            ledger.apply(supply(height)).expect("supply");
            timestamps.push(timestamp);
            if block % blocks_per_row != 0 {
                continue;
            }

            let day_tenths = (timestamp - GENESIS_TIME) / 8_640;
            let block_time = (timestamp - timestamps[timestamps.len() - 101]) / 100;
            let difficulty = difficulty_thousandths(context.required_target());
            let ahead = -context
                .rule()
                .drift_seconds(height, timestamp)
                .expect("drift");
            let ahead_tenths = (ahead * 10 / 3_600).unsigned_abs();
            let ahead = format!(
                "{}{}.{}",
                if ahead < 0 { "-" } else { "" },
                ahead_tenths / 10,
                ahead_tenths % 10
            );
            println!(
                "{:>5}.{} {:>8} {:>9} s {:>7}.{:03} {:>16} h {:>14}",
                day_tenths / 10,
                day_tenths % 10,
                height,
                block_time,
                difficulty / 1_000,
                difficulty % 1_000,
                ahead,
                ledger.issued().get() / ATOMIC_PER_COIN,
            );
        }
    }
}
