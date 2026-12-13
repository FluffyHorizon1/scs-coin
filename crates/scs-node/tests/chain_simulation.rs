//! The difficulty rule, the timestamp rules, and the supply ledger on one
//! simulated chain.
//!
//! Nothing is hashed here. The miner is a model: it finds each block after
//! exactly the expected number of hashes for the block's target, at a
//! hashrate the test sets. The model is integer arithmetic with no random
//! numbers, so every run gives the same chain.

use scs_emission::{Atomic, Schedule};
use scs_node::{BlockSupply, BlockTime, ChainContext, SupplyLedger, U256};

const GENESIS_TIME: u64 = 1_800_000_000;
const BLOCK_TIME: u64 = 120;
const HALF_LIFE: i128 = 172_800;

fn power_of_two(exponent: u32) -> U256 {
    U256::ONE.checked_shl(exponent).expect("below 2^256")
}

/// The low 64 bits of a value.
fn low_u64(value: U256) -> u64 {
    let bytes = value.to_be_bytes();
    let mut low = [0u8; 8];
    low.copy_from_slice(&bytes[24..]);
    u64::from_be_bytes(low)
}

/// A miner that finds each block after exactly the expected number of hashes.
struct Miner {
    /// Time since genesis, in units of 2^-16 seconds.
    clock: u128,
}

impl Miner {
    /// Mine one block at `target` with a hashrate of `2^hashrate_log2` hashes
    /// per 120 seconds, and return the time it is found.
    ///
    /// A block at target `2^(256 - hashrate_log2)` takes exactly 120 seconds.
    fn mine(&mut self, target: U256, hashrate_log2: u32) -> u64 {
        // A block takes 2^256 / target hashes on average. Write the target
        // as `top × 2^(bits - 64)`, with `top` its highest 64 bits. The time
        // in seconds is then
        //
        //   120 × 2^(256 - hashrate_log2) / target
        //     = 120 × 2^(320 - bits - hashrate_log2) / top
        //
        // and 16 more bits in the numerator keep the fraction of a second.
        let bits = target.bit_len();
        assert!(bits >= 64, "the model needs a target of 64 bits or more");
        let top = low_u64(target >> (bits - 64));
        let shift = 336 - bits - hashrate_log2;
        assert!(shift <= 120, "the model's numerator would not fit");
        self.clock += (120u128 << shift) / u128::from(top);
        GENESIS_TIME + u64::try_from(self.clock >> 16).expect("clock fits")
    }
}

#[test]
fn the_chain_settles_one_half_life_per_doubling_of_hashrate() {
    const BLOCKS_PER_PHASE: u64 = 30_000;

    let schedule = Schedule::proposed();
    let start = power_of_two(240);
    let mut context = ChainContext::testnet_genesis(GENESIS_TIME, start).expect("context");
    let mut ledger = SupplyLedger::new();
    ledger
        .apply(BlockSupply {
            height: 0,
            coinbase: schedule
                .expected_coinbase(0, Atomic::ZERO)
                .expect("premine"),
            fees: Atomic::ZERO,
            burned: Atomic::ZERO,
        })
        .expect("genesis supply");
    let mut miner = Miner { clock: 0 };
    let mut timestamps = vec![GENESIS_TIME];

    // The starting target suits a hashrate of 2^16 hashes per 120 seconds.
    // Each phase sets another hashrate, and names how many half-lives behind
    // its schedule the chain has to be for the target to suit it: one
    // half-life less for each doubling.
    let phases: [(u32, i128); 3] = [(18, -2), (19, -3), (15, 1)];

    for (hashrate_log2, half_lives_behind) in phases {
        let mut shortest = u64::MAX;
        let mut longest = 0;
        for _ in 0..BLOCKS_PER_PHASE {
            let timestamp = miner.mine(context.required_target(), hashrate_log2);
            let height = context.tip_height() + 1;
            let interval = timestamp - context.tip_timestamp();
            shortest = shortest.min(interval);
            longest = longest.max(interval);
            // The validating node's clock reads the time the block was found.
            context
                .accept(BlockTime { height, timestamp }, timestamp)
                .expect("block");
            ledger
                .apply(BlockSupply {
                    height,
                    coinbase: schedule
                        .expected_coinbase(height, Atomic::ZERO)
                        .expect("coinbase"),
                    fees: Atomic::ZERO,
                    burned: Atomic::ZERO,
                })
                .expect("supply");
            timestamps.push(timestamp);
        }

        // The phase ends at the fixed point, not near it.
        let tip = context.tip_height();
        assert_eq!(
            context.rule().drift_seconds(tip, context.tip_timestamp()),
            Ok(half_lives_behind * HALF_LIFE),
            "hashrate 2^{hashrate_log2}"
        );
        assert_eq!(context.required_target(), power_of_two(256 - hashrate_log2));
        let last = timestamps.len() - 1;
        assert_eq!(
            timestamps[last] - timestamps[last - 1_000],
            1_000 * BLOCK_TIME
        );

        // On the way there the block time never overshoots 120 seconds: it
        // approaches from the side the hashrate change pushed it to.
        if hashrate_log2 == 15 {
            // Sixteen times less hashrate than the phase before.
            assert_eq!((shortest, longest), (BLOCK_TIME, 16 * BLOCK_TIME));
        } else {
            assert_eq!(longest, BLOCK_TIME);
            assert!(shortest < BLOCK_TIME);
        }
    }

    let blocks = BLOCKS_PER_PHASE * 3;
    assert_eq!(context.tip_height(), blocks);
    assert_eq!(ledger.tip_height(), Some(blocks));
    assert_eq!(Ok(ledger.issued()), schedule.cumulative_issued(blocks));
    assert_eq!(ledger.supply(), ledger.issued());
}

/// `target / 2^230`, in parts per million.
fn parts_per_million(target: U256) -> u64 {
    let scaled = u128::from(low_u64(target >> 176)) * 1_000_000;
    u64::try_from(scaled >> 54).expect("close to one")
}

#[test]
fn one_timestamp_moves_the_next_target_by_a_bounded_amount() {
    let start = power_of_two(230);
    let mut context = ChainContext::testnet_genesis(GENESIS_TIME, start).expect("context");
    for height in 1..=1_000u64 {
        let timestamp = GENESIS_TIME + BLOCK_TIME * height;
        context
            .accept(BlockTime { height, timestamp }, timestamp)
            .expect("on-schedule block");
    }
    assert_eq!(parts_per_million(context.required_target()), 1_000_000);
    // The next block is found at once, by a miner free to pick its timestamp.
    let now = context.tip_timestamp();
    let next = |timestamp| BlockTime {
        height: 1_001,
        timestamp,
    };

    // The latest timestamp a node accepts is 7,200 seconds ahead of its
    // clock. That reads as a chain 7,080 seconds behind schedule, and
    // 2^(7080 / 172800) is 1.0288: the block after is 2.9% easier.
    let mut late = context.clone();
    assert!(late.accept(next(now + 7_201), now).is_err());
    late.accept(next(now + 7_200), now).expect("at the limit");
    assert_eq!(parts_per_million(late.required_target()), 1_028_884);

    // With the clock at block 1,001's place on the schedule, the limit reads
    // as the full 7,200 seconds behind. The rule's factor for that is
    // 67,461 / 65,536, slightly above 2^(7200 / 172800) = 1.029302.
    let mut at_limit = context.clone();
    let on_schedule = now + BLOCK_TIME;
    at_limit
        .accept(next(on_schedule + 7_200), on_schedule)
        .expect("at the limit");
    assert_eq!(
        at_limit.rule().drift_seconds(1_001, on_schedule + 7_200),
        Ok(7_200)
    );
    assert_eq!(
        at_limit.required_target(),
        U256::from_u64(67_461).checked_shl(214).expect("fits")
    );
    assert_eq!(parts_per_million(at_limit.required_target()), 1_029_373);

    // Doing it again on every block does not add up. Each timestamp is held
    // to the same limit against the clock, so the lead stays where it was.
    let mut clock = now;
    for height in 1_002..=1_100u64 {
        clock += BLOCK_TIME;
        let block = BlockTime {
            height,
            timestamp: clock + 7_200,
        };
        late.accept(block, clock).expect("at the limit again");
        assert_eq!(parts_per_million(late.required_target()), 1_028_884);
    }

    // The earliest timestamp is one second after the median time past. On a
    // steady chain the median is five blocks back, so that is 719 seconds
    // ahead of schedule and the block after is 0.29% harder.
    let mut early = context.clone();
    let earliest = context.median_time_past() + 1;
    assert_eq!(earliest, now - 599);
    assert!(early.accept(next(earliest - 1), now).is_err());
    early.accept(next(earliest), now).expect("after the median");
    assert_eq!(parts_per_million(early.required_target()), 997_138);
}

#[test]
fn held_back_timestamps_add_up_until_a_true_one_arrives() {
    let start = power_of_two(230);
    let mut context = ChainContext::testnet_genesis(GENESIS_TIME, start).expect("context");
    for height in 1..=1_000u64 {
        let timestamp = GENESIS_TIME + BLOCK_TIME * height;
        context
            .accept(BlockTime { height, timestamp }, timestamp)
            .expect("on-schedule block");
    }

    // Blocks still arrive every 120 seconds, but each one carries the
    // earliest timestamp the median rule allows. Unlike the latest timestamp,
    // this is not held to the clock, so the chain reads as further ahead of
    // schedule with every block, and every target is harder than the last.
    let mut clock = context.tip_timestamp();
    let mut previous = context.required_target();
    let checkpoints = [
        (1, 997_138),
        (10, 992_851),
        (100, 950_889),
        (1_000, 616_882),
        // Two days of blocks: about one half-life ahead.
        (1_440, 499_294),
    ];
    let mut checkpoint = checkpoints.iter().peekable();
    for held_back in 1..=1_440u64 {
        clock += BLOCK_TIME;
        let block = BlockTime {
            height: 1_000 + held_back,
            timestamp: context.median_time_past() + 1,
        };
        context.accept(block, clock).expect("earliest timestamp");
        let target = context.required_target();
        assert!(target < previous, "block {held_back}");
        previous = target;
        if let Some(&&(at, ppm)) = checkpoint.peek() {
            if at == held_back {
                assert_eq!(parts_per_million(target), ppm, "after {at} blocks");
                checkpoint.next();
            }
        }
    }
    assert!(checkpoint.next().is_none());

    // The target depends only on the tip's height and timestamp, so one
    // block with a true timestamp undoes all of it.
    clock += BLOCK_TIME;
    context
        .accept(
            BlockTime {
                height: 2_441,
                timestamp: clock,
            },
            clock,
        )
        .expect("true timestamp");
    assert_eq!(context.required_target(), start);
}

/// Mine on `chain` from `from` until `published`, holding the blocks back,
/// and return the chain as nodes see it once the blocks are published.
///
/// Each block is stamped `stamp(found)`, or one second after the median time
/// past if that is later. Every node validates the blocks when they are
/// published, so the future-time limit is held to that time.
fn publish_late(
    mut chain: ChainContext,
    from: u64,
    published: u64,
    stamp: impl Fn(u64) -> u64,
) -> ChainContext {
    let mut miner = Miner {
        clock: u128::from(from - GENESIS_TIME) << 16,
    };
    loop {
        let found = miner.mine(chain.required_target(), 16);
        if found > published {
            return chain;
        }
        let block = BlockTime {
            height: chain.tip_height() + 1,
            timestamp: stamp(found).max(chain.median_time_past() + 1),
        };
        chain
            .accept(block, published)
            .expect("valid when published");
    }
}

#[test]
fn a_chain_published_late_is_held_to_the_clock_when_it_is_published() {
    const HELD_BACK: u64 = 172_800;

    let start = power_of_two(240);
    let mut context = ChainContext::testnet_genesis(GENESIS_TIME, start).expect("context");
    for height in 1..=1_000u64 {
        let timestamp = GENESIS_TIME + BLOCK_TIME * height;
        context
            .accept(BlockTime { height, timestamp }, timestamp)
            .expect("on-schedule block");
    }
    let from = context.tip_timestamp();
    let published = from + HELD_BACK;

    // Two days of blocks by a miner at the hashrate the target suits. With
    // the times the blocks were found, that is two days of blocks.
    let found = publish_late(context.clone(), from, published, |found| found);
    assert_eq!(found.tip_height(), 1_000 + 1_440);
    assert_eq!(found.required_target(), start);

    // Stamped with the time they are published, the first blocks read as
    // two days behind schedule and make the blocks after them easier.
    let late = publish_late(context.clone(), from, published, |_| published);
    assert_eq!(late.tip_height(), 1_000 + 1_807);
    assert_eq!(
        late.rule().drift_seconds(late.tip_height(), published),
        Ok(-44_040)
    );
    // The 7,200 seconds the future-time limit allows come on top.
    let later = publish_late(context.clone(), from, published, |_| published + 6_600);
    assert_eq!(later.tip_height(), 1_000 + 1_839);
    assert!(later.tip_timestamp() <= published + 7_200);

    // The blocks came early, not in addition. The chain now reads as ahead
    // of schedule, so the targets stay harder until the schedule catches up,
    // and the same miner brings it back to the starting target.
    let mut chain = late;
    let mut miner = Miner {
        clock: u128::from(published - GENESIS_TIME) << 16,
    };
    for _ in 0..30_000 {
        let found = miner.mine(chain.required_target(), 16);
        let block = BlockTime {
            height: chain.tip_height() + 1,
            timestamp: found.max(chain.median_time_past() + 1),
        };
        chain.accept(block, found).expect("published as found");
    }
    // It stops two seconds ahead: the exponent division truncates, so the
    // rule reads that as on schedule.
    assert_eq!(
        chain
            .rule()
            .drift_seconds(chain.tip_height(), chain.tip_timestamp()),
        Ok(-2)
    );
    assert_eq!(chain.required_target(), start);
}
