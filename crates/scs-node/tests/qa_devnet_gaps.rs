//! QA (SCS Coin QA, 17 Dec 2026): adversarial devnet cases that #49's own
//! suite does not cover. Test-only. Private testnet only.
//!
//! Same harness shape as devnet_adversarial.rs: check the ledger delta,
//! append the devnet header, then apply. The header hasher is a fixed 32
//! bytes and the target is the trivial testnet target, so nothing here
//! builds a RandomX cache. The real scs-devnet binary is exercised from
//! crates/scs-miner/tests/qa_devnet_rpc_abuse.rs.
//!
//! Reorg depth and coinbase maturity are PROVISIONAL (B-N6, maturity 60).
//! Tests named qa_gap_* pass today and record a gap; each names the finding
//! it tracks.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use scs_crypto::pq::circuit_hash;
use scs_crypto::pq::note::{self, NoteOpening};
use scs_crypto::pq::spend::{self, decode_canonical};
use scs_emission::network::TESTNET_NETWORK_ID;
use scs_emission::{Atomic, Schedule};
use scs_ledger::journal::Tail;
use scs_ledger::{
    BlockDelta, ChainRollback, JointRollback, LedgerError, LedgerState, LedgerStore, ReorgProof,
    Root, Spend,
};
use scs_node::shielded::rollback_together_with_store;
use scs_node::timestamp::median_time_past;
use scs_node::{
    rollback_together, BlockSupply, Chain, ChainError, ChainParams, CoinbaseFeeRule, ContextError,
    DevnetServer, DevnetState, DevnetStateError, HeaderHasher, SupplyLedger, TimestampError,
};
use scs_wallet::seed::MasterSeed;
use scs_wallet::WalletKeys;
use zeroize::Zeroizing;

use common::{cm, nf, params, TempDir, TestHash};

struct ZeroHash;

impl HeaderHasher for ZeroHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0u8; 32])
    }
}

const GENESIS: u64 = 1_700_000_000;
const FUTURE_LIMIT: u64 = 7_200;

fn empty(height: u64) -> BlockDelta {
    BlockDelta {
        height,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![],
    }
}

fn spend_of(height: u64, nullifier: scs_ledger::Nullifier, anchor: Root) -> BlockDelta {
    BlockDelta {
        height,
        spends: vec![Spend { nullifier, anchor }],
        commitments: vec![],
        coinbase: vec![],
    }
}

fn submit(
    chain: &mut Chain,
    ledger: &mut LedgerState<TestHash>,
    delta: BlockDelta,
    now: u64,
) -> Result<(), LedgerError> {
    ledger.check(&delta)?;
    let built = chain.template(now).expect("template");
    assert_eq!(built.header().height, delta.height);
    chain
        .accept_solved(&built.header_bytes(), &mut ZeroHash, now)
        .expect("header");
    ledger.apply(delta).expect("apply after check");
    Ok(())
}

fn rollback_both(chain: &mut Chain, ledger: &mut LedgerState<TestHash>, depth: u64) {
    rollback_together(chain, ledger, depth).expect("joint rollback");
}

/// A minimal `ChainRollback` for the journal-only tests: it tracks a height
/// and consumes the `ReorgProof` it is handed. From #49 a951b79 the proof is
/// not `Clone` or `Copy` and `LedgerStore::undo_tip` is crate-private, so
/// the only way to move a `LedgerStore` back is
/// `scs_ledger::rollback_together_with_store` with a chain like this one.
#[derive(Clone)]
struct Tip {
    limit: u64,
    height: u64,
}

impl ChainRollback for Tip {
    type Error = &'static str;
    fn reorg_depth(&self) -> u64 {
        self.limit
    }
    fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), Self::Error> {
        let _consumed = proof;
        self.height = self.height.checked_sub(depth).ok_or("past genesis")?;
        Ok(())
    }
}

/// A `Tip` that matches `store`: same limit, same next height.
fn tip_for(store: &LedgerStore<TestHash>) -> Tip {
    Tip {
        limit: store.state().max_reorg_depth(),
        height: store.state().next_height(),
    }
}

/// Roll `store` back by `depth` through the public joint entry.
fn store_rollback(store: &mut LedgerStore<TestHash>, depth: u64) -> [u8; 32] {
    let mut tip = tip_for(store);
    scs_ledger::rollback_together_with_store(&mut tip, store, depth).expect("joint rollback");
    assert_eq!(
        tip.height,
        store.state().next_height(),
        "chain and journal split"
    );
    store.state().state_digest()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn exchange(addr: SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream.write_all(request).expect("write");
    let mut buf = Vec::new();
    let _ = stream.read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn post(addr: SocketAddr, path: &str, body: &str) -> String {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    exchange(addr, request.as_bytes())
}

fn tip(addr: SocketAddr) -> String {
    exchange(addr, b"GET /tip HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
}

// ---------------------------------------------------------------------------
// Cases 1 and 2: maturity 60, reorged-out coinbase, fork-only anchor.
// ---------------------------------------------------------------------------

/// G1. A root that existed only on the dropped fork is not an anchor on the
/// new chain.
#[test]
fn qa_an_anchor_from_the_dropped_fork_is_refused_after_reorg() {
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(4)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, 4, None)).unwrap();
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![cm(1)],
            coinbase: vec![],
        })
        .unwrap();
    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 1,
            spends: vec![],
            commitments: vec![cm(2)],
            coinbase: vec![],
        },
        GENESIS + 30,
    )
    .unwrap();
    let fork_root = ledger.root();
    rollback_both(&mut chain, &mut ledger, 1);
    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 1,
            spends: vec![],
            commitments: vec![cm(3)],
            coinbase: vec![],
        },
        GENESIS + 45,
    )
    .unwrap();
    assert_ne!(ledger.root(), fork_root);
    assert_eq!(
        ledger.check(&spend_of(2, nf(9), fork_root)),
        Err(LedgerError::UnknownAnchor(fork_root))
    );
}

/// G2. A coinbase that matured and was spent on the dropped fork does not
/// exist on the new chain: its anchor is refused and its nullifier is free.
#[test]
fn qa_a_matured_coinbase_reorged_out_cannot_be_spent() {
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(4)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, 4, None)).unwrap();
    ledger.apply(empty(0)).unwrap();
    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 1,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(7)],
        },
        GENESIS + 30,
    )
    .unwrap();
    submit(&mut chain, &mut ledger, empty(2), GENESIS + 60).unwrap();
    assert_eq!(ledger.commitment_count(), 1);
    let mature_root = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        spend_of(3, nf(1), mature_root),
        GENESIS + 90,
    )
    .unwrap();
    assert!(ledger.is_spent(&nf(1)));
    rollback_both(&mut chain, &mut ledger, 3);
    assert_eq!(ledger.commitment_count(), 0);
    assert!(!ledger.is_spent(&nf(1)));
    submit(&mut chain, &mut ledger, empty(1), GENESIS + 100).unwrap();
    submit(&mut chain, &mut ledger, empty(2), GENESIS + 130).unwrap();
    assert_eq!(
        ledger.commitment_count(),
        0,
        "the reorged-out coinbase must not re-mature"
    );
    assert_eq!(
        ledger.check(&spend_of(3, nf(1), mature_root)),
        Err(LedgerError::UnknownAnchor(mature_root))
    );
}

/// G4. Default provisional maturity (60) through the devnet harness:
/// a block-0 coinbase cannot be spent at height 59 and can be at 60.
#[test]
fn qa_default_maturity_sixty_through_the_devnet_harness() {
    let maturity = scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS;
    assert_eq!(maturity, 60);
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(4)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(maturity, 4, None)).unwrap();
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(5)],
        })
        .unwrap();
    for h in 1..maturity - 1 {
        submit(&mut chain, &mut ledger, empty(h), GENESIS + 30 * h).unwrap();
        assert_eq!(ledger.commitment_count(), 0, "queued at {h}");
    }
    // The next block is h + 59: it would insert the note; it cannot spend it.
    let mut probe = ledger.clone();
    probe.apply(empty(maturity - 1)).unwrap();
    let inserted = probe.root();
    assert_eq!(
        ledger.check(&spend_of(maturity - 1, nf(1), inserted)),
        Err(LedgerError::UnknownAnchor(inserted))
    );
    submit(
        &mut chain,
        &mut ledger,
        empty(maturity - 1),
        GENESIS + 30 * (maturity - 1),
    )
    .unwrap();
    assert_eq!(ledger.commitment_count(), 1);
    assert_eq!(ledger.root(), inserted);
    submit(
        &mut chain,
        &mut ledger,
        spend_of(maturity, nf(1), inserted),
        GENESIS + 30 * maturity,
    )
    .unwrap();
    assert!(ledger.is_spent(&nf(1)));
    assert_eq!(chain.tip_height(), maturity);
}

// ---------------------------------------------------------------------------
// Case 3: chain and ledger rollback depth (#49 M1).
// ---------------------------------------------------------------------------

/// Invariant for #49 M1: a node's chain and ledger never end at different
/// heights after a rollback. Either both move by the requested depth or
/// neither moves. Goes through the public reorg entry only
/// (`scs_node::rollback_together` and `DevnetState`); `Chain::rollback`
/// and `LedgerState::undo_tip` are crate-private from #49 916c7c5. The depth
/// is PROVISIONAL (B-N6).
#[test]
fn qa_chain_and_ledger_cannot_drift_apart_on_rollback() {
    // The original M1 shape: chain limit 4, ledger limit 2. Refused, and
    // neither side moves.
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(4)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, 2, None)).unwrap();
    ledger.apply(empty(0)).unwrap();
    for h in 1..=3u64 {
        submit(&mut chain, &mut ledger, empty(h), GENESIS + 30 * h).unwrap();
    }
    let before = (
        chain.tip_id(),
        chain.tip_height(),
        chain.issued(),
        ledger.state_digest(),
        ledger.next_height(),
    );
    assert_eq!(
        rollback_together(&mut chain, &mut ledger, 3),
        Err(DevnetStateError::SplitLimit {
            chain: 4,
            ledger: 2
        })
    );
    assert_eq!(
        (
            chain.tip_id(),
            chain.tip_height(),
            chain.issued(),
            ledger.state_digest(),
            ledger.next_height(),
        ),
        before,
        "a refused rollback moved one side"
    );

    // One shared limit of 3 over 4 blocks.
    let mut state = DevnetState::open(GENESIS, TestHash, params(2, 3, None), 3).unwrap();
    state.apply_genesis(empty(0)).unwrap();
    for h in 1..=4u64 {
        let now = GENESIS + 30 * h;
        let bytes = state.chain().template(now).unwrap().header_bytes();
        state
            .accept_solved(&bytes, &mut ZeroHash, now, empty(h))
            .unwrap();
        assert_eq!(state.ledger().next_height(), state.chain().tip_height() + 1);
    }
    let tip = (state.chain().tip_id(), state.ledger().state_digest());
    assert_eq!(
        state.rollback(4),
        Err(DevnetStateError::TooDeep { depth: 4, max: 3 })
    );
    assert_eq!(
        (state.chain().tip_id(), state.ledger().state_digest()),
        tip,
        "a rollback past the shared limit moved one side"
    );
    state.rollback(3).expect("inside the shared limit");
    assert_eq!(state.chain().tip_height(), 1);
    assert_eq!(
        state.ledger().next_height(),
        state.chain().tip_height() + 1,
        "chain tip {} but ledger next height {}: chain and ledger drifted",
        state.chain().tip_height(),
        state.ledger().next_height()
    );

    // Nothing left to undo: refused, and neither side moves.
    let tip = (state.chain().tip_id(), state.ledger().state_digest());
    assert!(state.rollback(1).is_err());
    assert_eq!((state.chain().tip_id(), state.ledger().state_digest()), tip);
}

/// Case 3b. A ledger rollback past max_reorg_depth is refused and leaves the
/// state, nullifiers and height exactly as they were.
#[test]
fn qa_ledger_rollback_past_max_reorg_depth_is_refused_without_moving() {
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(2)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, 2, None)).unwrap();
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![cm(1)],
            coinbase: vec![],
        })
        .unwrap();
    let anchor = ledger.root();
    for h in 1..=4u8 {
        let delta = BlockDelta {
            height: u64::from(h),
            spends: vec![Spend {
                nullifier: nf(u32::from(h)),
                anchor,
            }],
            commitments: vec![cm(10 + h)],
            coinbase: vec![],
        };
        submit(&mut chain, &mut ledger, delta, GENESIS + 30 * u64::from(h)).unwrap();
    }
    assert_eq!(ledger.undo_depth(), 2);
    rollback_together(&mut chain, &mut ledger, 2).expect("inside the limit");
    let digest = ledger.state_digest();
    let tip = chain.tip_id();
    assert_eq!(ledger.next_height(), 3);
    assert_eq!(
        rollback_together(&mut chain, &mut ledger, 1),
        Err(DevnetStateError::Ledger(LedgerError::NothingToUndo))
    );
    assert_eq!(ledger.state_digest(), digest);
    assert_eq!(chain.tip_id(), tip);
    assert_eq!(ledger.next_height(), 3);
    assert!(ledger.is_spent(&nf(2)));
    assert!(!ledger.is_spent(&nf(3)));
    assert!(!ledger.is_spent(&nf(4)));
}

/// G5. A rollback request of u64::MAX is refused without moving anything.
#[test]
fn qa_huge_rollback_is_refused() {
    let mut chain =
        Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(u64::MAX)).unwrap();
    let now = GENESIS + 30;
    let b = chain.template(now).unwrap().header_bytes();
    chain.accept_solved(&b, &mut ZeroHash, now).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, u64::MAX, None)).unwrap();
    ledger.apply(empty(0)).unwrap();
    ledger.apply(empty(1)).unwrap();
    assert!(rollback_together(&mut chain, &mut ledger, u64::MAX).is_err());
    assert_eq!(chain.tip_height(), 1);
    assert_eq!(ledger.next_height(), 2);
}

// ---------------------------------------------------------------------------
// Case 4: supply rollback with fees and burns.
// ---------------------------------------------------------------------------

fn supply_block(height: u64, fees: u128, burned: u128) -> BlockSupply {
    let fee = Atomic::new(fees);
    BlockSupply {
        height,
        coinbase: Schedule::proposed()
            .expected_coinbase(height, fee)
            .expect("coinbase"),
        fees: fee,
        burned: Atomic::new(burned),
    }
}

fn walk(blocks: &[(u64, u128, u128)]) -> SupplyLedger {
    let mut ledger = SupplyLedger::with_fee_rule(CoinbaseFeeRule::SubsidyPlusFees);
    for &(h, f, b) in blocks {
        ledger.apply(supply_block(h, f, b)).expect("walk");
    }
    ledger
}

/// Devnet blocks carry zero fees and burns, so the chain cannot show a fee
/// or burn rollback. This drives the supply ledger the way Chain::rollback
/// does (restore the parent's snapshot) with non-zero fees and burns on the
/// dropped fork, and checks the result equals a fresh walk of the new fork.
#[test]
fn qa_supply_rollback_with_fees_and_burns_matches_a_fresh_walk() {
    let base = [(0, 0, 0), (1, 5, 0)];
    let mut live = walk(&base);
    let snapshot = live.clone();
    live.apply(supply_block(2, 11, 3)).expect("fork A 2");
    live.apply(supply_block(3, 0, 7)).expect("fork A 3");
    let fork_a = live.clone();
    assert_eq!(fork_a, walk(&[(0, 0, 0), (1, 5, 0), (2, 11, 3), (3, 0, 7)]));

    live = snapshot.clone();
    live.apply(supply_block(2, 2, 0)).expect("fork B 2");
    live.apply(supply_block(3, 0, 0)).expect("fork B 3");
    let fresh = walk(&[(0, 0, 0), (1, 5, 0), (2, 2, 0), (3, 0, 0)]);
    assert_eq!(live, fresh);
    assert_eq!(live.burned(), fresh.burned());
    assert_eq!(live.supply(), fresh.supply());
    assert_ne!(fork_a.burned(), live.burned(), "fork A burned 10");
    assert_ne!(fork_a.supply(), live.supply());
}

/// Case 4b and the difficulty half of case 8. A fork with different block
/// times has a different ASERT target at the same height; rolling it back
/// restores the tip, issued supply and the next template byte for byte, and
/// the replacement fork matches a chain walked fresh from genesis.
#[test]
fn qa_chain_supply_and_difficulty_restore_exactly_across_rollback() {
    let mut state = DevnetState::open(GENESIS, TestHash, params(2, 8, None), 8).unwrap();
    state.apply_genesis(empty(0)).unwrap();
    let mine = |chain: &mut Chain, now: u64| {
        let b = chain.template(now).unwrap().header_bytes();
        chain.accept_solved(&b, &mut ZeroHash, now).unwrap();
    };
    let mine_state = |state: &mut DevnetState<TestHash>, now: u64| {
        let b = state.chain().template(now).unwrap().header_bytes();
        let h = state.chain().tip_height() + 1;
        state
            .accept_solved(&b, &mut ZeroHash, now, empty(h))
            .unwrap();
    };
    for h in 1..=3u64 {
        mine_state(&mut state, GENESIS + 120 * h);
    }
    let probe = GENESIS + 480;
    let before = (
        state.chain().tip_id(),
        state.chain().issued(),
        state.chain().template(probe).unwrap().header_bytes(),
    );

    // Fork A: four blocks one second apart (harder target).
    for i in 1..=4u64 {
        mine_state(&mut state, GENESIS + 360 + i);
    }
    let fork_a_target = state
        .chain()
        .template(GENESIS + 365)
        .unwrap()
        .header()
        .target;
    state.rollback(4).unwrap();
    assert_eq!(
        (
            state.chain().tip_id(),
            state.chain().issued(),
            state.chain().template(probe).unwrap().header_bytes()
        ),
        before
    );

    // Fork B: four blocks ten minutes apart.
    let fork_b: Vec<u64> = (1..=4u64).map(|i| GENESIS + 360 + 600 * i).collect();
    for &t in &fork_b {
        mine_state(&mut state, t);
    }
    let chain = state.chain();
    let mut fresh = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(8)).unwrap();
    for h in 1..=3u64 {
        mine(&mut fresh, GENESIS + 120 * h);
    }
    for &t in &fork_b {
        mine(&mut fresh, t);
    }
    let next = GENESIS + 360 + 600 * 5;
    assert_eq!(chain.tip_id(), fresh.tip_id());
    assert_eq!(chain.issued(), fresh.issued());
    assert_eq!(
        chain.template(next).unwrap().header_bytes(),
        fresh.template(next).unwrap().header_bytes()
    );
    assert_ne!(
        fork_a_target,
        chain.template(next).unwrap().header().target,
        "the two forks must disagree on difficulty for this test to mean anything"
    );
}

// ---------------------------------------------------------------------------
// Case 8: timestamp and median-time-past manipulation.
// ---------------------------------------------------------------------------

/// A solved header whose timestamp equals the median time past, or is past
/// the 7,200 s future limit, is refused before hashing and does not move the
/// chain. The boundary values (MTP + 1 and now + 7,200) are accepted.
#[test]
fn qa_mtp_equal_and_far_future_headers_are_refused_without_moving_the_chain() {
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS)).unwrap();
    let mut times = vec![GENESIS];
    for h in 1..=4u64 {
        let now = GENESIS + 100 * h;
        let b = chain.template(now).unwrap().header_bytes();
        chain.accept_solved(&b, &mut ZeroHash, now).unwrap();
        times.push(now);
    }
    let mtp = median_time_past(&times).expect("mtp");
    let now = GENESIS + 500;
    let built = chain.template(now).unwrap();
    let tip = (chain.tip_height(), chain.tip_id(), chain.issued());

    let mut header = *built.header();
    header.timestamp = mtp;
    assert_eq!(
        chain.accept_solved(&header.encode(), &mut ZeroHash, now),
        Err(ChainError::Context(ContextError::Timestamp(
            TimestampError::NotAfterMedianTimePast {
                timestamp: mtp,
                median_time_past: mtp,
            }
        )))
    );
    header.timestamp = now + FUTURE_LIMIT + 1;
    assert_eq!(
        chain.accept_solved(&header.encode(), &mut ZeroHash, now),
        Err(ChainError::Context(ContextError::Timestamp(
            TimestampError::TooFarAhead {
                timestamp: now + FUTURE_LIMIT + 1,
                latest: now + FUTURE_LIMIT,
            }
        )))
    );
    header.timestamp = 0;
    assert!(chain
        .accept_solved(&header.encode(), &mut ZeroHash, now)
        .is_err());
    header.timestamp = u64::MAX;
    assert!(chain
        .accept_solved(&header.encode(), &mut ZeroHash, now)
        .is_err());
    assert_eq!((chain.tip_height(), chain.tip_id(), chain.issued()), tip);

    header.timestamp = mtp + 1;
    assert!(chain
        .accept_solved(&header.encode(), &mut ZeroHash, now)
        .is_ok());
    assert_eq!(chain.tip_height(), tip.0 + 1);

    let mut next = *chain.template(now).unwrap().header();
    next.timestamp = now + FUTURE_LIMIT;
    chain
        .accept_solved(&next.encode(), &mut ZeroHash, now)
        .expect("the future limit itself is allowed");
    assert_eq!(chain.tip_height(), tip.0 + 2);
}

// ---------------------------------------------------------------------------
// Case 5: non-canonical nullifier alias through the devnet RPC path.
// ---------------------------------------------------------------------------

fn alias_nullifier_hex() -> String {
    let mut canonical = [0u8; 32];
    canonical[..4].copy_from_slice(&1u32.to_le_bytes());
    let alias = spend::noncanonical_alias(&canonical).expect("alias fits");
    assert_ne!(alias, canonical);
    hex(&alias)
}

/// Highest layer available today: /submit takes headers only, so alias bytes
/// posted there are refused as a malformed header and the tip does not move.
/// The ledger-level alias check is #49's a_koalabear_alias_cannot_spend_*.
#[test]
fn qa_alias_nullifier_bytes_posted_to_devnet_submit_do_not_move_the_tip() {
    let chain = Chain::open(ChainParams::devnet_only(unix_now() - 120)).unwrap();
    let server =
        DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || Ok(ZeroHash)).unwrap();
    let alias = alias_nullifier_hex();
    let response = post(server.addr(), "/submit", &alias);
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(response.contains("header is 32 bytes"), "{response}");
    let response = post(
        server.addr(),
        "/submit",
        &format!("blob = \"{alias}\"\nnullifier = \"{alias}\"\n"),
    );
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    assert!(tip(server.addr()).contains("height=0"));
}

/// Invariant for #49 M1: the devnet RPC must expose a spend path and refuse
/// a non-canonical nullifier alias on it with an explicit error. POST /spend
/// landed in #49 59bef7a.
#[test]

fn qa_devnet_rpc_refuses_a_noncanonical_nullifier_spend() {
    let chain = Chain::open(ChainParams::devnet_only(unix_now() - 120)).unwrap();
    let server =
        DevnetServer::start("127.0.0.1:0".parse().unwrap(), chain, || Ok(ZeroHash)).unwrap();
    let alias = alias_nullifier_hex();
    let body = format!(
        "nullifier = \"{alias}\"\nanchor = \"{}\"\n",
        hex(&[0u8; 32])
    );
    let response = post(server.addr(), "/spend", &body);
    assert!(
        response.starts_with("HTTP/1.1 400") && response.contains("non-canonical"),
        "expected an explicit non-canonical refusal from a spend RPC, got: {response}"
    );
}

// ---------------------------------------------------------------------------
// Cases 6 and 7: encrypted notes carried with blocks and found by scanning.
// ---------------------------------------------------------------------------

/// One shielded output as a block body would carry it.
struct Output {
    kem: Vec<u8>,
    wire: Vec<u8>,
    commitment: [u8; 32],
}

fn sealed_output(
    to: &WalletKeys,
    value: u128,
    seed: u8,
    network: &[u8],
    version: u8,
) -> (Output, NoteOpening) {
    let (kem, shared) = to.receive_key(0).encapsulation_key().encapsulate();
    let rho_bytes = [seed; 32];
    let rcm_bytes = [seed.wrapping_add(1); 32];
    let opening = NoteOpening::new(value, &rho_bytes, &rcm_bytes);
    let material = to.spend_material();
    let commitment = circuit_hash::note_commitment(
        &circuit_hash::owner_key(material.sk()),
        value,
        &decode_canonical(&rho_bytes).expect("rho"),
        &decode_canonical(&rcm_bytes).expect("rcm"),
    )
    .expect("commitment");
    let aad = note::note_aad(&kem, &commitment, network, version).expect("network id");
    let ciphertext = note::seal(&shared, &opening, &aad).expect("seal");
    (
        Output {
            kem: kem.as_bytes().to_vec(),
            wire: ciphertext.as_bytes().to_vec(),
            commitment,
        },
        opening,
    )
}

fn scan_chain(wallet: &WalletKeys, bodies: &[Vec<Output>]) -> Vec<(usize, u128)> {
    let mut found = Vec::new();
    for (height, body) in bodies.iter().enumerate() {
        for output in body {
            if let Some(opening) = wallet.scan_output(&output.kem, &output.wire, &output.commitment)
            {
                found.push((height, opening.value()));
            }
        }
    }
    found
}

/// A note mined in block 1 is found by scanning the stored block bodies,
/// not local variables. Block 2 carries a ciphertext transplanted onto a
/// different commitment, a wrong-network note, a wrong-version note and a
/// note for another wallet: the scan skips all four. After a reorg drops
/// both blocks, a rescan of the surviving chain finds nothing.
///
/// Devnet headers commit only to the devnet coinbase (#49 M1: no
/// transactions in blocks), so the body travels beside the header here.
#[test]
fn qa_mined_note_is_found_by_scanning_and_transplants_are_skipped() {
    let wallet = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([9; 32])));
    let other = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([8; 32])));
    let net = TESTNET_NETWORK_ID.as_bytes();

    let (a, opening_a) = sealed_output(&wallet, 1_000, 3, net, note::VERSION);
    let (b, _) = sealed_output(&wallet, 2_000, 5, net, note::VERSION);
    let transplant = Output {
        kem: a.kem.clone(),
        wire: a.wire.clone(),
        commitment: b.commitment,
    };
    let (wrong_net, _) = sealed_output(&wallet, 3_000, 7, b"scs-testnet-0", note::VERSION);
    let (wrong_ver, _) = sealed_output(&wallet, 4_000, 9, net, note::VERSION + 1);
    let (foreign, _) = sealed_output(&other, 5_000, 11, net, note::VERSION);

    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(4)).unwrap();
    let mut ledger = LedgerState::new(TestHash, params(2, 4, None)).unwrap();
    ledger.apply(empty(0)).unwrap();
    let mut bodies: Vec<Vec<Output>> = vec![vec![]];

    let delta_of = |height: u64, body: &[Output]| BlockDelta {
        height,
        spends: vec![],
        commitments: body
            .iter()
            .map(|o| scs_ledger::NoteCommitment::from_bytes(o.commitment))
            .collect(),
        coinbase: vec![],
    };
    let body1 = vec![a];
    submit(&mut chain, &mut ledger, delta_of(1, &body1), GENESIS + 30).unwrap();
    bodies.push(body1);
    let body2 = vec![transplant, wrong_net, wrong_ver, foreign];
    submit(&mut chain, &mut ledger, delta_of(2, &body2), GENESIS + 60).unwrap();
    bodies.push(body2);
    assert_eq!(ledger.commitment_count(), 5);
    assert_eq!(bodies.len() as u64, chain.tip_height() + 1);

    assert_eq!(scan_chain(&wallet, &bodies), vec![(1, opening_a.value())]);
    let got = wallet
        .scan_output(
            &bodies[1][0].kem,
            &bodies[1][0].wire,
            &bodies[1][0].commitment,
        )
        .expect("ours");
    assert_eq!(got.rho(), opening_a.rho());
    assert_eq!(got.rcm(), opening_a.rcm());
    assert_eq!(scan_chain(&other, &bodies), vec![(2, 5_000)]);

    rollback_both(&mut chain, &mut ledger, 2);
    bodies.truncate(1);
    assert_eq!(ledger.commitment_count(), 0);
    submit(&mut chain, &mut ledger, empty(1), GENESIS + 90).unwrap();
    bodies.push(vec![]);
    assert!(scan_chain(&wallet, &bodies).is_empty());
}

// ---------------------------------------------------------------------------
// Case 10b: the journal-backed joint rollback (#49 a951b79).
// ---------------------------------------------------------------------------

fn submit_store(chain: &mut Chain, store: &mut LedgerStore<TestHash>, delta: BlockDelta, now: u64) {
    store.state().check(&delta).expect("check");
    let built = chain.template(now).expect("template");
    assert_eq!(built.header().height, delta.height);
    chain
        .accept_solved(&built.header_bytes(), &mut ZeroHash, now)
        .expect("header");
    store.commit_block(delta).expect("commit after check");
}

/// `scs_node::shielded::rollback_together_with_store` with the real devnet
/// `Chain` and an on-disk `LedgerStore`: every refusal leaves the chain tip,
/// the ledger digest and the journal file exactly as they were (including a
/// chain refusal after the depth checks passed, which exercises the restore
/// path), and a successful rollback moves all three and survives a reopen.
/// Depth limits are PROVISIONAL (B-N6).
#[test]
fn qa_store_rollback_with_the_devnet_chain_moves_all_three_or_none() {
    let dir = TempDir::new("qa-store-joint");
    let path = dir.file("ledger.journal");
    let p = params(2, 3, None);
    let (mut store, _) = LedgerStore::open(&path, TestHash, p).expect("open");
    let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(3)).unwrap();
    store.commit_block(empty(0)).unwrap();
    for h in 1..=4u64 {
        let delta = BlockDelta {
            height: h,
            spends: vec![],
            commitments: vec![cm(u8::try_from(h).unwrap())],
            coinbase: vec![],
        };
        submit_store(&mut chain, &mut store, delta, GENESIS + 30 * h);
    }
    let file_len = |path: &std::path::Path| std::fs::metadata(path).unwrap().len();
    let snapshot = |chain: &Chain, store: &LedgerStore<TestHash>| {
        (
            chain.tip_id(),
            chain.tip_height(),
            store.state().state_digest(),
            store.state().next_height(),
            file_len(&path),
        )
    };
    let before = snapshot(&chain, &store);
    assert_eq!((before.1, before.3), (4, 5));

    // Above the shared limit.
    assert_eq!(
        rollback_together_with_store(&mut chain, &mut store, 4),
        Err(DevnetStateError::TooDeep { depth: 4, max: 3 })
    );
    assert_eq!(snapshot(&chain, &store), before, "TooDeep moved something");

    // Split limits.
    let mut short = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(2)).unwrap();
    assert_eq!(
        rollback_together_with_store(&mut short, &mut store, 1),
        Err(DevnetStateError::SplitLimit {
            chain: 2,
            ledger: 3
        })
    );
    assert_eq!(
        snapshot(&chain, &store),
        before,
        "SplitLimit moved something"
    );

    // The chain refuses after the depth checks pass: a chain with only one
    // block above genesis against a journal that can undo three. The ledger
    // and the journal must not move.
    let mut young = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(3)).unwrap();
    let built = young.template(GENESIS + 30).unwrap();
    young
        .accept_solved(&built.header_bytes(), &mut ZeroHash, GENESIS + 30)
        .unwrap();
    let young_tip = (young.tip_id(), young.tip_height());
    assert_eq!(
        rollback_together_with_store(&mut young, &mut store, 2),
        Err(DevnetStateError::Chain(ChainError::NothingToUndo))
    );
    assert_eq!((young.tip_id(), young.tip_height()), young_tip);
    assert_eq!(
        snapshot(&chain, &store),
        before,
        "chain refusal moved the journal"
    );

    // Success: all three move by two.
    rollback_together_with_store(&mut chain, &mut store, 2).expect("joint rollback");
    assert_eq!(chain.tip_height(), 2);
    assert_eq!(store.state().next_height(), 3);
    assert_eq!(store.state().commitment_count(), 2);
    assert!(file_len(&path) > before.4, "the undo is journalled");
    let digest = store.state().state_digest();
    drop(store);
    let (store, report) = LedgerStore::open(&path, TestHash, p).expect("reopen");
    assert_eq!(report.undos, 2);
    assert_eq!(report.tail, Tail::Clean);
    assert_eq!(store.state().state_digest(), digest);
    assert_eq!(store.state().next_height(), chain.tip_height() + 1);
}

/// Closed gap (was `qa_gap_store_rollback_is_not_crash_atomic`, L3 on #49
/// a951b79). From #49 28d8f00 a depth-3 `rollback_together_with_store` writes
/// ONE checksummed `KIND_UNDO_BATCH` journal record. This pins the positive
/// invariant: the rollback appends exactly one record (169 bytes, not three
/// 85-byte undos), a cut at EVERY byte inside it reopens to the untouched
/// pre-reorg state, and the whole record replays to the rolled-back state.
#[test]
fn qa_store_multi_block_rollback_is_crash_atomic() {
    let dir = TempDir::new("qa-store-crash");
    let path = dir.file("ledger.journal");
    let p = params(2, 4, None);
    let (mut store, _) = LedgerStore::open(&path, TestHash, p).expect("open");
    for h in 0..=4u64 {
        store.commit_block(empty(h)).unwrap();
    }
    let len0 = std::fs::metadata(&path).unwrap().len();
    let next0 = store.state().next_height();
    let digest0 = store.state().state_digest();
    let post = store_rollback(&mut store, 3);
    assert_eq!(store.state().next_height(), next0 - 3);
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    let len3 = bytes.len() as u64;
    // 4 len + 1 kind + 8 head tag + (4 count + 3 x (8 height + 32 digest)) + 32 link.
    assert_eq!(len3 - len0, 169, "one batch record, not three undo records");
    assert_ne!(len3 - len0, 3 * 85);

    // The complete record replays to the rolled-back state.
    let (store, report) = LedgerStore::open(&path, TestHash, p).expect("reopen full");
    assert_eq!(report.tail, Tail::Clean);
    assert_eq!(report.undos, 3);
    assert_eq!(store.state().next_height(), next0 - 3);
    assert_eq!(store.state().state_digest(), post);
    assert_ne!(post, digest0);
    drop(store);

    // A cut at every byte inside the record drops the whole rollback.
    let cut_path = dir.file("cut.journal");
    for cut in len0..len3 {
        std::fs::write(&cut_path, &bytes[..usize::try_from(cut).unwrap()]).unwrap();
        let (store, report) = LedgerStore::open(&cut_path, TestHash, p).expect("reopen cut");
        assert_eq!(report.undos, 0, "cut {cut} replayed part of the batch");
        assert_eq!(store.state().next_height(), next0, "cut {cut}");
        assert_eq!(store.state().state_digest(), digest0, "cut {cut}");
        if cut == len0 {
            assert_eq!(report.tail, Tail::Clean);
        } else {
            assert!(matches!(report.tail, Tail::Torn { .. }), "cut {cut}");
        }
    }

    // From a torn mid-record cut, finishing the reorg reaches the same state
    // as the uninterrupted run, and that state survives another reopen.
    let mid = len0 + (len3 - len0) / 2;
    std::fs::write(&cut_path, &bytes[..usize::try_from(mid).unwrap()]).unwrap();
    let (mut store, _) = LedgerStore::open(&cut_path, TestHash, p).expect("reopen mid");
    assert_eq!(store_rollback(&mut store, 3), post);
    drop(store);
    let (store, report) = LedgerStore::open(&cut_path, TestHash, p).expect("reopen finished");
    assert_eq!(report.tail, Tail::Clean);
    assert_eq!(report.undos, 3);
    assert_eq!(store.state().state_digest(), post);
}

/// A flipped bit anywhere in a batch record never yields a half-applied
/// reorg. Opening either fails, or lands on one of the whole checkpoints
/// (before the reorg, after it, or after a block committed on top of it).
/// With a block after the batch the batch is no longer the final record, so
/// damage inside it must not be quietly truncated away.
#[test]
fn qa_store_batch_record_damage_never_gives_a_partial_reorg() {
    let dir = TempDir::new("qa-store-batch-flip");
    let path = dir.file("ledger.journal");
    let p = params(2, 4, None);
    let (mut store, _) = LedgerStore::open(&path, TestHash, p).expect("open");
    for h in 0..=4u64 {
        store.commit_block(empty(h)).unwrap();
    }
    let len0 = usize::try_from(std::fs::metadata(&path).unwrap().len()).unwrap();
    let next0 = store.state().next_height();
    let digest0 = store.state().state_digest();
    let post = store_rollback(&mut store, 3);
    let len3 = usize::try_from(std::fs::metadata(&path).unwrap().len()).unwrap();
    let last = store.commit_block(empty(next0 - 3)).unwrap();
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    let checkpoints = [digest0, post, last];

    let flipped = dir.file("flipped.journal");
    let (mut refused, mut accepted) = (0usize, 0usize);
    for at in len0..len3 {
        for mask in [0x01u8, 0x80] {
            let mut damaged = bytes.clone();
            damaged[at] ^= mask;
            std::fs::write(&flipped, &damaged).unwrap();
            match LedgerStore::open(&flipped, TestHash, p) {
                Err(_) => refused += 1,
                Ok((store, _)) => {
                    accepted += 1;
                    let next = store.state().next_height();
                    assert!(
                        checkpoints.contains(&store.state().state_digest()),
                        "byte {at} mask {mask:#x} opened to a partial state at height {next}"
                    );
                }
            }
        }
    }
    assert!(
        refused > 0,
        "some damage must be refused ({accepted} accepted)"
    );
}

/// Depth edges of `rollback_together_with_store` leave the journal, the
/// ledger and the chain exactly as they were.
#[test]
fn qa_store_rollback_depth_edges_change_nothing() {
    let dir = TempDir::new("qa-store-depth");
    let path = dir.file("ledger.journal");
    let p = params(2, 4, None);
    let (mut store, _) = LedgerStore::open(&path, TestHash, p).expect("open");
    for h in 0..=1u64 {
        store.commit_block(empty(h)).unwrap();
    }
    let len = std::fs::metadata(&path).unwrap().len();
    let digest = store.state().state_digest();
    let head = store.journal_head();

    // Depth 0 is a no-op.
    let mut tip = tip_for(&store);
    scs_ledger::rollback_together_with_store(&mut tip, &mut store, 0).expect("zero");
    // Above the shared limit, and above what the ledger holds.
    let err = scs_ledger::rollback_together_with_store(&mut tip, &mut store, 5).unwrap_err();
    assert!(matches!(err, JointRollback::TooDeep { depth: 5, max: 4 }));
    let err = scs_ledger::rollback_together_with_store(&mut tip, &mut store, 3).unwrap_err();
    assert!(matches!(
        err,
        JointRollback::Ledger(LedgerError::NothingToUndo)
    ));
    assert_eq!(tip.height, store.state().next_height(), "chain moved");
    assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
    assert_eq!(store.state().state_digest(), digest);
    assert_eq!(store.journal_head(), head);
    drop(store);
    let (store, report) = LedgerStore::open(&path, TestHash, p).expect("reopen");
    assert_eq!((report.undos, report.tail), (0, Tail::Clean));
    assert_eq!(store.state().state_digest(), digest);
}

// ---------------------------------------------------------------------------
// Case 10: crash in the middle of a reorg.
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Op {
    Undo,
    Commit(BlockDelta),
}

fn run_op(store: &mut LedgerStore<TestHash>, op: &Op) -> [u8; 32] {
    match op {
        Op::Undo => store_rollback(store, 1),
        Op::Commit(delta) => store.commit_block(delta.clone()).expect("commit"),
    }
}

/// The journal is cut at every byte inside the reorg's records (two undos,
/// then two fork blocks), as a crash during each append would leave it.
/// Reopening always lands on the last whole record's state, reports a torn
/// tail exactly when the cut is inside a record, and finishing the reorg
/// from there reaches the same final state as the uninterrupted run.
///
/// The devnet chain itself is in memory and rebuilt from genesis on restart,
/// so only the ledger half can be checked here (#49 M1). Each undo goes
/// through `scs_ledger::rollback_together_with_store` (#49 a951b79) with a
/// depth of 1, so every record boundary is a joint checkpoint.
#[test]
fn qa_crash_mid_reorg_recovers_to_a_consistent_checkpoint() {
    let dir = TempDir::new("qa-midreorg");
    let path = dir.file("ledger.journal");
    let p = params(2, 4, None);
    let (mut store, _) = LedgerStore::open(&path, TestHash, p).expect("open");
    store
        .commit_block(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![cm(1)],
            coinbase: vec![cm(50)],
        })
        .unwrap();
    let a0 = store.state().root();
    for h in 1..=3u8 {
        store
            .commit_block(BlockDelta {
                height: u64::from(h),
                spends: vec![Spend {
                    nullifier: nf(u32::from(h)),
                    anchor: a0,
                }],
                commitments: vec![cm(10 + h)],
                coinbase: vec![cm(60 + h)],
            })
            .unwrap();
    }
    let ops = vec![
        Op::Undo,
        Op::Undo,
        Op::Commit(BlockDelta {
            height: 2,
            spends: vec![Spend {
                nullifier: nf(20),
                anchor: a0,
            }],
            commitments: vec![cm(99)],
            coinbase: vec![],
        }),
        Op::Commit(BlockDelta {
            height: 3,
            spends: vec![Spend {
                nullifier: nf(3),
                anchor: a0,
            }],
            commitments: vec![],
            coinbase: vec![cm(98)],
        }),
    ];
    let len = |path: &std::path::Path| std::fs::metadata(path).unwrap().len();
    let mut checkpoints = vec![(len(&path), store.state().state_digest())];
    for op in &ops {
        let digest = run_op(&mut store, op);
        assert_eq!(digest, store.state().state_digest());
        checkpoints.push((len(&path), digest));
    }
    let final_digest = checkpoints.last().unwrap().1;
    assert!(store.state().is_spent(&nf(20)));
    assert!(!store.state().is_spent(&nf(2)));
    drop(store);

    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len() as u64, checkpoints.last().unwrap().0);
    let cut_path = dir.file("cut.journal");
    let start = checkpoints[0].0;
    for cut in start..=bytes.len() as u64 {
        std::fs::write(&cut_path, &bytes[..usize::try_from(cut).unwrap()]).unwrap();
        let (mut store, report) =
            LedgerStore::open(&cut_path, TestHash, p).unwrap_or_else(|e| panic!("cut {cut}: {e}"));
        let index = checkpoints.iter().rposition(|(l, _)| *l <= cut).unwrap();
        let (at, digest) = checkpoints[index];
        assert_eq!(store.state().state_digest(), digest, "cut {cut}");
        if cut == at {
            assert_eq!(report.tail, Tail::Clean, "cut {cut}");
        } else {
            assert!(
                matches!(report.tail, Tail::Torn { .. }),
                "cut {cut}: {:?}",
                report.tail
            );
        }
        // Finishing the reorg is the expensive part; do it at every record
        // boundary, one byte after it, and on a stride in between.
        if cut == at || cut == at + 1 || (cut - start) % 37 == 0 {
            for op in &ops[index..] {
                run_op(&mut store, op);
            }
            assert_eq!(store.state().state_digest(), final_digest, "cut {cut}");
        }
        drop(store);
    }
}
