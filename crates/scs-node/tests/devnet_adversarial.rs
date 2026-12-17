//! In-process adversarial cases for one devnet node and its shielded ledger.
//!
//! Timestamps and proof-of-work hashes are fixed. The target is the trivial
//! testnet target. Nothing here builds a RandomX cache.
//!
//! Rollback depth is whatever the test passes to `ChainParams::with_reorg_depth`
//! and `LedgerParams::max_reorg_depth`. **That depth is PROVISIONAL, pending
//! Finnian's decision on B-N6.** Coinbase maturity in these tests is 2. The
//! default 60 stays [`scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS`].

mod common;

use scs_crypto::pq::spend::{self, KOALABEAR_MODULUS};
use scs_emission::{Atomic, Schedule};
use scs_ledger::journal::Tail;
use scs_ledger::{
    BlockDelta, LedgerError, LedgerState, LedgerStore, Nullifier, Root, Spend, StoreError,
    TreeHasher, PROVISIONAL_COINBASE_MATURITY_BLOCKS,
};
use scs_node::{
    rollback_together, BlockSupply, Chain, ChainParams, CoinbaseFeeRule, DevnetStateError,
    HeaderHasher, SupplyLedger,
};

use common::{cm, nf, params, TempDir, TestHash};

struct ZeroHash;

impl HeaderHasher for ZeroHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0u8; 32])
    }
}

const GENESIS: u64 = 1_700_000_000;
const MATURITY: u64 = 2;
const REORG: u64 = 4;

fn chain(depth: u64) -> Chain {
    Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(depth)).expect("chain")
}

fn ledger(maturity: u64, depth: u64, max_age: Option<u64>) -> LedgerState<TestHash> {
    LedgerState::new(TestHash, params(maturity, depth, max_age)).expect("ledger")
}

fn empty(height: u64) -> BlockDelta {
    BlockDelta {
        height,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![],
    }
}

fn spend_of(height: u64, nullifier: Nullifier, anchor: Root) -> BlockDelta {
    BlockDelta {
        height,
        spends: vec![Spend { nullifier, anchor }],
        commitments: vec![],
        coinbase: vec![],
    }
}

/// Check `delta`, and only then append the devnet header and apply it.
/// A ledger error leaves both as they were.
fn submit(
    chain: &mut Chain,
    ledger: &mut LedgerState<TestHash>,
    delta: BlockDelta,
    now: u64,
) -> Result<[u8; 32], LedgerError> {
    let tip = chain.tip_height();
    let digest = ledger.state_digest();
    ledger.check(&delta)?;
    let built = chain.template(now).expect("template");
    assert_eq!(built.header().height, delta.height);
    let bytes = built.header_bytes();
    chain
        .accept_solved(&bytes, &mut ZeroHash, now)
        .expect("header");
    ledger.apply(delta).expect("apply after a passing check");
    assert_eq!(chain.tip_height(), tip + 1);
    assert_ne!(ledger.state_digest(), digest);
    Ok(chain.tip_id())
}

fn rejected(chain: &Chain, ledger: &LedgerState<TestHash>, delta: &BlockDelta) -> LedgerError {
    let before = (chain.tip_height(), chain.tip_id(), ledger.state_digest());
    let err = ledger.check(delta).expect_err("rejected");
    assert_eq!(
        (chain.tip_height(), chain.tip_id(), ledger.state_digest()),
        before
    );
    err
}

#[test]
fn default_maturity_stays_sixty_while_the_test_uses_two() {
    assert_eq!(PROVISIONAL_COINBASE_MATURITY_BLOCKS, 60);
    assert_eq!(
        scs_emission::network::COINBASE_MATURITY_BLOCKS,
        PROVISIONAL_COINBASE_MATURITY_BLOCKS
    );
    assert_ne!(MATURITY, PROVISIONAL_COINBASE_MATURITY_BLOCKS);
}

#[test]
fn a_second_spend_does_not_move_the_chain() {
    let mut chain = chain(REORG);
    let mut ledger = ledger(MATURITY, REORG, None);
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(1)],
        })
        .expect("coinbase");
    submit(&mut chain, &mut ledger, empty(1), GENESIS + 30).expect("insert");
    let anchor = ledger.root();
    let nullifier = nf(1);
    submit(
        &mut chain,
        &mut ledger,
        spend_of(2, nullifier, anchor),
        GENESIS + 60,
    )
    .expect("first spend");
    assert!(ledger.is_spent(&nullifier));
    let err = rejected(&chain, &ledger, &spend_of(3, nullifier, anchor));
    assert_eq!(err, LedgerError::NullifierAlreadySpent(nullifier));
    assert_eq!(chain.tip_height(), 2);

    let again = spend_of(3, nullifier, anchor);
    let mut duplicate = again.clone();
    duplicate.spends.push(Spend { nullifier, anchor });
    duplicate.height = 3;
    // The first of the two is already spent, so that is the error the check
    // reports. A block that names one nullifier twice is covered below on a
    // fresh nullifier.
    assert_eq!(
        ledger.check(&duplicate),
        Err(LedgerError::NullifierAlreadySpent(nullifier))
    );

    let fresh = nf(2);
    let mut twice = empty(3);
    twice.spends = vec![
        Spend {
            nullifier: fresh,
            anchor,
        },
        Spend {
            nullifier: fresh,
            anchor,
        },
    ];
    assert_eq!(
        rejected(&chain, &ledger, &twice),
        LedgerError::DuplicateNullifierInBlock(fresh)
    );
    assert!(!ledger.is_spent(&fresh));
}

#[test]
fn a_koalabear_alias_cannot_spend_the_canonical_nullifier() {
    let mut ledger = LedgerState::new(LimbHash, params(MATURITY, REORG, None)).expect("ledger");
    let canonical = limb_nullifier(1);
    let alias_bytes = spend::noncanonical_alias(canonical.as_bytes()).expect("alias fits");
    let alias = Nullifier::from_bytes(alias_bytes);
    assert!(LimbHash.is_canonical(canonical.as_bytes()));
    assert!(!LimbHash.is_canonical(alias.as_bytes()));
    assert_eq!(
        LimbHash.canonicalize(alias.as_bytes()),
        Some(*canonical.as_bytes())
    );
    assert_eq!(
        u32::from_le_bytes(alias_bytes[..4].try_into().unwrap()),
        1 + KOALABEAR_MODULUS
    );

    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![cm(1)],
            coinbase: vec![],
        })
        .expect("anchor");
    let anchor = ledger.root();
    let before = ledger.state_digest();
    assert_eq!(
        ledger.check(&spend_of(1, alias, anchor)),
        Err(LedgerError::NonCanonical("nullifier"))
    );
    assert_eq!(ledger.state_digest(), before);
    assert!(!ledger.is_spent(&alias));

    ledger
        .apply(spend_of(1, canonical, anchor))
        .expect("canonical spend");
    assert!(ledger.is_spent(&canonical));
    assert!(
        ledger.is_spent(&alias),
        "lookup uses the canonical encoding"
    );
    let spent = ledger.state_digest();
    assert_eq!(
        ledger.check(&spend_of(2, alias, anchor)),
        Err(LedgerError::NonCanonical("nullifier"))
    );
    assert_eq!(ledger.state_digest(), spent);
    assert_eq!(ledger.nullifier_count(), 1);
}

#[test]
fn unknown_and_stale_anchors_do_not_move_the_chain() {
    let mut chain = chain(REORG);
    let mut ledger = ledger(MATURITY, REORG, Some(1));
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![cm(1)],
            coinbase: vec![],
        })
        .expect("root");
    let anchor = ledger.root();
    let unknown = Root::from_bytes([9u8; 32]);
    assert_eq!(
        rejected(&chain, &ledger, &spend_of(1, nf(1), unknown)),
        LedgerError::UnknownAnchor(unknown)
    );
    assert_eq!(chain.tip_height(), 0);

    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 1,
            spends: vec![Spend {
                nullifier: nf(1),
                anchor,
            }],
            commitments: vec![cm(2)],
            coinbase: vec![],
        },
        GENESIS + 30,
    )
    .expect("age 1");
    assert_eq!(
        rejected(&chain, &ledger, &spend_of(2, nf(2), anchor)),
        LedgerError::AnchorTooOld {
            anchor,
            age: 2,
            max_age: 1,
        }
    );
    assert_eq!(chain.tip_height(), 1);
    let current = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        spend_of(2, nf(2), current),
        GENESIS + 60,
    )
    .expect("the new root is still in the window");
    assert_eq!(chain.tip_height(), 2);
}

#[test]
fn an_immature_coinbase_spend_does_not_move_the_chain() {
    let mut chain = chain(REORG);
    let mut ledger = ledger(MATURITY, REORG, None);
    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(7)],
        })
        .expect("coinbase");
    assert_eq!(ledger.commitment_count(), 0);

    let mut probe = ledger.clone();
    probe.apply(empty(1)).expect("insert");
    let inserted = probe.root();
    assert_eq!(
        rejected(&chain, &ledger, &spend_of(1, nf(1), inserted)),
        LedgerError::UnknownAnchor(inserted)
    );
    assert_eq!(chain.tip_height(), 0);
    assert!(!ledger.is_spent(&nf(1)));

    submit(&mut chain, &mut ledger, empty(1), GENESIS + 30).expect("h + 1 inserts");
    assert_eq!(ledger.commitment_count(), 1);
    let mature = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        spend_of(2, nf(1), mature),
        GENESIS + 60,
    )
    .expect("h + maturity");
    assert!(ledger.is_spent(&nf(1)));
    assert_eq!(chain.tip_height(), 2);
}

#[test]
fn torn_journal_tail_replays_and_a_bad_link_is_kept() {
    let dir = TempDir::new("journal");
    let path = dir.file("ledger.journal");
    let mut digests = Vec::new();
    {
        let (mut store, report) =
            LedgerStore::open(&path, TestHash, params(MATURITY, REORG, None)).expect("create");
        assert!(matches!(report.tail, Tail::Clean));
        for height in 0..3 {
            let digest = store.commit_block(empty(height)).expect("commit");
            digests.push(digest);
        }
        assert_eq!(store.state().state_digest(), digests[2]);
    }

    let original = std::fs::read(&path).expect("read");
    std::fs::write(&path, &original[..original.len() - 1]).expect("tear");
    {
        let (store, report) =
            LedgerStore::open(&path, TestHash, params(MATURITY, REORG, None)).expect("replay");
        match report.tail {
            Tail::Torn { discarded, .. } => assert!(discarded >= 1),
            Tail::Clean => panic!("a short tail must be reported torn"),
        }
        assert_eq!(report.blocks, 2);
        assert_eq!(store.state().state_digest(), digests[1]);
        assert!(std::fs::read(&path).expect("truncated").len() < original.len());
    }

    let mut zeroed = std::fs::read(&path).expect("read");
    let recovered_len = zeroed.len();
    zeroed.extend_from_slice(&[0u8; 40]);
    std::fs::write(&path, &zeroed).expect("zero tail");
    {
        let (mut store, report) =
            LedgerStore::open(&path, TestHash, params(MATURITY, REORG, None)).expect("zeros");
        assert_eq!(
            report.tail,
            Tail::Torn {
                at: recovered_len as u64,
                discarded: 40,
            }
        );
        assert_eq!(store.state().state_digest(), digests[1]);
        assert_eq!(std::fs::read(&path).expect("cut").len(), recovered_len);
        store
            .commit_block(empty(2))
            .expect("continue after recovery");
        assert_eq!(store.state().next_height(), 3);
    }

    let bad = dir.file("bad-link.journal");
    let intact = {
        let (mut store, _) =
            LedgerStore::open(&bad, TestHash, params(MATURITY, REORG, None)).expect("create");
        store.commit_block(empty(0)).expect("one");
        store.commit_block(empty(1)).expect("two");
        std::fs::read(&bad).expect("read")
    };
    let mut damaged = intact.clone();
    let end = damaged.len() - 1;
    damaged[end] ^= 0xff;
    std::fs::write(&bad, &damaged).expect("flip");
    match LedgerStore::open(&bad, TestHash, params(MATURITY, REORG, None)) {
        Err(StoreError::Corrupt {
            reason: "record link",
            ..
        }) => {}
        other => panic!("a full-length bad link must not be truncated, got {other:?}"),
    }
    assert_eq!(std::fs::read(&bad).expect("kept"), damaged);
}

#[test]
fn resume_with_the_fee_rule_keeps_the_reading() {
    let fees = 7u128;
    for rule in [
        CoinbaseFeeRule::SubsidyPlusFees,
        CoinbaseFeeRule::SubsidyOnly,
    ] {
        let mut walked = SupplyLedger::with_fee_rule(rule);
        walked
            .apply(supply_block(rule, 0, 0))
            .expect("genesis has no fee");
        walked.apply(supply_block(rule, 1, fees)).expect("block 1");
        let tip = walked.tip_height().expect("tip");
        let burned = walked.burned();
        let resumed = SupplyLedger::resume(tip, burned, rule).expect("resume");
        assert_eq!(resumed.fee_rule(), rule);
        assert_eq!(resumed, walked);

        let mut continued = SupplyLedger::resume(tip, burned, rule).expect("restart");
        continued
            .apply(supply_block(rule, 2, fees))
            .expect("the same rule still accepts its coinbase");

        let other = match rule {
            CoinbaseFeeRule::SubsidyPlusFees => CoinbaseFeeRule::SubsidyOnly,
            CoinbaseFeeRule::SubsidyOnly => CoinbaseFeeRule::SubsidyPlusFees,
        };
        let mut switched = SupplyLedger::resume(tip, burned, other).expect("other rule");
        assert!(
            switched.apply(supply_block(rule, 2, fees)).is_err(),
            "a restart must not spend the other reading's coinbase"
        );
    }
}

#[test]
fn a_competing_chain_restores_nullifiers_and_the_coinbase_queue() {
    let mut chain = chain(REORG);
    let mut ledger = ledger(MATURITY, REORG, None);
    let note_a = cm(1);
    let note_b = cm(2);
    let note_c = cm(3);
    let spend_a = nf(1);
    let spend_b = nf(2);

    ledger
        .apply(BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![note_a],
        })
        .expect("A queued");
    submit(&mut chain, &mut ledger, empty(1), GENESIS + 30).expect("A inserted");
    let at_fork = (
        chain.tip_id(),
        chain.tip_height(),
        chain.issued(),
        ledger.state_digest(),
        ledger.root(),
        ledger.commitment_count(),
    );
    assert!(!ledger.is_spent(&spend_a));
    assert_eq!(at_fork.1, 1);

    let anchor_a = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 2,
            spends: vec![Spend {
                nullifier: spend_a,
                anchor: anchor_a,
            }],
            commitments: vec![],
            coinbase: vec![note_b],
        },
        GENESIS + 60,
    )
    .expect("spend A, queue B");
    assert!(ledger.is_spent(&spend_a));
    assert_eq!(ledger.commitment_count(), 1, "B is still queued");

    submit(&mut chain, &mut ledger, empty(3), GENESIS + 90).expect("B inserted");
    assert_eq!(ledger.commitment_count(), 2);
    let root_b = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        spend_of(4, spend_b, root_b),
        GENESIS + 120,
    )
    .expect("spend B");
    submit(&mut chain, &mut ledger, empty(5), GENESIS + 150).expect("tip");
    assert_eq!(chain.tip_height(), 5);
    assert!(ledger.is_spent(&spend_b));
    let old_tip = chain.tip_id();
    let old_root = ledger.root();

    let before_refuse = (
        chain.tip_id(),
        chain.tip_height(),
        chain.issued(),
        ledger.state_digest(),
        ledger.next_height(),
    );
    assert_eq!(
        rollback_together(&mut chain, &mut ledger, REORG + 1),
        Err(DevnetStateError::TooDeep {
            depth: REORG + 1,
            max: REORG,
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
        before_refuse,
        "a refused rollback leaves the chain and the ledger together"
    );
    assert_eq!(chain.tip_id(), old_tip);

    rollback_together(&mut chain, &mut ledger, REORG).expect("back to the fork");
    assert_eq!(
        ledger.next_height(),
        chain.tip_height() + 1,
        "chain and ledger stay in lockstep"
    );
    assert_eq!(chain.tip_height(), at_fork.1);
    assert_eq!(chain.tip_id(), at_fork.0);
    assert_eq!(chain.issued(), at_fork.2);
    assert_eq!(chain.tip_header().height, 1);
    assert_eq!(ledger.state_digest(), at_fork.3);
    assert_eq!(ledger.root(), at_fork.4);
    assert_eq!(ledger.commitment_count(), at_fork.5);
    assert!(!ledger.is_spent(&spend_a));
    assert!(!ledger.is_spent(&spend_b));
    assert_eq!(ledger.next_height(), 2);

    let anchor = ledger.root();
    submit(
        &mut chain,
        &mut ledger,
        BlockDelta {
            height: 2,
            spends: vec![Spend {
                nullifier: spend_a,
                anchor,
            }],
            commitments: vec![],
            coinbase: vec![note_c],
        },
        GENESIS + 500,
    )
    .expect("new chain spends A and queues C");
    submit(&mut chain, &mut ledger, empty(3), GENESIS + 530).expect("C inserted");
    submit(&mut chain, &mut ledger, empty(4), GENESIS + 560).expect("extend");
    submit(&mut chain, &mut ledger, empty(5), GENESIS + 590).expect("catch the old height");
    assert_eq!(chain.tip_height(), 5);
    assert_ne!(chain.tip_id(), old_tip);
    assert_ne!(ledger.root(), old_root);
    assert!(ledger.is_spent(&spend_a));
    assert!(
        !ledger.is_spent(&spend_b),
        "B was on the chain that was dropped"
    );
    assert_eq!(ledger.commitment_count(), 2, "A and C, not B");
}

/// QA's ignored `qa_chain_and_ledger_cannot_drift_apart_on_rollback` drives
/// `Chain::rollback` and `LedgerState::undo_tip` as two objects with different
/// limits (chain 4, ledger 2) and then asserts the heights still match.
/// Those two calls can drift: the chain can drop 3 blocks while the ledger
/// keeps only `max_reorg_depth` undo records. The node entry point refuses
/// the split and moves neither side, which is the "neither moves" half of
/// that invariant. **The shared limit is PROVISIONAL, pending B-N6.**
#[test]
fn split_reorg_limits_move_neither_half() {
    let mut chain = chain(4);
    let mut ledger = ledger(2, 2, None);
    ledger.apply(empty(0)).expect("genesis");
    for height in 1..=3u64 {
        submit(
            &mut chain,
            &mut ledger,
            empty(height),
            GENESIS + 30 * height,
        )
        .expect("block");
    }
    assert_eq!(chain.tip_height(), 3);
    assert_eq!(ledger.next_height(), 4);
    assert_eq!(ledger.undo_depth(), 2);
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
        before
    );
    assert_eq!(ledger.next_height(), chain.tip_height() + 1);
}

fn supply_block(rule: CoinbaseFeeRule, height: u64, fees: u128) -> BlockSupply {
    let schedule = Schedule::proposed();
    let fee = Atomic::new(fees);
    let subsidy = schedule.scheduled_issuance(height).expect("subsidy");
    let coinbase = match rule {
        CoinbaseFeeRule::SubsidyPlusFees => schedule.expected_coinbase(height, fee).expect("sum"),
        CoinbaseFeeRule::SubsidyOnly => subsidy,
    };
    BlockSupply {
        height,
        coinbase,
        fees: fee,
        burned: Atomic::ZERO,
    }
}

/// KoalaBear limbs, the same reduction the prototype digest uses.
/// A test double for canonical nullifiers. Not a circuit hash.
#[derive(Clone, Copy, Debug)]
struct LimbHash;

impl TreeHasher for LimbHash {
    const ID: &'static [u8] = b"devnet-test/koala-limbs";

    fn empty_leaf(&self) -> [u8; 32] {
        [0u8; 32]
    }

    fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let a = u32::from_le_bytes(left[4 * i..4 * i + 4].try_into().unwrap());
            let b = u32::from_le_bytes(right[4 * i..4 * i + 4].try_into().unwrap());
            let mixed =
                (u64::from(a) + u64::from(b) + u64::from(level)) % u64::from(KOALABEAR_MODULUS);
            let reduced = u32::try_from(mixed).expect("limb");
            out[4 * i..4 * i + 4].copy_from_slice(&reduced.to_le_bytes());
        }
        out
    }

    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let limb = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
            let reduced = u32::try_from(u64::from(limb) % u64::from(KOALABEAR_MODULUS)).unwrap();
            out[4 * i..4 * i + 4].copy_from_slice(&reduced.to_le_bytes());
        }
        Some(out)
    }
}

fn limb_nullifier(first: u32) -> Nullifier {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&first.to_le_bytes());
    Nullifier::from_bytes(bytes)
}
