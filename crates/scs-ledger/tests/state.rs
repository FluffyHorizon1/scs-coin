//! Ledger rules: double spends, anchors, capacity, rollback.

mod common;

use common::{cm, delta, nf, params, TestHash};
use scs_ledger::{
    rollback_together, AnchorRule, ChainRollback, JointRollback, LedgerError, LedgerParams,
    LedgerState, ReorgProof, Root, Spend, TreeHasher,
};

/// One step of [`rollback_together`] with a chain whose limit matches the ledger.
fn undo_one(ledger: &mut LedgerState<TestHash>) -> Result<[u8; 32], LedgerError> {
    #[derive(Clone)]
    struct SameLimit {
        limit: u64,
    }

    impl ChainRollback for SameLimit {
        type Error = &'static str;

        fn reorg_depth(&self) -> u64 {
            self.limit
        }

        fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), Self::Error> {
            let _consumed = proof;
            if depth > self.limit {
                return Err("past the chain limit");
            }
            Ok(())
        }
    }

    let mut chain = SameLimit {
        limit: ledger.max_reorg_depth(),
    };
    match rollback_together(&mut chain, ledger, 1) {
        Ok(()) => Ok(ledger.state_digest()),
        Err(JointRollback::Ledger(err)) => Err(err),
        Err(err) => panic!("joint reorg left the ledger: {err}"),
    }
}

fn ledger(max_age: Option<u64>, reorg: u64) -> LedgerState<TestHash> {
    LedgerState::new(TestHash, params(max_age, reorg)).expect("params")
}

/// Apply a genesis block with `n` notes and return the root after it.
fn genesis(l: &mut LedgerState<TestHash>, n: u64) -> Root {
    let cms: Vec<u64> = (0..n).collect();
    l.apply(delta(0, &[], &cms, &[])).expect("genesis");
    l.root()
}

#[test]
fn double_spend_across_blocks_is_rejected_and_state_unchanged() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 4);
    l.apply(delta(1, &[1, 2], &[10], &[a0])).expect("block 1");
    let before = l.state_digest();

    let err = l.apply(delta(2, &[3, 2], &[11], &[a0])).unwrap_err();
    assert_eq!(err, LedgerError::NullifierAlreadySpent(nf(2)));
    assert_eq!(l.state_digest(), before);
    assert!(!l.is_spent(&nf(3)), "rejected block must not spend nf 3");
    assert_eq!(l.commitment_count(), 5);
}

#[test]
fn double_spend_inside_one_block_is_rejected() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 2);
    let before = l.state_digest();
    let err = l.apply(delta(1, &[5, 6, 5], &[], &[a0])).unwrap_err();
    assert_eq!(err, LedgerError::DuplicateNullifierInBlock(nf(5)));
    assert_eq!(l.state_digest(), before);
}

#[test]
fn heights_must_be_consecutive() {
    let mut l = ledger(None, 10);
    assert_eq!(
        l.apply(delta(1, &[], &[], &[])).unwrap_err(),
        LedgerError::HeightMismatch {
            expected: 0,
            got: 1
        }
    );
    genesis(&mut l, 1);
    assert_eq!(
        l.apply(delta(1 + 1, &[], &[], &[])).unwrap_err(),
        LedgerError::HeightMismatch {
            expected: 1,
            got: 2
        }
    );
}

#[test]
fn anchors_must_be_earlier_roots() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 3);
    // A root the tree never had.
    let bogus = Root::from_bytes([9u8; 32]);
    assert_eq!(
        l.apply(delta(1, &[1], &[], &[bogus])).unwrap_err(),
        LedgerError::UnknownAnchor(bogus)
    );
    // The root this very block would produce is not yet an anchor.
    let mut probe = l.clone();
    probe.apply(delta(1, &[], &[50], &[])).expect("probe");
    let future = probe.root();
    assert_eq!(
        l.apply(delta(1, &[1], &[50], &[future])).unwrap_err(),
        LedgerError::UnknownAnchor(future)
    );
    l.apply(delta(1, &[1, 4], &[50], &[a0, a0]))
        .expect("two spends may name the same anchor");
}

#[test]
fn each_spend_is_checked_against_its_own_anchor() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 2);
    l.apply(delta(1, &[], &[9], &[])).expect("a second root");
    let a1 = l.root();
    let bogus = Root::from_bytes([7u8; 32]);
    let before = l.state_digest();
    let err = l.apply(delta(2, &[1, 2], &[], &[a0, bogus])).unwrap_err();
    assert_eq!(err, LedgerError::UnknownAnchor(bogus));
    assert_eq!(l.state_digest(), before);
    assert!(!l.is_spent(&nf(1)), "the valid spend must not be applied");
    l.apply(delta(2, &[1, 2], &[], &[a1, a0]))
        .expect("each spend names a root the tree has had");
    assert!(l.is_spent(&nf(1)));
    assert!(l.is_spent(&nf(2)));
}

#[test]
fn anchor_age_rule() {
    let mut l = ledger(Some(2), 10);
    let a0 = genesis(&mut l, 1);
    l.apply(delta(1, &[10], &[1], &[a0])).expect("age 1");
    l.apply(delta(2, &[11], &[2], &[a0])).expect("age 2");
    assert_eq!(
        l.apply(delta(3, &[12], &[3], &[a0])).unwrap_err(),
        LedgerError::AnchorTooOld {
            anchor: a0,
            age: 3,
            max_age: 2
        }
    );
}

#[test]
fn a_repeated_root_ages_from_its_last_block() {
    let mut l = ledger(Some(1), 10);
    let a0 = genesis(&mut l, 1);
    // Blocks with no commitments keep the same root. Each spend names a0.
    l.apply(delta(1, &[10], &[], &[a0])).expect("1");
    l.apply(delta(2, &[11], &[], &[a0])).expect("2");
    assert_eq!(l.root(), a0);
    l.apply(delta(3, &[12], &[], &[a0]))
        .expect("root after block 2 is a0");
}

#[test]
fn zero_max_age_and_bad_depth_are_refused() {
    let zero_age = LedgerParams {
        anchors: AnchorRule { max_age: Some(0) },
        ..params(None, 1)
    };
    assert!(matches!(
        LedgerState::new(TestHash, zero_age),
        Err(LedgerError::InvalidParams(_))
    ));
    for depth in [0u8, 64] {
        let p = LedgerParams {
            tree_depth: depth,
            ..params(None, 1)
        };
        assert!(matches!(
            LedgerState::new(TestHash, p),
            Err(LedgerError::InvalidParams(_))
        ));
    }
}

#[test]
fn full_tree_rejects_whole_block() {
    let p = LedgerParams {
        tree_depth: 2,
        ..params(None, 4)
    };
    let mut l = LedgerState::new(TestHash, p).expect("params");
    l.apply(delta(0, &[], &[0, 1, 2], &[])).expect("3 of 4");
    let before = l.state_digest();
    assert_eq!(
        l.apply(delta(1, &[], &[3, 4], &[])).unwrap_err(),
        LedgerError::TreeFull {
            size: 3,
            adding: 2,
            capacity: 4
        }
    );
    assert_eq!(l.state_digest(), before);
    l.apply(delta(1, &[], &[3], &[])).expect("exactly full");
}

#[test]
fn undo_restores_exact_state_and_frees_nullifiers() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 4);
    let digests: Vec<[u8; 32]> = (1..=5)
        .map(|h| {
            let before = l.state_digest();
            l.apply(delta(h, &[h * 10, h * 10 + 1], &[100 + h], &[a0]))
                .expect("apply");
            before
        })
        .collect();
    for h in (1..=5u64).rev() {
        assert!(l.is_spent(&nf(h * 10)));
        let d = undo_one(&mut l).expect("undo");
        assert_eq!(d, digests[(h - 1) as usize]);
        assert!(!l.is_spent(&nf(h * 10)));
        assert_eq!(l.next_height(), h);
    }
    // The freed nullifier can be spent again on the new branch.
    l.apply(delta(1, &[10], &[999], &[a0]))
        .expect("respend after reorg");
    assert_eq!(l.commitment_count(), 5);
}

#[test]
fn undo_is_bounded_by_reorg_depth() {
    let mut l = ledger(None, 2);
    let a0 = genesis(&mut l, 1);
    for h in 1..=4 {
        l.apply(delta(h, &[h], &[h], &[a0])).expect("apply");
    }
    assert_eq!(l.undo_depth(), 2);
    undo_one(&mut l).expect("1");
    undo_one(&mut l).expect("2");
    assert_eq!(undo_one(&mut l).unwrap_err(), LedgerError::NothingToUndo);
    assert_eq!(l.next_height(), 3);
}

#[test]
fn undo_then_reapply_gives_same_digest_and_anchor_index_recovers() {
    let mut l = ledger(Some(5), 10);
    let a0 = genesis(&mut l, 2);
    let d = delta(1, &[1], &[7, 8], &[a0]);
    let after = l.apply(d.clone()).expect("apply");
    let a1 = l.root();
    undo_one(&mut l).expect("undo");
    // a1 was only the root after block 1, which is gone.
    assert_eq!(
        l.check(&delta(1, &[2], &[], &[a1])).unwrap_err(),
        LedgerError::UnknownAnchor(a1)
    );
    assert_eq!(l.apply(d).expect("reapply"), after);
    l.apply(delta(2, &[2], &[], &[a1]))
        .expect("a1 is an anchor again");
}

#[test]
fn preview_matches_apply_and_changes_nothing() {
    let mut l = ledger(None, 10);
    let a0 = genesis(&mut l, 3);
    let d = delta(1, &[1, 2], &[5, 6, 7], &[a0]);
    let before = l.state_digest();
    let p = l.preview(&d).expect("preview");
    assert_eq!(l.state_digest(), before);
    assert_eq!(l.apply(d).expect("apply"), p);
}

#[test]
fn same_blocks_same_digest_different_order_different_digest() {
    let mut a = ledger(None, 10);
    let mut b = ledger(None, 10);
    for l in [&mut a, &mut b] {
        l.apply(delta(0, &[], &[0, 1], &[])).expect("genesis");
    }
    a.apply(delta(1, &[], &[2, 3], &[])).expect("a");
    b.apply(delta(1, &[], &[3, 2], &[])).expect("b");
    assert_ne!(a.root(), b.root());
    assert_ne!(a.state_digest(), b.state_digest());

    let mut c = ledger(None, 10);
    c.apply(delta(0, &[], &[0, 1], &[])).expect("genesis");
    c.apply(delta(1, &[], &[2, 3], &[])).expect("c");
    assert_eq!(a.state_digest(), c.state_digest());
    assert_eq!(a.chain_digest(), c.chain_digest());
}

#[test]
fn a_coinbase_is_not_spendable_at_h_plus_59_and_is_at_h_plus_60() {
    use scs_ledger::{BlockDelta, PROVISIONAL_COINBASE_MATURITY_BLOCKS};

    let maturity = PROVISIONAL_COINBASE_MATURITY_BLOCKS;
    let mut l = ledger(None, maturity + 2);
    l.apply(BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(7)],
    })
    .expect("coinbase at h");
    let empty = l.root();
    // Insertion is block h+59. Through h+58 the note is still out of the tree.
    for height in 1..maturity - 1 {
        l.apply(delta(height, &[], &[], &[]))
            .expect("before insertion");
        assert_eq!(l.commitment_count(), 0, "absent at height {height}");
        assert_eq!(l.root(), empty);
    }
    assert_eq!(l.next_height(), maturity - 1);

    let mut probe = l.clone();
    probe
        .apply(delta(maturity - 1, &[], &[], &[]))
        .expect("probe inserts the note");
    let inserted = probe.root();
    assert_eq!(probe.commitment_count(), 1);
    assert_eq!(
        l.apply(delta(maturity - 1, &[1], &[], &[inserted]))
            .unwrap_err(),
        LedgerError::UnknownAnchor(inserted),
        "h+59 cannot name the root it is about to produce"
    );
    assert!(!l.is_spent(&nf(1)));
    assert_eq!(l.commitment_count(), 0);

    l.apply(delta(maturity - 1, &[], &[], &[]))
        .expect("block h+59 inserts the note");
    assert_eq!(l.commitment_count(), 1);
    let mature = l.root();
    assert_eq!(mature, inserted);
    l.apply(delta(maturity, &[1], &[], &[mature]))
        .expect("h+60 is the first block that can spend it");
    assert!(l.is_spent(&nf(1)));
}

#[test]
fn a_spend_at_h_plus_59_naming_the_later_root_is_refused() {
    use scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS;

    let maturity = PROVISIONAL_COINBASE_MATURITY_BLOCKS;
    let mut l = ledger(None, maturity + 2);
    l.apply(scs_ledger::BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(7)],
    })
    .expect("genesis coinbase");
    for height in 1..maturity - 1 {
        l.apply(delta(height, &[], &[], &[])).expect("before h+59");
    }
    assert_eq!(l.next_height(), maturity - 1);
    assert_eq!(l.commitment_count(), 0);

    let mut later = l.clone();
    later
        .apply(delta(maturity - 1, &[], &[], &[]))
        .expect("h+59 inserts the note but cannot spend it");
    assert_eq!(later.commitment_count(), 1);
    let matured = later.root();
    later
        .apply(delta(maturity, &[9], &[], &[matured]))
        .expect("the clone can spend it at h+60");

    assert_eq!(
        l.apply(delta(maturity - 1, &[1], &[], &[matured]))
            .unwrap_err(),
        LedgerError::UnknownAnchor(matured)
    );
    assert!(!l.is_spent(&nf(1)));
    assert_eq!(l.commitment_count(), 0);
}

#[test]
fn the_genesis_note_uses_the_same_delay() {
    use scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS;

    let maturity = PROVISIONAL_COINBASE_MATURITY_BLOCKS;
    let mut l = ledger(None, maturity + 2);
    l.apply(scs_ledger::BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(7)],
    })
    .expect("genesis note");
    assert_eq!(l.commitment_count(), 0, "absent in the genesis block");
    for height in 1..maturity - 1 {
        l.apply(delta(height, &[], &[], &[]))
            .expect("before insertion");
    }
    assert_eq!(l.commitment_count(), 0, "absent through h+58");
    l.apply(delta(maturity - 1, &[], &[], &[]))
        .expect("block h+59 inserts the genesis note");
    assert_eq!(l.commitment_count(), 1);

    let mut plain = ledger(None, maturity + 2);
    plain
        .apply(delta(0, &[], &[7], &[]))
        .expect("the same note inserted immediately");
    assert_eq!(l.root(), plain.root());
}

#[test]
fn a_shorter_maturity_parameter_inserts_earlier() {
    let mut p = params(None, 8);
    p.coinbase_maturity = 2;
    let mut l = LedgerState::new(TestHash, p).expect("params");
    l.apply(scs_ledger::BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(1)],
    })
    .expect("coinbase");
    assert_eq!(l.commitment_count(), 0, "absent in the creating block");
    let mut probe = l.clone();
    probe.apply(delta(1, &[], &[], &[])).expect("insert");
    let root = probe.root();
    assert_eq!(
        l.apply(delta(1, &[1], &[], &[root])).unwrap_err(),
        LedgerError::UnknownAnchor(root)
    );
    l.apply(delta(1, &[], &[], &[])).expect("h+1 inserts");
    assert_eq!(l.commitment_count(), 1);
    let root = l.root();
    l.apply(delta(2, &[1], &[], &[root]))
        .expect("h+2 is the first spend");
    assert!(l.is_spent(&nf(1)));
}

#[test]
fn rollback_restores_the_coinbase_queue_and_unspends() {
    let mut p = params(None, 8);
    p.coinbase_maturity = 4;
    let mut l = LedgerState::new(TestHash, p).expect("params");
    l.apply(scs_ledger::BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(7)],
    })
    .expect("create");
    let after_create = l.state_digest();
    assert_eq!(l.commitment_count(), 0);
    l.apply(delta(1, &[], &[], &[])).expect("1");
    l.apply(delta(2, &[], &[], &[])).expect("2");
    let mid = l.state_digest();
    assert_eq!(l.commitment_count(), 0, "still queued before h+3");
    undo_one(&mut l).expect("undo a block inside the window");
    assert_eq!(l.next_height(), 2);
    assert_eq!(l.commitment_count(), 0);
    l.apply(delta(2, &[], &[], &[])).expect("reapply");
    assert_eq!(l.state_digest(), mid);

    l.apply(delta(3, &[], &[], &[])).expect("insert at h+3");
    assert_eq!(l.commitment_count(), 1);
    let root = l.root();
    l.apply(delta(4, &[4, 5], &[], &[root]))
        .expect("spend at h+4");
    assert!(l.is_spent(&nf(4)));
    assert!(l.is_spent(&nf(5)));
    undo_one(&mut l).expect("reorg the spend");
    assert!(!l.is_spent(&nf(4)));
    assert!(!l.is_spent(&nf(5)));
    assert_eq!(l.commitment_count(), 1);
    undo_one(&mut l).expect("reorg the insertion block");
    assert_eq!(l.commitment_count(), 0);
    assert_eq!(l.state_digest(), mid);
    undo_one(&mut l).expect("undo 2");
    undo_one(&mut l).expect("undo 1");
    assert_eq!(l.state_digest(), after_create);
    undo_one(&mut l).expect("undo the creating block");
    assert_eq!(l.next_height(), 0);
    assert_eq!(l.commitment_count(), 0);
    l.apply(scs_ledger::BlockDelta {
        height: 0,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(7)],
    })
    .expect("recreate");
    assert_eq!(l.state_digest(), after_create);
    assert_eq!(l.commitment_count(), 0);
}

#[test]
fn coinbase_unlock_height_overflow_is_rejected_and_changes_nothing() {
    let mut p = params(None, 4);
    p.coinbase_maturity = u64::MAX;
    let mut l = LedgerState::new(TestHash, p).expect("params");
    l.apply(delta(0, &[], &[0], &[])).expect("genesis");
    l.apply(scs_ledger::BlockDelta {
        height: 1,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![cm(1)],
    })
    .expect("1 + (u64::MAX - 1) fits");
    assert_eq!(
        l.commitment_count(),
        1,
        "the queued note is not in the tree"
    );
    let before = l.state_digest();
    let err = l
        .apply(scs_ledger::BlockDelta {
            height: 2,
            spends: vec![],
            commitments: vec![],
            coinbase: vec![cm(2)],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::InvalidParams("coinbase unlock height"));
    assert_eq!(l.state_digest(), before);
    assert_eq!(l.next_height(), 2);
}

#[test]
fn zero_coinbase_maturity_is_refused() {
    let mut p = params(None, 1);
    p.coinbase_maturity = 0;
    assert!(matches!(
        LedgerState::new(TestHash, p),
        Err(LedgerError::InvalidParams(_))
    ));
}

#[test]
fn parameters_are_bound_into_the_chain_digest() {
    let a = LedgerState::new(TestHash, params(None, 10)).expect("a");
    let b = LedgerState::new(TestHash, params(Some(100), 10)).expect("b");
    let c = LedgerState::new(common::OtherHash, params(None, 10)).expect("c");
    let mut mature = params(None, 10);
    mature.coinbase_maturity = 2;
    let d = LedgerState::new(TestHash, mature).expect("d");
    assert_ne!(a.chain_digest(), b.chain_digest());
    assert_ne!(a.chain_digest(), c.chain_digest());
    assert_ne!(a.chain_digest(), d.chain_digest());
}

#[test]
fn randomized_against_a_simple_model() {
    // A long random walk of applies, rejections and undos, checked against
    // a plain list-of-blocks model.
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let mut l = ledger(None, 64);
    let mut model: Vec<(Vec<u64>, [u8; 32])> = Vec::new();
    let mut fresh = 1_000u64;
    l.apply(delta(0, &[], &[0], &[])).expect("genesis");
    let a0 = l.root();
    for _ in 0..600 {
        let h = l.next_height();
        match next() % 5 {
            0 if !model.is_empty() => {
                let (_, before) = model.pop().expect("non-empty");
                assert_eq!(undo_one(&mut l).expect("undo"), before);
            }
            1 if !model.is_empty() => {
                // Replay a spent nullifier: must fail and change nothing.
                let spent: Vec<u64> = model.iter().flat_map(|(n, _)| n.clone()).collect();
                let pick = spent[(next() % spent.len() as u64) as usize];
                let before = l.state_digest();
                assert_eq!(
                    l.apply(delta(h, &[fresh, pick], &[], &[a0])).unwrap_err(),
                    LedgerError::NullifierAlreadySpent(nf(pick))
                );
                assert_eq!(l.state_digest(), before);
            }
            _ => {
                let k = next() % 4;
                let nfs: Vec<u64> = (0..k).map(|i| fresh + i).collect();
                fresh += k;
                let before = l.state_digest();
                l.apply(delta(h, &nfs, &[fresh], &[a0])).expect("apply");
                fresh += 1;
                model.push((nfs, before));
            }
        }
        let spent: usize = model.iter().map(|(n, _)| n.len()).sum();
        assert_eq!(l.nullifier_count(), spent as u64);
        assert_eq!(l.next_height(), model.len() as u64 + 1);
    }
    let _ = cm(0);
}

/// KoalaBear prime, p = 2^31 − 2^24 + 1. The prototype circuit packs eight
/// little-endian limbs of this field into 32 bytes. A limb in `p .. 2^32`
/// is the same field element as `limb - p` and must not be a second nullifier.
const KOALABEAR_P: u32 = (1 << 31) - (1 << 24) + 1;

#[derive(Clone, Debug)]
struct LimbHash;

impl TreeHasher for LimbHash {
    const ID: &'static [u8] = b"test/koala-limbs";
    fn empty_leaf(&self) -> [u8; 32] {
        [0; 32]
    }
    fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let a = u32::from_le_bytes(left[4 * i..4 * i + 4].try_into().unwrap());
            let b = u32::from_le_bytes(right[4 * i..4 * i + 4].try_into().unwrap());
            let mixed = (u64::from(a) + u64::from(b) + u64::from(level)) % u64::from(KOALABEAR_P);
            let reduced = u32::try_from(mixed).expect("limb is reduced below p");
            out[4 * i..4 * i + 4].copy_from_slice(&reduced.to_le_bytes());
        }
        out
    }
    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        let mut out = [0u8; 32];
        for i in 0..8 {
            let limb = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
            let reduced = u32::try_from(u64::from(limb) % u64::from(KOALABEAR_P)).unwrap();
            out[4 * i..4 * i + 4].copy_from_slice(&reduced.to_le_bytes());
        }
        Some(out)
    }
}

fn limb_nullifier(first: u32) -> scs_ledger::Nullifier {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&first.to_le_bytes());
    scs_ledger::Nullifier::from_bytes(bytes)
}

#[test]
fn a_noncanonical_encoding_cannot_double_spend() {
    let mut ledger = LedgerState::new(LimbHash, params(None, 10)).expect("params");
    let canonical = limb_nullifier(1);
    let alias = limb_nullifier(1 + KOALABEAR_P);
    assert!(LimbHash.is_canonical(canonical.as_bytes()));
    assert!(!LimbHash.is_canonical(alias.as_bytes()));
    assert_eq!(
        LimbHash.canonicalize(alias.as_bytes()),
        Some(*canonical.as_bytes())
    );
    assert!(!ledger.is_spent(&alias), "the note is not spent yet");

    ledger
        .apply(scs_ledger::BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![scs_ledger::NoteCommitment::from_bytes({
                let mut bytes = [0u8; 32];
                bytes[0] = 1;
                bytes
            })],
            coinbase: vec![],
        })
        .expect("a root to anchor against");
    let anchor = ledger.root();

    let err = ledger
        .apply(scs_ledger::BlockDelta {
            height: 1,
            spends: vec![Spend {
                nullifier: alias,
                anchor,
            }],
            commitments: vec![],
            coinbase: vec![],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::NonCanonical("nullifier"));
    assert_eq!(ledger.nullifier_count(), 0);
    assert_eq!(ledger.next_height(), 1);

    ledger
        .apply(scs_ledger::BlockDelta {
            height: 1,
            spends: vec![Spend {
                nullifier: canonical,
                anchor,
            }],
            commitments: vec![],
            coinbase: vec![],
        })
        .expect("canonical spend");
    let before = ledger.state_digest();
    assert!(ledger.is_spent(&canonical));
    assert!(
        ledger.is_spent(&alias),
        "lookup must see the other encoding as the spent nullifier"
    );

    let err = ledger
        .apply(scs_ledger::BlockDelta {
            height: 2,
            spends: vec![Spend {
                nullifier: alias,
                anchor,
            }],
            commitments: vec![],
            coinbase: vec![],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::NonCanonical("nullifier"));
    assert_eq!(ledger.state_digest(), before);
    assert_eq!(ledger.nullifier_count(), 1);
    assert_eq!(ledger.next_height(), 2);

    let bad_note = scs_ledger::NoteCommitment::from_bytes(*alias.as_bytes());
    let err = ledger
        .check(&scs_ledger::BlockDelta {
            height: 2,
            spends: vec![],
            commitments: vec![bad_note],
            coinbase: vec![],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::NonCanonical("commitment"));

    let bad_anchor = Root::from_bytes(*alias.as_bytes());
    let err = ledger
        .check(&scs_ledger::BlockDelta {
            height: 2,
            spends: vec![Spend {
                nullifier: limb_nullifier(2),
                anchor: bad_anchor,
            }],
            commitments: vec![],
            coinbase: vec![],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::NonCanonical("anchor"));
    assert_eq!(ledger.state_digest(), before);
}

fn limb_nullifier_at(limb: usize, value: u32) -> scs_ledger::Nullifier {
    let mut bytes = [0u8; 32];
    bytes[4 * limb..4 * limb + 4].copy_from_slice(&value.to_le_bytes());
    scs_ledger::Nullifier::from_bytes(bytes)
}

#[test]
fn several_noncanonical_aliases_of_one_nullifier_are_rejected() {
    let mut ledger = LedgerState::new(LimbHash, params(None, 10)).expect("params");
    ledger
        .apply(scs_ledger::BlockDelta {
            height: 0,
            spends: vec![],
            commitments: vec![scs_ledger::NoteCommitment::from_bytes({
                let mut bytes = [0u8; 32];
                bytes[0] = 1;
                bytes
            })],
            coinbase: vec![],
        })
        .expect("anchor");
    let anchor = ledger.root();
    let canonical = limb_nullifier(7);
    let aliases = [
        limb_nullifier(7 + KOALABEAR_P),
        limb_nullifier(7 + 2 * KOALABEAR_P),
        limb_nullifier_at(3, 7 + KOALABEAR_P),
        limb_nullifier_at(7, 7 + KOALABEAR_P),
    ];
    for alias in &aliases {
        assert!(!LimbHash.is_canonical(alias.as_bytes()));
        assert!(!ledger.is_spent(alias));
    }
    // Two aliases in one block are refused before either is stored.
    let err = ledger
        .apply(scs_ledger::BlockDelta {
            height: 1,
            spends: vec![
                Spend {
                    nullifier: aliases[0],
                    anchor,
                },
                Spend {
                    nullifier: aliases[1],
                    anchor,
                },
            ],
            commitments: vec![],
            coinbase: vec![],
        })
        .unwrap_err();
    assert_eq!(err, LedgerError::NonCanonical("nullifier"));
    assert_eq!(ledger.nullifier_count(), 0);

    ledger
        .apply(scs_ledger::BlockDelta {
            height: 1,
            spends: vec![Spend {
                nullifier: canonical,
                anchor,
            }],
            commitments: vec![],
            coinbase: vec![],
        })
        .expect("canonical");
    let before = ledger.state_digest();
    for alias in &aliases[..2] {
        assert!(ledger.is_spent(alias), "same limb, higher residue");
        let err = ledger
            .check(&scs_ledger::BlockDelta {
                height: 2,
                spends: vec![Spend {
                    nullifier: *alias,
                    anchor,
                }],
                commitments: vec![],
                coinbase: vec![],
            })
            .unwrap_err();
        assert_eq!(err, LedgerError::NonCanonical("nullifier"));
    }
    // A non-canonical limb that is not the first one is still refused.
    for alias in &aliases[2..] {
        assert_eq!(
            ledger
                .check(&scs_ledger::BlockDelta {
                    height: 2,
                    spends: vec![Spend {
                        nullifier: *alias,
                        anchor,
                    }],
                    commitments: vec![],
                    coinbase: vec![],
                })
                .unwrap_err(),
            LedgerError::NonCanonical("nullifier")
        );
    }
    assert_eq!(ledger.state_digest(), before);
    assert_eq!(ledger.nullifier_count(), 1);
}
