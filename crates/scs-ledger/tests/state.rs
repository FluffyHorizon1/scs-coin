//! Ledger rules: double spends, anchors, capacity, rollback.

mod common;

use common::{cm, delta, nf, params, TestHash};
use scs_ledger::{AnchorRule, LedgerError, LedgerParams, LedgerState, Root};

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
    let bogus = Root([9u8; 32]);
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
    // Blocks with no commitments keep the same root. Each spend names a0,
    // which refreshes how recently that root was used.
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
        let d = l.undo_tip().expect("undo");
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
    l.undo_tip().expect("1");
    l.undo_tip().expect("2");
    assert_eq!(l.undo_tip().unwrap_err(), LedgerError::NothingToUndo);
    assert_eq!(l.next_height(), 3);
}

#[test]
fn undo_then_reapply_gives_same_digest_and_anchor_index_recovers() {
    let mut l = ledger(Some(5), 10);
    let a0 = genesis(&mut l, 2);
    let d = delta(1, &[1], &[7, 8], &[a0]);
    let after = l.apply(d.clone()).expect("apply");
    let a1 = l.root();
    l.undo_tip().expect("undo");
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
fn coinbase_notes_stay_out_of_the_tree_until_maturity() {
    use scs_emission::network::COINBASE_MATURITY_BLOCKS;
    use scs_ledger::BlockDelta;

    let mut l = ledger(None, COINBASE_MATURITY_BLOCKS + 2);
    let coin = cm(7);
    l.apply(BlockDelta {
        height: 0,
        spends: Vec::new(),
        commitments: Vec::new(),
        coinbase: vec![coin],
    })
    .expect("genesis coinbase");
    assert_eq!(l.commitment_count(), 0);
    let empty = l.root();

    for h in 1..COINBASE_MATURITY_BLOCKS {
        l.apply(delta(h, &[], &[], &[])).expect("empty block");
        assert_eq!(l.commitment_count(), 0, "height {h}");
        assert_eq!(l.root(), empty);
    }

    // A spend inside the maturity block cannot name the root that block
    // will produce: anchors are earlier roots, and the coinbase is not in
    // any of them yet.
    let mut probe = l.clone();
    probe
        .apply(delta(COINBASE_MATURITY_BLOCKS, &[], &[], &[]))
        .expect("probe");
    let future = probe.root();
    assert_eq!(
        l.apply(delta(COINBASE_MATURITY_BLOCKS, &[1], &[], &[future]))
            .unwrap_err(),
        LedgerError::UnknownAnchor(future)
    );

    l.apply(delta(COINBASE_MATURITY_BLOCKS, &[], &[], &[]))
        .expect("maturity block");
    assert_eq!(l.commitment_count(), 1);
    let mature_root = l.root();
    assert_ne!(mature_root, empty);
    l.apply(delta(
        COINBASE_MATURITY_BLOCKS + 1,
        &[1],
        &[],
        &[mature_root],
    ))
    .expect("spend against the root that first contains the coinbase");

    l.undo_tip().expect("undo the spend");
    l.undo_tip().expect("undo the maturity block");
    assert_eq!(l.commitment_count(), 0);
    assert_eq!(l.root(), empty);
    l.apply(delta(COINBASE_MATURITY_BLOCKS, &[], &[9], &[]))
        .expect("reapply with an ordinary note as well");
    assert_eq!(l.commitment_count(), 2);
}

#[test]
fn parameters_are_bound_into_the_chain_digest() {
    let a = LedgerState::new(TestHash, params(None, 10)).expect("a");
    let b = LedgerState::new(TestHash, params(Some(100), 10)).expect("b");
    let c = LedgerState::new(common::OtherHash, params(None, 10)).expect("c");
    assert_ne!(a.chain_digest(), b.chain_digest());
    assert_ne!(a.chain_digest(), c.chain_digest());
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
                assert_eq!(l.undo_tip().expect("undo"), before);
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
