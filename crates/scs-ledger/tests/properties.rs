//! Property tests for the shielded-pool ledger state (QA, test-only).
//!
//! Covered:
//! - `BlockDelta::digest`: deterministic, and the canonical encoding keeps
//!   the three lists apart (moving a value between lists changes the digest).
//! - Double-spend rules over random chains: a nullifier is spent once, a
//!   duplicate in one block is refused, a refused block changes nothing.
//! - `preview` agrees with `apply`, and `undo_tip` restores every earlier
//!   state digest exactly.
//! - Coinbase maturity (`COINBASE_MATURITY_BLOCKS` = 60): a coinbase note may
//!   be spent at h + 60.
//!
//! Two regression properties are `#[ignore]`d because `main` does not enforce the
//! rule yet. Run them with `cargo test -p scs-ledger -- --ignored`:
//! - issue #27: a non-canonical byte encoding of a spent nullifier must not
//!   pass as a new nullifier;
//! - issue #28: a coinbase note must not be spendable before h + 60.
//!
//! The fix for either issue may change the ledger API (a checked nullifier
//! constructor, a coinbase list in `BlockDelta`). The ignored tests then need
//! adapting in the fix PR, and should be un-ignored there.

mod common;

use common::{cm, delta, nf, params, TestHash};
use proptest::prelude::*;
use scs_emission::network::COINBASE_MATURITY_BLOCKS;
use scs_ledger::{BlockDelta, LedgerError, LedgerState, NoteCommitment, Nullifier, Root};

/// KoalaBear prime, the field of the prototype transfer circuit
/// (`p = 2^31 - 2^24 + 1`). A 32-byte digest is eight little-endian `u32`
/// limbs, each canonical only when below `p`.
const KOALABEAR_P: u32 = 0x7F00_0001;

fn ledger() -> LedgerState<TestHash> {
    LedgerState::new(TestHash, params(None, 1_000)).unwrap()
}

/// A canonical 32-byte value: eight limbs, each in `0..p`.
fn canonical_digest() -> impl Strategy<Value = [u8; 32]> {
    proptest::array::uniform8(0..KOALABEAR_P).prop_map(|limbs| {
        let mut out = [0u8; 32];
        for (i, limb) in limbs.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&limb.to_le_bytes());
        }
        out
    })
}

/// A chain shape: for each block, how many new nullifiers and commitments.
fn chain_shape() -> impl Strategy<Value = Vec<(u8, u8)>> {
    proptest::collection::vec((0u8..4, 0u8..4), 1..12)
}

/// Apply a chain of blocks with fresh nullifiers and commitments. Returns
/// the ledger, every nullifier id spent, and the state digest before each
/// block (index `h` is the digest before block `h`).
fn build(shape: &[(u8, u8)]) -> (LedgerState<TestHash>, Vec<u64>, Vec<[u8; 32]>) {
    let mut state = ledger();
    let mut next = 0u64;
    let mut spent = Vec::new();
    let mut digests = Vec::new();
    for (h, &(n, m)) in shape.iter().enumerate() {
        let nfs: Vec<u64> = (0..u64::from(n)).map(|i| next + i).collect();
        let cms: Vec<u64> = (0..u64::from(m)).map(|i| next + i).collect();
        next += 4;
        digests.push(state.state_digest());
        let d = delta(h as u64, &nfs, &cms, &[]);
        let preview = state.preview(&d).unwrap();
        assert_eq!(state.apply(d).unwrap(), preview);
        spent.extend(nfs);
    }
    (state, spent, digests)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The delta digest is a function of the delta, and the three lists are
    /// framed: moving one value from the nullifiers to the commitments (same
    /// bytes, same total length) changes the digest.
    #[test]
    fn delta_digest_is_deterministic_and_framed(
        height in any::<u64>(),
        values in proptest::collection::vec(any::<[u8; 32]>(), 1..6),
        anchors in proptest::collection::vec(any::<[u8; 32]>(), 0..3),
    ) {
        let a = BlockDelta {
            height,
            nullifiers: values.iter().copied().map(Nullifier).collect(),
            commitments: Vec::new(),
            anchors: anchors.iter().copied().map(Root).collect(),
        };
        prop_assert_eq!(a.digest(), a.clone().digest());
        let mut b = a.clone();
        let moved = b.nullifiers.pop().unwrap();
        b.commitments.push(NoteCommitment(moved.0));
        prop_assert_ne!(a.digest(), b.digest());
        let mut c = a.clone();
        c.height = height.wrapping_add(1);
        prop_assert_ne!(a.digest(), c.digest());
    }

    /// Over a random chain, every spent nullifier is refused again in any
    /// later block, a duplicate inside one block is refused, and a refused
    /// block leaves the state digest unchanged.
    #[test]
    fn spent_nullifiers_are_refused_and_refusal_changes_nothing(
        shape in chain_shape(),
        pick in any::<prop::sample::Index>(),
    ) {
        let (mut state, spent, _) = build(&shape);
        prop_assume!(!spent.is_empty());
        let before = state.state_digest();
        let h = state.next_height();
        let victim = spent[pick.index(spent.len())];

        let again = delta(h, &[victim], &[], &[]);
        prop_assert_eq!(state.apply(again), Err(LedgerError::NullifierAlreadySpent(nf(victim))));
        prop_assert_eq!(state.state_digest(), before);

        let fresh = 1_000_000;
        let twice = delta(h, &[fresh, fresh], &[], &[]);
        prop_assert_eq!(state.apply(twice), Err(LedgerError::DuplicateNullifierInBlock(nf(fresh))));
        prop_assert_eq!(state.state_digest(), before);
        prop_assert!(!state.is_spent(&nf(fresh)));

        let wrong_height = delta(h + 1, &[fresh], &[], &[]);
        prop_assert_eq!(
            state.apply(wrong_height),
            Err(LedgerError::HeightMismatch { expected: h, got: h + 1 })
        );
        prop_assert_eq!(state.state_digest(), before);
    }

    /// Rolling back block by block restores every earlier state digest, and
    /// un-spends exactly that block's nullifiers.
    #[test]
    fn undo_restores_every_earlier_state(shape in chain_shape()) {
        let (mut state, spent, digests) = build(&shape);
        for h in (0..shape.len()).rev() {
            prop_assert_eq!(state.undo_tip().unwrap(), digests[h]);
            prop_assert_eq!(state.next_height(), h as u64);
        }
        prop_assert_eq!(state.undo_tip(), Err(LedgerError::NothingToUndo));
        for id in spent {
            prop_assert!(!state.is_spent(&nf(id)));
        }
        prop_assert_eq!(state.commitment_count(), 0);
    }

    /// The ledger keys nullifiers on their bytes: two distinct canonical
    /// nullifiers are independent, and spending one does not spend the other.
    #[test]
    fn distinct_canonical_nullifiers_are_independent(a in canonical_digest(), b in canonical_digest()) {
        prop_assume!(a != b);
        let mut state = ledger();
        state.apply(BlockDelta { height: 0, nullifiers: vec![Nullifier(a)], commitments: vec![], anchors: vec![] }).unwrap();
        prop_assert!(state.is_spent(&Nullifier(a)));
        prop_assert!(!state.is_spent(&Nullifier(b)));
        let second = BlockDelta { height: 1, nullifiers: vec![Nullifier(a)], commitments: vec![], anchors: vec![] };
        prop_assert_eq!(state.check(&second), Err(LedgerError::NullifierAlreadySpent(Nullifier(a))));
    }
}

/// Apply blocks `0..=h` (each block's only commitment is its coinbase note),
/// then `k - 1` more blocks that also each add a coinbase note, so the root
/// after block `h` is `k` blocks old at height `h + k`. Returns the ledger,
/// the root after block `h`, and whether block `h`'s coinbase reached the tree
/// at height `h`.
fn coinbase_chain(h: u64, k: u64) -> (LedgerState<TestHash>, Root, bool) {
    let mut state = ledger();
    let mut root_h = state.root();
    let mut inserted_at_h = false;
    for height in 0..h + k {
        let before = state.commitment_count();
        state.apply(delta(height, &[], &[height], &[])).unwrap();
        if height == h {
            root_h = state.root();
            inserted_at_h = state.commitment_count() > before;
        }
    }
    (state, root_h, inserted_at_h)
}

/// A spend at the next height that names `anchor` and publishes a fresh nullifier.
fn spend(state: &LedgerState<TestHash>, anchor: Root) -> BlockDelta {
    BlockDelta {
        height: state.next_height(),
        nullifiers: vec![nf(u64::MAX)],
        commitments: vec![cm(u64::MAX)],
        anchors: vec![anchor],
    }
}

#[test]
fn coinbase_maturity_is_sixty_blocks() {
    assert_eq!(COINBASE_MATURITY_BLOCKS, 60);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// At h + 60 and later a coinbase note from block h is mature: a spend
    /// whose anchor is the root after block h is accepted.
    #[test]
    fn coinbase_is_spendable_from_h_plus_60(h in 0u64..40, extra in 0u64..40) {
        let k = COINBASE_MATURITY_BLOCKS + extra;
        let (state, root_h, _) = coinbase_chain(h, k);
        prop_assert_eq!(state.next_height(), h + k);
        prop_assert_eq!(state.check(&spend(&state, root_h)), Ok(()));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Issue #28. Before h + 60 (h + 1 to h + 59, h + 59 included) no anchor
    /// may let a spend prove membership of block h's coinbase note. Either
    /// the ledger refuses the anchor, or the coinbase was not in the tree
    /// when that root was recorded (delayed insertion). On main the root
    /// after block h already holds the coinbase and is accepted at h + 1.
    #[test]
    #[ignore = "tracks issue #28: coinbase maturity is not enforced on main"]
    fn coinbase_is_not_spendable_before_h_plus_60(h in 0u64..40, k in 1u64..COINBASE_MATURITY_BLOCKS) {
        let (state, root_h, inserted_at_h) = coinbase_chain(h, k);
        let refused = state.check(&spend(&state, root_h)).is_err();
        prop_assert!(
            refused || !inserted_at_h,
            "coinbase from block {} spendable at {} (age {})", h, h + k, k
        );
    }

    /// Issue #27. A spent nullifier re-encoded with one limb raised by p
    /// names the same field element. The ledger must refuse the re-encoding
    /// or treat it as already spent. On main the nullifier set is keyed on
    /// raw bytes, so the re-encoding passes as new.
    #[test]
    #[ignore = "tracks issue #27: non-canonical nullifier encodings are not rejected on main"]
    fn non_canonical_nullifier_reencoding_is_not_a_new_spend(nf0 in canonical_digest(), limb in 0usize..8) {
        let mut state = ledger();
        state.apply(BlockDelta { height: 0, nullifiers: vec![Nullifier(nf0)], commitments: vec![], anchors: vec![] }).unwrap();
        let x = u32::from_le_bytes(nf0[4 * limb..4 * limb + 4].try_into().unwrap());
        // x < p, so x + p < 2^32: same field element, different bytes.
        let mut alias = nf0;
        alias[4 * limb..4 * limb + 4].copy_from_slice(&(x + KOALABEAR_P).to_le_bytes());
        let second = BlockDelta { height: 1, nullifiers: vec![Nullifier(alias)], commitments: vec![], anchors: vec![] };
        prop_assert!(
            state.is_spent(&Nullifier(alias)) || state.check(&second).is_err(),
            "re-encoded nullifier accepted as a new spend"
        );
    }
}
