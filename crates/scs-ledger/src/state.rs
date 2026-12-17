//! Ledger state and the per-block transition.
//!
//! A block changes the shielded-pool state in three ways: it spends notes
//! (publishes nullifiers), it creates notes (appends commitments), and its
//! spends name anchors. [`LedgerState::apply`] checks all of a block before
//! changing anything, so a rejected block leaves the state exactly as it
//! was. Every applied block keeps an undo record, up to the reorg depth.
//! [`LedgerState::undo_tip`] is crate-private. A header chain rolls back
//! with the ledger through [`crate::rollback_together`], which is the public
//! reorg entry.
//!
//! The checks here are the ledger's share of double-spend and membership
//! safety:
//!
//! - every nullifier, commitment and anchor is canonical for the tree hash;
//! - no nullifier twice in one block, and none that is already spent;
//! - every spend names an anchor, and that anchor is a root the tree had
//!   after an earlier block, within the anchor rule;
//! - the tree has room for the block's commitments and for any coinbase
//!   notes that mature in this block;
//! - heights are consecutive.
//!
//! Coinbase and genesis notes are not spendable in the block that creates
//! them. They enter the tree when block `height + coinbase_maturity - 1` is
//! applied. Anchors are earlier roots, so that block cannot spend them, and
//! the next block (`height + coinbase_maturity`) is the first that can.
//! With the provisional default of 60, a note mined at `h` is not spendable
//! at `h+59` and is first spendable at `h+60`.
//!
//! The maturity delay defaults to [`PROVISIONAL_COINBASE_MATURITY_BLOCKS`]
//! (60). That figure is **PROVISIONAL, pending Finnian's decision**.
//!
//! Proof verification, fees and block format are elsewhere. The node must
//! check each spend's proof against the anchor and nullifier it publishes,
//! and pass this crate exactly those values. It must also put coinbase and
//! genesis outputs in [`BlockDelta::coinbase`]. This crate cannot tell those
//! notes from an ordinary commitment, so a coinbase placed in
//! [`BlockDelta::commitments`] skips the delay.

use std::collections::{HashSet, VecDeque};

use crate::anchors::{AnchorIndex, AnchorRule};
use crate::codec;
use crate::tree::{CommitmentTree, TreeError, TreeHasher, TreeSnapshot, MAX_DEPTH};
use crate::types::{NoteCommitment, Nullifier, Root};
use crate::LedgerError;

const STATE_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/state/v2";
const CHAIN_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/chain/v1";
const GENESIS_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/chain-start/v1";
const DELTA_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/block-delta/v2";
const PENDING_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/coinbase-queue/v1";

/// **PROVISIONAL, pending Finnian's decision.**
///
/// Default value for [`LedgerParams::coinbase_maturity`]. This is
/// [`scs_emission::network::COINBASE_MATURITY_BLOCKS`] (60), the window
/// `docs/specs/consensus-parameters.md` states. `docs/specs/tx-format.md`
/// still treats that window as unaccepted. See `docs/specs/consensus-parameters.md`.
pub const PROVISIONAL_COINBASE_MATURITY_BLOCKS: u64 =
    scs_emission::network::COINBASE_MATURITY_BLOCKS;

/// Consensus parameters of the ledger. None is decided, so there is no
/// `Default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerParams {
    /// Commitment-tree depth. The prototype circuit uses 32.
    pub tree_depth: u8,
    /// How old an anchor may be.
    pub anchors: AnchorRule,
    /// How many blocks can be rolled back. Older undo records are dropped.
    pub max_reorg_depth: u64,
    /// Blocks after creation before a coinbase or genesis note can be spent.
    /// A note created at height `h` enters the tree in block
    /// `h + coinbase_maturity - 1` and is first spendable in block
    /// `h + coinbase_maturity`, which is the first block that can name the
    /// root that contains it. Zero is rejected: the anchor rule cannot name
    /// the creating block's own root.
    ///
    /// **PROVISIONAL, pending Finnian's decision.** Pass
    /// [`PROVISIONAL_COINBASE_MATURITY_BLOCKS`] (60) until that decision.
    pub coinbase_maturity: u64,
}

impl LedgerParams {
    fn check(&self) -> Result<(), LedgerError> {
        if self.tree_depth == 0 || self.tree_depth > MAX_DEPTH {
            return Err(LedgerError::InvalidParams("tree depth"));
        }
        if self.anchors.max_age == Some(0) {
            return Err(LedgerError::InvalidParams(
                "anchor max age 0 admits no anchor",
            ));
        }
        if self.coinbase_maturity == 0 {
            return Err(LedgerError::InvalidParams(
                "coinbase maturity 0 cannot be spent under the anchor rule",
            ));
        }
        Ok(())
    }
}

/// One spend: the nullifier it publishes and the anchor its proof names.
///
/// The two travel together. A nullifier without an anchor, or an anchor
/// without a nullifier, cannot be represented.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spend {
    /// The note this spend consumes.
    pub nullifier: Nullifier,
    /// The tree root the spend's membership proof is against.
    pub anchor: Root,
}

/// What one block does to the ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDelta {
    /// The block's height. Genesis is 0.
    pub height: u64,
    /// Every spend in the block, each with the anchor it names.
    pub spends: Vec<Spend>,
    /// Ordinary note commitments, appended in this block, in tree order.
    ///
    /// Coinbase and genesis notes do not go here. They go in [`Self::coinbase`]
    /// and enter the tree only after [`LedgerParams::coinbase_maturity`].
    pub commitments: Vec<NoteCommitment>,
    /// Coinbase and genesis note commitments created by this block.
    ///
    /// **The node fills this.** This crate does not see a coinbase
    /// transaction, so it cannot tell these notes from [`Self::commitments`].
    /// A coinbase output left in `commitments` is appended immediately and
    /// the maturity delay does not apply.
    ///
    /// Notes here are appended when block `height + coinbase_maturity - 1`
    /// is applied, before that block's ordinary commitments, and are first
    /// spendable in the following block.
    pub coinbase: Vec<NoteCommitment>,
}

/// Coinbase notes waiting for maturity.
#[derive(Clone, Debug)]
struct PendingCoinbase {
    /// The height at which these notes are appended.
    unlock_height: u64,
    notes: Vec<NoteCommitment>,
}

impl BlockDelta {
    /// A digest of the delta's canonical encoding.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        scs_crypto::domain_separated_sha3_256(DELTA_DOMAIN, &codec::encode_delta(self))
    }
}

/// What is needed to roll one block back.
#[derive(Clone, Debug)]
struct Undo {
    height: u64,
    nullifiers: Vec<Nullifier>,
    tree: TreeSnapshot,
    pending: VecDeque<PendingCoinbase>,
    chain_before: [u8; 32],
    state_before: [u8; 32],
}

/// The shielded pool's ledger state.
#[derive(Clone, Debug)]
pub struct LedgerState<H> {
    params: LedgerParams,
    tree: CommitmentTree<H>,
    nullifiers: HashSet<Nullifier>,
    anchors: AnchorIndex,
    /// Coinbase notes that are not in the tree yet, oldest first.
    pending: VecDeque<PendingCoinbase>,
    next_height: u64,
    chain: [u8; 32],
    undo: VecDeque<Undo>,
}

impl<H: TreeHasher + Clone> LedgerState<H> {
    /// The empty ledger, before genesis.
    ///
    /// # Errors
    ///
    /// [`LedgerError::InvalidParams`] for unusable parameters.
    pub fn new(hasher: H, params: LedgerParams) -> Result<Self, LedgerError> {
        params.check()?;
        let tree = CommitmentTree::new(hasher, params.tree_depth)
            .map_err(|_| LedgerError::InvalidParams("tree depth"))?;
        let chain = scs_crypto::domain_separated_sha3_256(
            GENESIS_DOMAIN,
            &codec::encode_params::<H>(&params),
        );
        Ok(Self {
            params,
            tree,
            nullifiers: HashSet::new(),
            anchors: AnchorIndex::default(),
            pending: VecDeque::new(),
            next_height: 0,
            chain,
            undo: VecDeque::new(),
        })
    }

    /// The parameters.
    #[must_use]
    pub fn params(&self) -> &LedgerParams {
        &self.params
    }

    /// The height the next block must have.
    #[must_use]
    pub fn next_height(&self) -> u64 {
        self.next_height
    }

    /// The current tree root.
    #[must_use]
    pub fn root(&self) -> Root {
        Root::from_bytes(self.tree.root())
    }

    /// Commitments in the tree.
    #[must_use]
    pub fn commitment_count(&self) -> u64 {
        self.tree.size()
    }

    /// Spent nullifiers.
    #[must_use]
    pub fn nullifier_count(&self) -> u64 {
        self.nullifiers.len() as u64
    }

    /// Spent nullifiers, sorted by their bytes.
    ///
    /// The order is the byte order of the canonical encoding, so two ledgers
    /// with the same set compare equal.
    #[must_use]
    pub fn spent_nullifiers(&self) -> Vec<Nullifier> {
        let mut out: Vec<Nullifier> = self.nullifiers.iter().copied().collect();
        out.sort_unstable();
        out
    }

    /// Tree root after each applied block, height 0 first.
    ///
    /// A later spend names one of these as its anchor.
    #[must_use]
    pub fn anchor_roots(&self) -> Vec<Root> {
        self.anchors.roots().to_vec()
    }

    /// Whether `nf` is spent.
    ///
    /// Lookup uses the canonical encoding. A second encoding of a spent
    /// nullifier is reported spent. An encoding the tree hash does not
    /// recognise is also reported spent, so it cannot be treated as free.
    /// [`Self::check`] still rejects that block as non-canonical rather
    /// than as a double spend.
    #[must_use]
    pub fn is_spent(&self, nf: &Nullifier) -> bool {
        match self.tree.canonicalize(nf.as_bytes()) {
            Some(canon) => self.nullifiers.contains(&Nullifier::from_bytes(canon)),
            None => true,
        }
    }

    /// Blocks that can still be rolled back.
    #[must_use]
    pub fn undo_depth(&self) -> u64 {
        self.undo.len() as u64
    }

    /// The reorg limit these parameters were opened with.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    #[must_use]
    pub fn max_reorg_depth(&self) -> u64 {
        self.params.max_reorg_depth
    }

    /// A running digest of every block applied, in order, from the chain
    /// start (which binds the parameters and the tree hash).
    #[must_use]
    pub fn chain_digest(&self) -> [u8; 32] {
        self.chain
    }

    /// A digest of the whole state: height, tree size and root, nullifier
    /// count, and the chain digest. Two ledgers that applied the same blocks
    /// under the same parameters have the same state digest.
    #[must_use]
    pub fn state_digest(&self) -> [u8; 32] {
        digest_of(
            self.next_height,
            self.tree.size(),
            &self.tree.root(),
            self.nullifiers.len() as u64,
            &self.chain,
            &self.pending,
        )
    }

    /// Reject `bytes` unless they are the canonical encoding for this tree hash.
    fn require_canonical(&self, bytes: &[u8; 32], kind: &'static str) -> Result<(), LedgerError> {
        if self.tree.canonicalize(bytes) == Some(*bytes) {
            Ok(())
        } else {
            Err(LedgerError::NonCanonical(kind))
        }
    }

    /// Check `delta` against the state, without changing anything.
    ///
    /// # Errors
    ///
    /// The first rule `delta` breaks.
    pub fn check(&self, delta: &BlockDelta) -> Result<(), LedgerError> {
        self.prepare(delta).map(|_| ())
    }

    /// The notes that mature at `height`, and the queue after this block.
    fn prepare(&self, delta: &BlockDelta) -> Result<Prepared, LedgerError> {
        if delta.height != self.next_height {
            return Err(LedgerError::HeightMismatch {
                expected: self.next_height,
                got: delta.height,
            });
        }
        for spend in &delta.spends {
            self.require_canonical(spend.nullifier.as_bytes(), "nullifier")?;
            self.require_canonical(spend.anchor.as_bytes(), "anchor")?;
        }
        for cm in &delta.commitments {
            self.require_canonical(cm.as_bytes(), "commitment")?;
        }
        for cm in &delta.coinbase {
            self.require_canonical(cm.as_bytes(), "commitment")?;
        }
        for spend in &delta.spends {
            self.anchors
                .check(&spend.anchor, delta.height, self.params.anchors)?;
        }
        let mut seen = HashSet::with_capacity(delta.spends.len());
        for spend in &delta.spends {
            let canon = Nullifier::from_bytes(
                self.tree
                    .canonicalize(spend.nullifier.as_bytes())
                    .expect("canonical nullifier"),
            );
            if !seen.insert(canon) {
                return Err(LedgerError::DuplicateNullifierInBlock(canon));
            }
            if self.nullifiers.contains(&canon) {
                return Err(LedgerError::NullifierAlreadySpent(canon));
            }
        }
        let (matured, pending) = queue_after(&self.pending, delta, self.params.coinbase_maturity)?;
        // Matured coinbase notes count even when this block adds none.
        // An empty block at the maturity height can therefore be `TreeFull`.
        // Depth 32 makes that a full tree, not a liveness trap in practice.
        let adding = matured.len() as u64 + delta.commitments.len() as u64;
        let room = self.tree.capacity() - self.tree.size();
        if adding > room {
            return Err(LedgerError::TreeFull {
                size: self.tree.size(),
                adding,
                capacity: self.tree.capacity(),
            });
        }
        Ok(Prepared { matured, pending })
    }

    /// The state digest `delta` would produce, without changing anything.
    ///
    /// # Errors
    ///
    /// As [`Self::check`].
    pub fn preview(&self, delta: &BlockDelta) -> Result<[u8; 32], LedgerError> {
        let prepared = self.prepare(delta)?;
        let mut tree = self.tree.clone();
        for cm in prepared.matured.iter().chain(&delta.commitments) {
            tree.append(*cm.as_bytes()).map_err(tree_full)?;
        }
        Ok(digest_of(
            self.next_height + 1,
            tree.size(),
            &tree.root(),
            self.nullifiers.len() as u64 + delta.spends.len() as u64,
            &next_chain(&self.chain, delta),
            &prepared.pending,
        ))
    }

    /// Check and apply `delta`. Returns the new state digest.
    ///
    /// # Errors
    ///
    /// As [`Self::check`]. On error the state is unchanged.
    pub fn apply(&mut self, delta: BlockDelta) -> Result<[u8; 32], LedgerError> {
        let prepared = self.prepare(&delta)?;
        let nullifiers: Vec<Nullifier> = delta.spends.iter().map(|s| s.nullifier).collect();
        let undo = Undo {
            height: delta.height,
            nullifiers: nullifiers.clone(),
            tree: self.tree.snapshot(),
            pending: self.pending.clone(),
            chain_before: self.chain,
            state_before: self.state_digest(),
        };
        for cm in prepared.matured.iter().chain(&delta.commitments) {
            // `prepare` proved there is room and that the bytes are canonical.
            self.tree.append(*cm.as_bytes()).map_err(tree_full)?;
        }
        self.chain = next_chain(&self.chain, &delta);
        self.nullifiers.extend(nullifiers);
        self.pending = prepared.pending;
        self.anchors.push(Root::from_bytes(self.tree.root()));
        self.next_height += 1;

        self.undo.push_back(undo);
        while self.undo.len() as u64 > self.params.max_reorg_depth {
            self.undo.pop_front();
        }
        Ok(self.state_digest())
    }

    /// The height and state digest that [`Self::undo_tip`] would produce.
    ///
    /// # Errors
    ///
    /// [`LedgerError::NothingToUndo`] when no block can be rolled back.
    pub fn preview_undo(&self) -> Result<(u64, [u8; 32]), LedgerError> {
        let undo = self.undo.back().ok_or(LedgerError::NothingToUndo)?;
        Ok((undo.height, undo.state_before))
    }

    /// Roll back the most recent block. Returns the new state digest.
    ///
    /// # Errors
    ///
    /// [`LedgerError::NothingToUndo`] when the ledger is empty or the tip's
    /// undo record has aged out past `max_reorg_depth`.
    ///
    /// Crate-private. Outside this crate, [`crate::rollback_together`] is the
    /// reorg entry, so a caller cannot move the ledger without the chain.
    pub(crate) fn undo_tip(&mut self) -> Result<[u8; 32], LedgerError> {
        let undo = self.undo.pop_back().ok_or(LedgerError::NothingToUndo)?;
        debug_assert_eq!(undo.height + 1, self.next_height);
        for nf in &undo.nullifiers {
            self.nullifiers.remove(nf);
        }
        self.tree
            .restore(undo.tree)
            .map_err(|_| LedgerError::InvalidParams("tree snapshot"))?;
        self.pending = undo.pending;
        self.anchors.pop();
        self.chain = undo.chain_before;
        self.next_height -= 1;
        let digest = self.state_digest();
        debug_assert_eq!(digest, undo.state_before);
        Ok(digest)
    }
}

/// What [`LedgerState::prepare`] decided, still unapplied.
struct Prepared {
    matured: Vec<NoteCommitment>,
    pending: VecDeque<PendingCoinbase>,
}

fn digest_of(
    next_height: u64,
    tree_size: u64,
    root: &[u8; 32],
    nullifier_count: u64,
    chain: &[u8; 32],
    pending: &VecDeque<PendingCoinbase>,
) -> [u8; 32] {
    state_digest(
        next_height,
        tree_size,
        root,
        nullifier_count,
        chain,
        &pending_digest(pending),
    )
}

fn tree_full(_: TreeError) -> LedgerError {
    LedgerError::InvalidParams("tree full after check")
}

fn matured_notes(pending: &VecDeque<PendingCoinbase>, height: u64) -> Vec<NoteCommitment> {
    pending
        .iter()
        .filter(|batch| batch.unlock_height == height)
        .flat_map(|batch| batch.notes.iter().copied())
        .collect()
}

fn queue_after(
    pending: &VecDeque<PendingCoinbase>,
    delta: &BlockDelta,
    maturity: u64,
) -> Result<(Vec<NoteCommitment>, VecDeque<PendingCoinbase>), LedgerError> {
    let mut matured = matured_notes(pending, delta.height);
    let mut next = pending.clone();
    next.retain(|batch| batch.unlock_height != delta.height);
    if !delta.coinbase.is_empty() {
        // Enter one block before the note is spendable. Anchors are earlier
        // roots, so the insertion block cannot spend the note and the next
        // block can. `maturity` is at least 1 (`LedgerParams::check`).
        let delay = maturity
            .checked_sub(1)
            .ok_or(LedgerError::InvalidParams("coinbase maturity 0"))?;
        let unlock_height = delta
            .height
            .checked_add(delay)
            .ok_or(LedgerError::InvalidParams("coinbase unlock height"))?;
        if unlock_height == delta.height {
            matured.extend(delta.coinbase.iter().copied());
        } else {
            next.push_back(PendingCoinbase {
                unlock_height,
                notes: delta.coinbase.clone(),
            });
        }
    }
    Ok((matured, next))
}

fn pending_digest(pending: &VecDeque<PendingCoinbase>) -> [u8; 32] {
    let mut m = Vec::new();
    m.extend_from_slice(&(pending.len() as u64).to_le_bytes());
    for batch in pending {
        m.extend_from_slice(&batch.unlock_height.to_le_bytes());
        m.extend_from_slice(&(batch.notes.len() as u64).to_le_bytes());
        for note in &batch.notes {
            m.extend_from_slice(note.as_bytes());
        }
    }
    scs_crypto::domain_separated_sha3_256(PENDING_DOMAIN, &m)
}

fn next_chain(chain: &[u8; 32], delta: &BlockDelta) -> [u8; 32] {
    let mut m = [0u8; 64];
    m[..32].copy_from_slice(chain);
    m[32..].copy_from_slice(&delta.digest());
    scs_crypto::domain_separated_sha3_256(CHAIN_DOMAIN, &m)
}

fn state_digest(
    next_height: u64,
    tree_size: u64,
    root: &[u8; 32],
    nullifier_count: u64,
    chain: &[u8; 32],
    pending: &[u8; 32],
) -> [u8; 32] {
    let mut m = Vec::with_capacity(8 + 8 + 32 + 8 + 32 + 32);
    m.extend_from_slice(&next_height.to_le_bytes());
    m.extend_from_slice(&tree_size.to_le_bytes());
    m.extend_from_slice(root);
    m.extend_from_slice(&nullifier_count.to_le_bytes());
    m.extend_from_slice(chain);
    m.extend_from_slice(pending);
    scs_crypto::domain_separated_sha3_256(STATE_DOMAIN, &m)
}

#[cfg(test)]
mod tests {
    use super::{BlockDelta, LedgerParams, LedgerState};
    use crate::tree::TreeHasher;
    use crate::{AnchorRule, LedgerError, NoteCommitment, PROVISIONAL_COINBASE_MATURITY_BLOCKS};

    #[derive(Clone, Copy)]
    struct UnitHash;

    impl TreeHasher for UnitHash {
        const ID: &'static [u8] = b"reorg-unit";

        fn empty_leaf(&self) -> [u8; 32] {
            [0; 32]
        }

        fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
            let mut message = [0u8; 65];
            message[0] = level;
            message[1..33].copy_from_slice(left);
            message[33..].copy_from_slice(right);
            scs_crypto::domain_separated_sha3_256(b"reorg-unit", &message)
        }

        fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*bytes)
        }
    }

    fn note(byte: u8) -> NoteCommitment {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        NoteCommitment::from_bytes(bytes)
    }

    #[test]
    fn undo_is_bounded_by_reorg_depth() {
        let mut ledger = LedgerState::new(
            UnitHash,
            LedgerParams {
                tree_depth: 8,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 2,
                coinbase_maturity: PROVISIONAL_COINBASE_MATURITY_BLOCKS,
            },
        )
        .expect("params");
        for height in 0..=4 {
            ledger
                .apply(BlockDelta {
                    height,
                    spends: Vec::new(),
                    commitments: vec![note(u8::try_from(height).expect("height"))],
                    coinbase: Vec::new(),
                })
                .expect("apply");
        }
        assert_eq!(ledger.undo_depth(), 2);
        ledger.undo_tip().expect("1");
        ledger.undo_tip().expect("2");
        assert_eq!(ledger.undo_tip().unwrap_err(), LedgerError::NothingToUndo);
        assert_eq!(ledger.next_height(), 3);
    }
}
