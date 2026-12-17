//! SCS Coin shielded-pool ledger state.
//!
//! **Private testnet and local development only. Not audited.** No mainnet
//! parameters exist.
//!
//! ADR 0010 makes the transaction model a hash-based STARK shielded pool:
//! notes are commitments in a Merkle tree, and a spend publishes a
//! nullifier. This crate holds the state that model needs, and keeps it
//! intact:
//!
//! - [`tree`]: the append-only note-commitment tree, generic over the hash.
//! - [`state`]: the nullifier set, the tree, the anchors a spend may name,
//!   and the per-block transition with exact rollback.
//! - [`journal`]: a hash-chained, crash-safe, locked append-only file.
//! - [`store`]: the state backed by the journal.
//!
//! # What is not decided, and so is a parameter here
//!
//! - The tree hash ([`tree::TreeHasher`]): Poseidon2 or a conservative hash
//!   is open (ADR 0010), and the tree must match the circuit.
//! - Tree depth, the anchor age rule, and the reorg depth
//!   ([`state::LedgerParams`]). There is no `Default`.
//! - How a block header commits to the ledger state.
//!
//! The node is responsible for checking each spend's proof against the
//! nullifier and anchor it publishes. This crate checks the ledger side:
//! canonical encodings for the tree hash, no double spend, each spend's
//! own anchor, room in the tree, consecutive heights, and the provisional
//! coinbase-maturity delay. The node fills `BlockDelta::coinbase`; this
//! crate cannot tell a coinbase note from an ordinary commitment.

#![forbid(unsafe_code)]

mod anchors;
mod codec;
pub mod journal;
mod reorg;
pub mod state;
pub mod store;
pub mod tree;
mod types;

use core::fmt;

pub use anchors::AnchorRule;
pub use reorg::{
    rollback_together, rollback_together_with_store, ChainRollback, JointRollback, ReorgProof,
};
pub use state::{
    BlockDelta, LedgerParams, LedgerState, Spend, PROVISIONAL_COINBASE_MATURITY_BLOCKS,
};
pub use store::{LedgerStore, OpenReport};
pub use tree::{CommitmentTree, TreeHasher};
pub use types::{NoteCommitment, Nullifier, Root};

/// A block that breaks a ledger rule, or unusable parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerError {
    /// The parameters cannot be used. The text names the field.
    InvalidParams(&'static str),
    /// The block is not the next one.
    HeightMismatch {
        /// The height the ledger expects.
        expected: u64,
        /// The block's height.
        got: u64,
    },
    /// The block spends one note twice.
    DuplicateNullifierInBlock(Nullifier),
    /// The block spends a note that is already spent.
    NullifierAlreadySpent(Nullifier),
    /// An anchor is not a root the tree has had.
    UnknownAnchor(Root),
    /// An anchor is older than the anchor rule allows.
    AnchorTooOld {
        /// The anchor.
        anchor: Root,
        /// Blocks since it was last the root.
        age: u64,
        /// The rule's limit.
        max_age: u64,
    },
    /// The block's commitments do not fit in the tree.
    TreeFull {
        /// Leaves already filled.
        size: u64,
        /// Leaves the block adds.
        adding: u64,
        /// Total leaves.
        capacity: u64,
    },
    /// No block to roll back, or the tip is past the reorg depth.
    NothingToUndo,
    /// A nullifier, commitment, or anchor is not the canonical encoding for
    /// this tree hash. The text is `nullifier`, `commitment`, or `anchor`.
    NonCanonical(&'static str),
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParams(what) => write!(f, "invalid ledger parameter: {what}"),
            Self::HeightMismatch { expected, got } => {
                write!(f, "block height {got}, expected {expected}")
            }
            Self::DuplicateNullifierInBlock(nf) => write!(f, "{nf:?} appears twice in the block"),
            Self::NullifierAlreadySpent(nf) => write!(f, "{nf:?} is already spent"),
            Self::UnknownAnchor(r) => write!(f, "{r:?} is not a known anchor"),
            Self::AnchorTooOld {
                anchor,
                age,
                max_age,
            } => {
                write!(f, "{anchor:?} is {age} blocks old, limit {max_age}")
            }
            Self::TreeFull {
                size,
                adding,
                capacity,
            } => write!(f, "tree holds {size} of {capacity}, block adds {adding}"),
            Self::NothingToUndo => f.write_str("no block can be rolled back"),
            Self::NonCanonical(kind) => {
                write!(f, "{kind} is not the canonical encoding for this tree hash")
            }
        }
    }
}

impl std::error::Error for LedgerError {}

/// Errors from [`LedgerStore`] and [`journal::Journal`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// A ledger rule failed. For a commit, nothing was written.
    Ledger(LedgerError),
    /// Another process holds the journal open.
    Locked,
    /// The journal was written for another network, tree hash or parameter
    /// set.
    HeaderMismatch,
    /// The journal is damaged before its final record.
    Corrupt {
        /// Byte offset of the damaged record.
        offset: u64,
        /// What failed its check.
        reason: &'static str,
    },
    /// A record's links verify but its contents do not decode. Only a writer
    /// bug or a deliberate rewrite can cause this.
    BadRecord(&'static str),
    /// Replay produced a different state from the one recorded.
    DigestMismatch {
        /// The block height of the record.
        height: u64,
    },
    /// A record is larger than [`journal::MAX_PAYLOAD`].
    RecordTooLarge,
    /// An earlier write failed and could not be rolled back. Reopen.
    Poisoned,
    /// A filesystem error.
    Io(std::io::ErrorKind),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ledger(e) => e.fmt(f),
            Self::Locked => f.write_str("ledger journal is open in another process"),
            Self::HeaderMismatch => {
                f.write_str("ledger journal belongs to another network or parameter set")
            }
            Self::Corrupt { offset, reason } => {
                write!(f, "ledger journal damaged at byte {offset}: {reason}")
            }
            Self::BadRecord(what) => write!(f, "ledger journal record does not decode: {what}"),
            Self::DigestMismatch { height } => {
                write!(f, "replay of block {height} gave a different state")
            }
            Self::RecordTooLarge => f.write_str("ledger journal record too large"),
            Self::Poisoned => f.write_str("ledger journal is in an unknown state; reopen it"),
            Self::Io(kind) => write!(f, "I/O error: {kind}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<LedgerError> for StoreError {
    fn from(e: LedgerError) -> Self {
        Self::Ledger(e)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.kind())
    }
}
