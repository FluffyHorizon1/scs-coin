//! The only public reorg of a header chain and a shielded ledger.
//!
//! [`rollback_together`] moves both, or neither. The ledger tip undo stays
//! crate-private. A chain implements [`ChainRollback`]; its `rollback`
//! method takes a [`ReorgProof`] by value. The proof is not [`Clone`] or
//! [`Copy`], and only this module can mint one, so another crate cannot
//! copy it out and undo the journal alone.

use core::fmt;

use crate::state::LedgerState;
use crate::store::LedgerStore;
use crate::tree::TreeHasher;
use crate::{LedgerError, StoreError};

/// Capability for one joint reorg.
///
/// The constructor is crate-private. The value is not [`Clone`] or [`Copy`]:
/// [`ChainRollback::rollback`] consumes it, so an implementation cannot copy
/// it out and pass it to a journal undo.
#[derive(Debug)]
pub struct ReorgProof {
    _private: (),
}

impl ReorgProof {
    pub(crate) fn mint() -> Self {
        let proof = Self { _private: () };
        debug_assert!(matches!(&proof, Self { _private: () }));
        proof
    }
}

/// The header-chain half of [`rollback_together`].
///
/// `rollback` is not a way to reorg on its own: the proof is minted inside
/// [`rollback_together`] and is not constructable outside this crate.
pub trait ChainRollback: Clone {
    /// Why the chain refused the rollback.
    type Error;

    /// The chain's reorg limit. It must equal the ledger's.
    fn reorg_depth(&self) -> u64;

    /// Move the tip back by `depth` blocks.
    ///
    /// # Errors
    ///
    /// The chain's own error when `depth` is past its limit or past genesis.
    fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), Self::Error>;
}

/// Why [`rollback_together`] changed nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JointRollback<E> {
    /// The chain refused, and the ledger was not touched.
    Chain(E),
    /// The ledger refused, and both sides were restored.
    Ledger(LedgerError),
    /// The journal refused after the chain had moved. Both were restored.
    Store(StoreError),
    /// `depth` is above the one shared limit.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    TooDeep {
        /// Blocks the caller asked to remove.
        depth: u64,
        /// The shared limit.
        max: u64,
    },
    /// The chain and the ledger were given different reorg limits.
    SplitLimit {
        /// The chain's limit.
        chain: u64,
        /// The ledger's limit.
        ledger: u64,
    },
}

impl<E: fmt::Display> fmt::Display for JointRollback<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(err) => write!(f, "{err}"),
            Self::Ledger(err) => write!(f, "{err}"),
            Self::Store(err) => write!(f, "{err}"),
            Self::TooDeep { depth, max } => {
                write!(
                    f,
                    "rollback of {depth} blocks is past the shared reorg depth {max}"
                )
            }
            Self::SplitLimit { chain, ledger } => write!(
                f,
                "chain reorg depth {chain} and ledger reorg depth {ledger} are not the same limit"
            ),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for JointRollback<E> {}

/// Roll `chain` and `ledger` back by `depth` blocks, or change neither.
///
/// The depth limit is the chain's. It must equal the ledger's. **That limit
/// is PROVISIONAL, pending Finnian's decision on B-N6.** When the two limits
/// differ, or either side cannot move `depth` blocks, both are left as they
/// were.
///
/// # Errors
///
/// [`JointRollback::SplitLimit`] when the two limits differ.
/// [`JointRollback::TooDeep`] when `depth` is above the shared limit.
/// [`JointRollback::Ledger`] with [`LedgerError::NothingToUndo`] when the
/// ledger has fewer undo records than `depth`.
pub fn rollback_together<H, C>(
    chain: &mut C,
    ledger: &mut LedgerState<H>,
    depth: u64,
) -> Result<(), JointRollback<C::Error>>
where
    H: TreeHasher + Clone,
    C: ChainRollback,
{
    if chain.reorg_depth() != ledger.max_reorg_depth() {
        return Err(JointRollback::SplitLimit {
            chain: chain.reorg_depth(),
            ledger: ledger.max_reorg_depth(),
        });
    }
    if depth == 0 {
        return Ok(());
    }
    let max = chain.reorg_depth();
    if depth > max {
        return Err(JointRollback::TooDeep { depth, max });
    }
    if depth > ledger.undo_depth() {
        return Err(JointRollback::Ledger(LedgerError::NothingToUndo));
    }
    let saved_chain = chain.clone();
    let saved_ledger = ledger.clone();
    let proof = ReorgProof::mint();
    if let Err(err) = chain.rollback(depth, proof) {
        *chain = saved_chain;
        return Err(JointRollback::Chain(err));
    }
    for _ in 0..depth {
        if let Err(err) = ledger.undo_tip() {
            *chain = saved_chain;
            *ledger = saved_ledger;
            return Err(JointRollback::Ledger(err));
        }
    }
    Ok(())
}

/// Roll `chain` and the on-disk `store` back by `depth` blocks, or change neither.
///
/// The store's in-memory ledger and its journal move together with the chain.
/// Two or more blocks are one journal record, flushed once, so a crash
/// during the write drops the whole reorg. A returned error restores the
/// chain, the in-memory ledger, and the journal length.
/// **The shared depth is PROVISIONAL, pending Finnian's decision on B-N6.**
///
/// # Errors
///
/// The same cases as [`rollback_together`]. A journal error is
/// [`JointRollback::Store`].
pub fn rollback_together_with_store<H, C>(
    chain: &mut C,
    store: &mut LedgerStore<H>,
    depth: u64,
) -> Result<(), JointRollback<C::Error>>
where
    H: TreeHasher + Clone,
    C: ChainRollback,
{
    let chain_limit = chain.reorg_depth();
    let ledger_limit = store.state().max_reorg_depth();
    if chain_limit != ledger_limit {
        return Err(JointRollback::SplitLimit {
            chain: chain_limit,
            ledger: ledger_limit,
        });
    }
    if depth == 0 {
        return Ok(());
    }
    if depth > chain_limit {
        return Err(JointRollback::TooDeep {
            depth,
            max: chain_limit,
        });
    }
    if depth > store.state().undo_depth() {
        return Err(JointRollback::Ledger(LedgerError::NothingToUndo));
    }
    let saved_chain = chain.clone();
    let proof = ReorgProof::mint();
    if let Err(err) = chain.rollback(depth, proof) {
        *chain = saved_chain;
        return Err(JointRollback::Chain(err));
    }
    if let Err(err) = store.rollback_depth(depth) {
        *chain = saved_chain;
        return Err(match err {
            StoreError::Ledger(err) => JointRollback::Ledger(err),
            other => JointRollback::Store(other),
        });
    }
    Ok(())
}
