//! The only public reorg of a header chain and a shielded ledger.
//!
//! [`rollback_together`] moves both, or neither. The ledger tip undo stays
//! crate-private. A chain implements [`ChainRollback`]; its `rollback`
//! method takes a [`ReorgProof`] that only this module can mint, so another
//! crate cannot call that method on its own.

use core::fmt;

use crate::state::LedgerState;
use crate::tree::TreeHasher;
use crate::LedgerError;

/// Capability for one joint reorg.
///
/// The constructor is crate-private. Another crate can name this type in a
/// [`ChainRollback`] implementation, and it cannot build a value.
#[derive(Clone, Copy, Debug)]
pub struct ReorgProof {
    _private: (),
}

impl ReorgProof {
    pub(crate) fn mint() -> Self {
        let proof = Self { _private: () };
        let Self { _private: () } = proof;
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
    fn rollback(&mut self, depth: u64, proof: &ReorgProof) -> Result<(), Self::Error>;
}

/// Why [`rollback_together`] changed nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JointRollback<E> {
    /// The chain refused, and the ledger was not touched.
    Chain(E),
    /// The ledger refused, and both sides were restored.
    Ledger(LedgerError),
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
    if let Err(err) = chain.rollback(depth, &proof) {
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
