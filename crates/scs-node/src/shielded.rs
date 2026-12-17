//! Header chain and shielded ledger, rolled back together.
//!
//! One reorg depth covers both. **That depth is PROVISIONAL, pending
//! Finnian's decision on B-N6.** [`ChainParams::devnet_only`] still names no
//! depth. A rollback that either side cannot finish changes neither, so the
//! header tip, the supply reading, and the ledger cannot drift apart.

use core::fmt;

use scs_ledger::{
    BlockDelta, ChainRollback, JointRollback, LedgerError, LedgerParams, LedgerState, LedgerStore,
    ReorgProof, StoreError, TreeHasher,
};

/// SHA3 stand-in for the devnet process.
///
/// **PROVISIONAL, pending Finnian's decision on B-N6.** This is not the
/// prototype circuit's Poseidon2 tree hash. Every 32-byte string is canonical,
/// so the process can keep a ledger without choosing that hash. The devnet
/// coinbase placeholder is still not inserted as a note.
#[derive(Clone, Copy, Debug)]
pub struct ProvisionalDevnetTree;

impl TreeHasher for ProvisionalDevnetTree {
    const ID: &'static [u8] = b"scs-coin/testnet/devnet-tree/sha3-stand-in/v1";

    fn empty_leaf(&self) -> [u8; 32] {
        [0u8; 32]
    }

    fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut message = [0u8; 65];
        message[0] = level;
        message[1..33].copy_from_slice(left);
        message[33..].copy_from_slice(right);
        scs_crypto::domain_separated_sha3_256(Self::ID, &message)
    }

    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        Some(*bytes)
    }
}

use crate::body::{BlockBody, BodyError};
use crate::chain::{devnet_coinbase, Chain, ChainError, ChainParams};
use crate::header::tx_root_v2;
use crate::pow::HeaderHasher;
use crate::uint256::U256;

/// A devnet header chain and the shielded ledger it must stay with.
#[derive(Clone, Debug)]
pub struct DevnetState<H> {
    chain: Chain,
    ledger: LedgerState<H>,
    /// The only reorg limit. **PROVISIONAL, pending Finnian's decision on B-N6.**
    reorg_depth: u64,
}

impl<H: TreeHasher + Clone> DevnetState<H> {
    /// Open a chain at `genesis_timestamp` and an empty ledger.
    ///
    /// `reorg_depth` is written into both sides. Any depth already stored in
    /// `ledger_params` is replaced, so the pair cannot be opened with two
    /// limits. The ledger has not yet applied genesis: call
    /// [`Self::apply_genesis`] before the next block.
    ///
    /// # Errors
    ///
    /// The chain or the ledger rejects the parameters.
    pub fn open(
        genesis_timestamp: u64,
        hasher: H,
        mut ledger_params: LedgerParams,
        reorg_depth: u64,
    ) -> Result<Self, DevnetStateError> {
        ledger_params.max_reorg_depth = reorg_depth;
        let chain =
            Chain::open(ChainParams::devnet_only(genesis_timestamp).with_reorg_depth(reorg_depth))?;
        let ledger = LedgerState::new(hasher, ledger_params)?;
        Ok(Self {
            chain,
            ledger,
            reorg_depth,
        })
    }

    /// [`Self::open`] with a genesis target other than [`U256::MAX`].
    ///
    /// # Errors
    ///
    /// The chain or the ledger rejects the parameters.
    pub fn open_with_target(
        genesis_timestamp: u64,
        hasher: H,
        mut ledger_params: LedgerParams,
        reorg_depth: u64,
        genesis_target: U256,
    ) -> Result<Self, DevnetStateError> {
        ledger_params.max_reorg_depth = reorg_depth;
        let chain = Chain::open(
            ChainParams::devnet_only(genesis_timestamp)
                .with_reorg_depth(reorg_depth)
                .with_genesis_target(genesis_target),
        )?;
        let ledger = LedgerState::new(hasher, ledger_params)?;
        Ok(Self {
            chain,
            ledger,
            reorg_depth,
        })
    }

    /// The shared reorg limit. **PROVISIONAL, pending Finnian's decision on B-N6.**
    #[must_use]
    pub fn reorg_depth(&self) -> u64 {
        self.reorg_depth
    }

    /// The header chain.
    #[must_use]
    pub fn chain(&self) -> &Chain {
        &self.chain
    }

    /// The shielded ledger.
    #[must_use]
    pub fn ledger(&self) -> &LedgerState<H> {
        &self.ledger
    }

    /// Apply the height-0 ledger block. The header chain already holds genesis.
    ///
    /// # Errors
    ///
    /// The ledger refuses `delta`, or `delta` is not height 0 while the
    /// ledger is still empty and the chain is still at genesis.
    pub fn apply_genesis(&mut self, delta: BlockDelta) -> Result<(), DevnetStateError> {
        if self.chain.tip_height() != 0 || self.ledger.next_height() != 0 || delta.height != 0 {
            return Err(DevnetStateError::Ledger(LedgerError::HeightMismatch {
                expected: 0,
                got: delta.height,
            }));
        }
        self.ledger.check(&delta)?;
        self.ledger.apply(delta)?;
        Ok(())
    }

    /// Append a solved header and apply `delta`, or leave both as they were.
    ///
    /// `delta.height` must be the block the header is extending to. The
    /// ledger is checked before the chain moves. If the ledger then refuses
    /// the block, the chain tip is restored.
    ///
    /// # Errors
    ///
    /// A header, supply, or ledger failure. Neither side keeps a partial block.
    pub fn accept_solved<R: HeaderHasher>(
        &mut self,
        bytes: &[u8],
        hasher: &mut R,
        now: u64,
        delta: BlockDelta,
    ) -> Result<[u8; 32], DevnetStateError> {
        let expected = self
            .chain
            .tip_height()
            .checked_add(1)
            .ok_or(DevnetStateError::Chain(ChainError::TimestampOverflow))?;
        if delta.height != expected || self.ledger.next_height() != expected {
            return Err(DevnetStateError::Ledger(LedgerError::HeightMismatch {
                expected,
                got: delta.height,
            }));
        }
        self.ledger.check(&delta)?;
        let saved = self.chain.clone();
        self.chain.accept_solved(bytes, hasher, now)?;
        match self.ledger.apply(delta) {
            Ok(_) => Ok(self.chain.tip_id()),
            Err(err) => {
                self.chain = saved;
                Err(DevnetStateError::Ledger(err))
            }
        }
    }

    /// Append `body` and apply every shielded transaction, or leave both as they were.
    ///
    /// The header's `tx_root` must be [`tx_root_v2`] of the coinbase txid and
    /// the transaction ids in order. **That root is PROVISIONAL B-N19.** The
    /// coinbase must be the devnet coinbase for the header's height. Each
    /// transaction's nullifiers, commitments, and anchors are checked with
    /// the ledger before either side moves. A rejected block leaves the tip,
    /// the nullifier set, the tree, and the anchors as they were.
    ///
    /// Disconnecting a block that this call accepted is [`Self::disconnect`],
    /// which goes through [`rollback_together`] and no other reorg path.
    ///
    /// # Errors
    ///
    /// A header, coinbase, proof-of-work, or ledger failure.
    pub fn connect_block<R: HeaderHasher>(
        &mut self,
        body: &BlockBody,
        hasher: &mut R,
        now: u64,
    ) -> Result<[u8; 32], DevnetStateError> {
        body.check_for_connect().map_err(DevnetStateError::Body)?;
        let expected = self
            .chain
            .tip_height()
            .checked_add(1)
            .ok_or(DevnetStateError::Chain(ChainError::TimestampOverflow))?;
        if body.header().height != expected || self.ledger.next_height() != expected {
            return Err(DevnetStateError::Ledger(LedgerError::HeightMismatch {
                expected,
                got: body.header().height,
            }));
        }
        let coinbase = devnet_coinbase(body.header().height)?;
        if body.coinbase().encode() != coinbase.encode() {
            return Err(DevnetStateError::Chain(ChainError::CoinbaseMismatch));
        }
        let root = tx_root_v2(&body.tx_ids());
        if body.header().tx_root != root {
            return Err(DevnetStateError::Chain(ChainError::TxRootMismatch));
        }
        let delta = body.ledger_delta();
        self.ledger.check(&delta)?;
        let bytes = body.header().encode();
        let saved = self.chain.clone();
        let pow_hash = hasher.hash_header(&bytes).map_err(ChainError::Hash)?;
        self.chain.accept_prehashed(&bytes, pow_hash, now, root)?;
        match self.ledger.apply(delta) {
            Ok(_) => Ok(self.chain.tip_id()),
            Err(err) => {
                // The ledger did not take the block, so this is not a reorg.
                // [`Self::disconnect`] is the only path that rolls a committed
                // block back, and it calls [`rollback_together`].
                self.chain = saved;
                Err(DevnetStateError::Ledger(err))
            }
        }
    }

    /// [`Self::connect_block`] when `pow_hash` is already the header's hash.
    ///
    /// Does not call [`HeaderHasher`]. The body must still match the header's
    /// transaction root and the devnet coinbase. A ledger refusal leaves both
    /// sides as they were.
    ///
    /// # Errors
    ///
    /// A header, coinbase, proof-of-work, or ledger failure.
    pub fn connect_prehashed(
        &mut self,
        body: &BlockBody,
        pow_hash: [u8; 32],
        now: u64,
    ) -> Result<[u8; 32], DevnetStateError> {
        body.check_for_connect().map_err(DevnetStateError::Body)?;
        let expected = self
            .chain
            .tip_height()
            .checked_add(1)
            .ok_or(DevnetStateError::Chain(ChainError::TimestampOverflow))?;
        if body.header().height != expected || self.ledger.next_height() != expected {
            return Err(DevnetStateError::Ledger(LedgerError::HeightMismatch {
                expected,
                got: body.header().height,
            }));
        }
        let coinbase = devnet_coinbase(body.header().height)?;
        if body.coinbase().encode() != coinbase.encode() {
            return Err(DevnetStateError::Chain(ChainError::CoinbaseMismatch));
        }
        let root = tx_root_v2(&body.tx_ids());
        if body.header().tx_root != root {
            return Err(DevnetStateError::Chain(ChainError::TxRootMismatch));
        }
        let delta = body.ledger_delta();
        self.ledger.check(&delta)?;
        let bytes = body.header().encode();
        let saved = self.chain.clone();
        self.chain.accept_prehashed(&bytes, pow_hash, now, root)?;
        match self.ledger.apply(delta) {
            Ok(_) => Ok(self.chain.tip_id()),
            Err(err) => {
                self.chain = saved;
                Err(DevnetStateError::Ledger(err))
            }
        }
    }

    /// Roll the chain and the ledger back by `depth` blocks, or change neither.
    ///
    /// This is the disconnect path. It calls [`rollback_together`] and does
    /// not roll either side back on its own. **The depth limit is
    /// PROVISIONAL, pending Finnian's decision on B-N6.**
    ///
    /// # Errors
    ///
    /// [`DevnetStateError::TooDeep`] when `depth` is above that limit, and
    /// the chain or ledger error when there is nothing that far back. A
    /// failure restores both sides.
    pub fn disconnect(&mut self, depth: u64) -> Result<(), DevnetStateError> {
        rollback_together(&mut self.chain, &mut self.ledger, depth)
    }

    /// Roll the chain and the ledger back by `depth` blocks, or change neither.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.** The limit is the
    /// one this state was opened with. This is [`Self::disconnect`].
    ///
    /// # Errors
    ///
    /// [`DevnetStateError::TooDeep`] when `depth` is above that limit, and
    /// the chain or ledger error when there is nothing that far back. A
    /// failure restores both sides.
    pub fn rollback(&mut self, depth: u64) -> Result<(), DevnetStateError> {
        self.disconnect(depth)
    }
}

impl ChainRollback for Chain {
    type Error = ChainError;

    fn reorg_depth(&self) -> u64 {
        Chain::reorg_depth(self)
    }

    fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), ChainError> {
        let _consumed = proof;
        Chain::rollback(self, depth)
    }
}

/// Roll `chain` and `ledger` back together.
///
/// This is the public reorg entry for a [`Chain`]. The chain's own rollback
/// and the ledger's tip undo are crate-private, so a caller outside those
/// crates cannot move one side alone. The depth limit is the chain's. It
/// must equal the ledger's. **That limit is PROVISIONAL, pending Finnian's
/// decision on B-N6.** When the two limits differ, or either side cannot
/// move `depth` blocks, both are left as they were.
///
/// # Errors
///
/// [`DevnetStateError::SplitLimit`] when the two limits differ.
/// [`DevnetStateError::TooDeep`] when `depth` is above the shared limit.
pub fn rollback_together<H: TreeHasher + Clone>(
    chain: &mut Chain,
    ledger: &mut LedgerState<H>,
    depth: u64,
) -> Result<(), DevnetStateError> {
    scs_ledger::rollback_together(chain, ledger, depth).map_err(|err| match err {
        JointRollback::Chain(err) => DevnetStateError::Chain(err),
        JointRollback::Ledger(err) => DevnetStateError::Ledger(err),
        JointRollback::Store(err) => DevnetStateError::Store(err),
        JointRollback::TooDeep { depth, max } => DevnetStateError::TooDeep { depth, max },
        JointRollback::SplitLimit { chain, ledger } => {
            DevnetStateError::SplitLimit { chain, ledger }
        }
    })
}

/// Roll `chain` and an on-disk [`LedgerStore`] back together.
///
/// The store's in-memory ledger and its journal move with the chain, or
/// none of them move. The reorg proof is minted inside the ledger crate and
/// is not [`Clone`] or [`Copy`], so a caller cannot copy it out and undo
/// the journal alone.
///
/// # Errors
///
/// [`DevnetStateError::SplitLimit`] when the two limits differ.
/// [`DevnetStateError::TooDeep`] when `depth` is above the shared limit.
/// [`DevnetStateError::Store`] when the journal cannot record the undo.
pub fn rollback_together_with_store<H: TreeHasher + Clone>(
    chain: &mut Chain,
    store: &mut LedgerStore<H>,
    depth: u64,
) -> Result<(), DevnetStateError> {
    scs_ledger::rollback_together_with_store(chain, store, depth).map_err(|err| match err {
        JointRollback::Chain(err) => DevnetStateError::Chain(err),
        JointRollback::Ledger(err) => DevnetStateError::Ledger(err),
        JointRollback::Store(err) => DevnetStateError::Store(err),
        JointRollback::TooDeep { depth, max } => DevnetStateError::TooDeep { depth, max },
        JointRollback::SplitLimit { chain, ledger } => {
            DevnetStateError::SplitLimit { chain, ledger }
        }
    })
}

/// Why a shielded devnet step did not finish.
#[derive(Debug, PartialEq, Eq)]
pub enum DevnetStateError {
    /// The header chain refused the block or the rollback.
    Chain(ChainError),
    /// The body is over the size cap, empty, or repeats a transaction id.
    ///
    /// **PROVISIONAL B-N19.** Nothing was connected.
    Body(BodyError),
    /// The shielded ledger refused the block or the rollback.
    Ledger(LedgerError),
    /// The on-disk journal refused the rollback. The chain and the ledger
    /// were restored.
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

impl fmt::Display for DevnetStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chain(err) => write!(f, "{err}"),
            Self::Body(err) => write!(f, "{err}"),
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

impl std::error::Error for DevnetStateError {}

impl From<ChainError> for DevnetStateError {
    fn from(err: ChainError) -> Self {
        Self::Chain(err)
    }
}

impl From<LedgerError> for DevnetStateError {
    fn from(err: LedgerError) -> Self {
        Self::Ledger(err)
    }
}
