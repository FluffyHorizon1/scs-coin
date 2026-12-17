//! In-memory devnet chain.
//!
//! The chain checks each solved header with the rules already in this crate:
//! height and median time past ([`crate::context`]), the ASERT target
//! ([`crate::asert`]), and the version-1 coinbase amount ([`crate::supply`],
//! [`crate::tx`]). Proof of work is [`crate::meets_target`] on a hash this
//! chain recomputes through [`crate::pow::HeaderHasher`] after the cheap
//! checks. It does not trust a hash supplied beside the header, and it does
//! not link RandomX. The compare is little-endian and **PROVISIONAL,
//! pending Finnian's decision on B-N5.**
//!
//! Nothing here is stored. A restart builds a new genesis.
//! [`Chain::rollback`] can move the tip, and only as far as the depth the
//! caller passed to [`ChainParams::with_reorg_depth`]. **That depth is
//! PROVISIONAL, pending Finnian's decision on B-N6.** [`ChainParams::devnet_only`]
//! sets none.
//!
//! The coinbase key fields are placeholders. Amounts follow the emission
//! schedule. They are not a shielded note and not an address
//! (`docs/follow-ups.md`).

use core::fmt;

use scs_emission::{Atomic, EmissionError, Schedule};

use crate::context::{BlockTime, ChainContext, ContextError};
use crate::header::{block_id, tx_root_v2, BlockHeader, HeaderError, DEVNET_HEADER_VERSION};
use crate::pow::{meets_target, HeaderHasher, HASH_ORDER};
use crate::supply::{BlockSupply, CoinbaseFeeRule, SupplyError, SupplyLedger};
use crate::tx::{CoinbaseOutput, CoinbaseTx, Extra, TxError};
use crate::uint256::U256;

/// Domain of the placeholder coinbase mark. Not a key.
const COINBASE_MARK_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-coinbase-placeholder/v1";

/// What a devnet chain is anchored on.
///
/// There is no `Default`. The proof-of-work compare is always
/// [`crate::meets_target`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    genesis_timestamp: u64,
    genesis_target: U256,
    /// How many blocks [`Chain::rollback`] will move. **PROVISIONAL, pending
    /// Finnian's decision on B-N6.** Zero means this chain was not given a
    /// depth. It is not a consensus rule that reorgs are forbidden.
    reorg_depth: u64,
}

impl ChainParams {
    /// Devnet parameters.
    ///
    /// `genesis_target` is [`U256::MAX`], the existing testnet trivial
    /// target (`TESTNET_TRIVIAL_TARGET_HEX`). That constant was already
    /// specified for testnet iteration.
    ///
    /// The reorg depth is 0 until [`Self::with_reorg_depth`] names one.
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    #[must_use]
    pub fn devnet_only(genesis_timestamp: u64) -> Self {
        Self {
            genesis_timestamp,
            genesis_target: U256::MAX,
            reorg_depth: 0,
        }
    }

    /// Replace the genesis target. For tests of the compare rule. The
    /// devnet runner uses [`Self::devnet_only`], which keeps the trivial
    /// target.
    #[must_use]
    pub fn with_genesis_target(mut self, genesis_target: U256) -> Self {
        self.genesis_target = genesis_target;
        self
    }

    /// Genesis timestamp, unix seconds.
    #[must_use]
    pub fn genesis_timestamp(self) -> u64 {
        self.genesis_timestamp
    }

    /// Genesis target.
    #[must_use]
    pub fn genesis_target(self) -> U256 {
        self.genesis_target
    }

    /// How far [`Chain::rollback`] may move this chain.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    #[must_use]
    pub fn with_reorg_depth(mut self, reorg_depth: u64) -> Self {
        self.reorg_depth = reorg_depth;
        self
    }

    /// The depth [`Self::with_reorg_depth`] set, or 0 when it was not called.
    #[must_use]
    pub fn reorg_depth(self) -> u64 {
        self.reorg_depth
    }
}

/// A header the miner can grind, plus the coinbase it commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTemplate {
    header: BlockHeader,
    coinbase: CoinbaseTx,
}

impl BlockTemplate {
    /// The header, with the nonce still zero.
    #[must_use]
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// Encoded header. This is the job blob.
    #[must_use]
    pub fn header_bytes(&self) -> Vec<u8> {
        self.header.encode()
    }

    /// The coinbase the header's transaction root commits to.
    #[must_use]
    pub fn coinbase(&self) -> &CoinbaseTx {
        &self.coinbase
    }
}

#[derive(Clone, Debug)]
struct StoredBlock {
    header: BlockHeader,
    id: [u8; 32],
    /// Chain context after this block. Rollback restores it.
    context: ChainContext,
    /// Supply ledger after this block. Rollback restores it.
    supply: SupplyLedger,
}

/// One node's view of the devnet chain, in memory.
#[derive(Clone, Debug)]
pub struct Chain {
    params: ChainParams,
    context: ChainContext,
    supply: SupplyLedger,
    blocks: Vec<StoredBlock>,
}

impl Chain {
    /// Build a chain whose only block is genesis.
    ///
    /// Genesis is not mined. Its coinbase pays the pre-mine.
    pub fn open(params: ChainParams) -> Result<Self, ChainError> {
        let coinbase = devnet_coinbase(0)?;
        let header = header_for(
            0,
            [0u8; 32],
            params.genesis_timestamp,
            params.genesis_target,
            &coinbase,
        );
        let mut supply = SupplyLedger::new();
        supply.apply(coinbase.block_supply(0, Atomic::ZERO, Atomic::ZERO)?)?;
        let context =
            ChainContext::testnet_genesis(params.genesis_timestamp, params.genesis_target)?;
        let id = header.id();
        Ok(Self {
            params,
            context: context.clone(),
            supply: supply.clone(),
            blocks: vec![StoredBlock {
                header,
                id,
                context,
                supply,
            }],
        })
    }

    /// Height of the tip. Genesis is 0.
    #[must_use]
    pub fn tip_height(&self) -> u64 {
        self.context.tip_height()
    }

    /// Header of genesis.
    #[must_use]
    pub fn genesis_header(&self) -> &BlockHeader {
        &self.blocks[0].header
    }

    /// Block id of genesis. It does not change when the tip moves.
    ///
    /// Two chains opened with the same [`ChainParams::genesis_timestamp`]
    /// have the same id. PQC M2-0b uses it as `genesis_id`.
    #[must_use]
    pub fn genesis_id(&self) -> [u8; 32] {
        self.blocks[0].id
    }

    /// Block id of the tip.
    ///
    /// The chain always holds genesis, so this has a block to name.
    #[must_use]
    pub fn tip_id(&self) -> [u8; 32] {
        self.blocks[self.blocks.len() - 1].id
    }

    /// Header of the tip.
    #[must_use]
    pub fn tip_header(&self) -> &BlockHeader {
        &self.blocks[self.blocks.len() - 1].header
    }

    /// The reorg depth this chain was given.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    #[must_use]
    pub fn reorg_depth(&self) -> u64 {
        self.params.reorg_depth
    }

    /// Issued supply at the tip, in atomic units.
    #[must_use]
    pub fn issued(&self) -> Atomic {
        self.supply.issued()
    }

    /// The next block, for `now` as the node's clock (unix seconds).
    ///
    /// The timestamp is `now` when that is already past median time, and
    /// one second past the median otherwise. The header is checked against
    /// the same clock before it is returned, so a miner is not handed a
    /// block this chain would reject for its timestamp.
    pub fn template(&self, now: u64) -> Result<BlockTemplate, ChainError> {
        let height = self
            .context
            .tip_height()
            .checked_add(1)
            .ok_or(ChainError::TimestampOverflow)?;
        let median = self.context.median_time_past();
        let timestamp = if now > median {
            now
        } else {
            median.checked_add(1).ok_or(ChainError::TimestampOverflow)?
        };
        self.context
            .check_next(BlockTime { height, timestamp }, now)?;
        let coinbase = devnet_coinbase(height)?;
        let header = header_for(
            height,
            self.tip_id(),
            timestamp,
            self.context.required_target(),
            &coinbase,
        );
        Ok(BlockTemplate { header, coinbase })
    }

    /// Check a solved header, recompute its proof-of-work hash, and append it.
    ///
    /// `hasher` recomputes the hash of `bytes`. A hash passed in by the
    /// caller is not an argument. The hash runs only after the cheap checks.
    /// RandomX is not linked here; the devnet binary supplies it.
    ///
    /// The checks, in order, all before any state changes:
    ///
    /// 1. the bytes are one canonical version-1 header;
    /// 2. the parent is the tip;
    /// 3. the target field is the target this chain requires;
    /// 4. the transaction root is [`tx_root_v2`] of that height's coinbase
    ///    txid (a block with shielded transactions uses
    ///    [`Self::accept_with_root`]);
    /// 5. height and timestamp pass the context rules at `now`;
    /// 6. the coinbase amount passes the supply ledger;
    /// 7. `hasher` recomputes the hash of `bytes`;
    /// 8. that hash meets the target under [`crate::meets_target`].
    ///
    /// A failure leaves the chain as it was. The returned id is the block id,
    /// which is not the proof-of-work hash.
    pub fn accept_solved<H: HeaderHasher>(
        &mut self,
        bytes: &[u8],
        hasher: &mut H,
        now: u64,
    ) -> Result<[u8; 32], ChainError> {
        let height = self
            .context
            .tip_height()
            .checked_add(1)
            .ok_or(ChainError::TimestampOverflow)?;
        let coinbase = devnet_coinbase(height)?;
        let root = tx_root_v2(&[coinbase.txid()]);
        self.accept_with_root(bytes, hasher, now, root)
    }

    /// [`Self::accept_solved`] for a block whose [`tx_root_v2`](crate::header::tx_root_v2)
    /// is `expected_root`.
    ///
    /// The caller computed that root from the coinbase txid and the shielded
    /// transaction ids. A header that carries a different root is rejected
    /// before the proof-of-work hash.
    pub(crate) fn accept_with_root<H: HeaderHasher>(
        &mut self,
        bytes: &[u8],
        hasher: &mut H,
        now: u64,
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], ChainError> {
        let (header, totals) = self.screen(bytes, now, expected_root)?;
        let pow_hash = hasher.hash_header(bytes).map_err(ChainError::Hash)?;
        self.install(header, totals, bytes, pow_hash, now)
    }

    /// [`Self::accept_with_root`] when the caller already hashed the header.
    ///
    /// Cheap checks still run first. Does not call [`HeaderHasher`]. The hash
    /// must meet the target. A mismatch leaves the chain as it was.
    pub(crate) fn accept_prehashed(
        &mut self,
        bytes: &[u8],
        pow_hash: [u8; 32],
        now: u64,
        expected_root: [u8; 32],
    ) -> Result<[u8; 32], ChainError> {
        let (header, totals) = self.screen(bytes, now, expected_root)?;
        self.install(header, totals, bytes, pow_hash, now)
    }

    fn install(
        &mut self,
        header: BlockHeader,
        totals: crate::supply::BlockSupply,
        bytes: &[u8],
        pow_hash: [u8; 32],
        now: u64,
    ) -> Result<[u8; 32], ChainError> {
        if !meets_target(&pow_hash, U256::from_be_bytes(header.target)) {
            return Err(ChainError::PowMiss);
        }

        let block = BlockTime {
            height: header.height,
            timestamp: header.timestamp,
        };
        let mut context = self.context.clone();
        let mut supply = self.supply.clone();
        context.accept(block, now)?;
        supply.apply(totals)?;
        let id = block_id(bytes);
        self.blocks.push(StoredBlock {
            header,
            id,
            context: context.clone(),
            supply: supply.clone(),
        });
        self.context = context;
        self.supply = supply;
        Ok(id)
    }

    /// Cheap checks. Does not hash.
    fn screen(
        &self,
        bytes: &[u8],
        now: u64,
        expected_root: [u8; 32],
    ) -> Result<(BlockHeader, BlockSupply), ChainError> {
        let header = BlockHeader::decode(bytes)?;
        if header.encode().as_slice() != bytes {
            return Err(ChainError::NonCanonical);
        }
        if header.version != DEVNET_HEADER_VERSION {
            return Err(ChainError::Version(header.version));
        }
        if header.prev_id != self.tip_id() {
            return Err(ChainError::PrevMismatch);
        }
        if header.target != self.context.required_target().to_be_bytes() {
            return Err(ChainError::TargetMismatch);
        }
        let coinbase = devnet_coinbase(header.height)?;
        if header.tx_root != expected_root {
            return Err(ChainError::TxRootMismatch);
        }
        let block = BlockTime {
            height: header.height,
            timestamp: header.timestamp,
        };
        self.context.check_next(block, now)?;
        let totals = coinbase.block_supply(header.height, Atomic::ZERO, Atomic::ZERO)?;
        Ok((header, totals))
    }

    /// Move the tip back by `depth` blocks, and restore the [`crate::SupplyLedger`]
    /// snapshot stored with the new tip.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.** The limit is
    /// [`ChainParams::reorg_depth`]. [`ChainParams::devnet_only`] sets that
    /// to 0, so a chain that was not given a depth does not move. Genesis
    /// stays. A refused rollback leaves the chain as it was.
    ///
    /// Crate-private. [`crate::SupplyLedger`] has no undo method. Outside
    /// this crate the public reorg entry is
    /// [`crate::shielded::rollback_together`], which moves the header chain
    /// and the shielded ledger under one depth, or moves neither.
    ///
    /// # Errors
    ///
    /// [`ChainError::ReorgTooDeep`] when `depth` is above the configured
    /// limit, and [`ChainError::NothingToUndo`] when it would remove genesis.
    pub(crate) fn rollback(&mut self, depth: u64) -> Result<(), ChainError> {
        if depth == 0 {
            return Ok(());
        }
        if depth > self.params.reorg_depth {
            return Err(ChainError::ReorgTooDeep {
                depth,
                max: self.params.reorg_depth,
            });
        }
        let above_genesis = match (self.blocks.len() as u64).checked_sub(1) {
            Some(above) => above,
            None => return Err(ChainError::NothingToUndo),
        };
        if depth > above_genesis {
            return Err(ChainError::NothingToUndo);
        }
        let Some(depth_us) = usize::try_from(depth).ok() else {
            return Err(ChainError::NothingToUndo);
        };
        let keep = self.blocks.len() - depth_us;
        self.blocks.truncate(keep);
        let (context, supply) = match self.blocks.last() {
            Some(tip) => (tip.context.clone(), tip.supply.clone()),
            None => return Err(ChainError::NothingToUndo),
        };
        self.context = context;
        self.supply = supply;
        Ok(())
    }
}

fn header_for(
    height: u64,
    prev_id: [u8; 32],
    timestamp: u64,
    target: U256,
    coinbase: &CoinbaseTx,
) -> BlockHeader {
    BlockHeader {
        version: DEVNET_HEADER_VERSION,
        height,
        prev_id,
        timestamp,
        target: target.to_be_bytes(),
        nonce: 0,
        tx_root: tx_root_v2(&[coinbase.txid()]),
    }
}

/// Genesis block id for `timestamp`.
///
/// This is the id [`Chain::open`] stores for [`ChainParams::devnet_only`].
/// Two calls with the same timestamp return the same bytes. A different
/// timestamp returns a different id.
///
/// # Errors
///
/// The devnet chain cannot be built for `timestamp`.
pub fn genesis_block_id(timestamp: u64) -> Result<[u8; 32], ChainError> {
    Ok(Chain::open(ChainParams::devnet_only(timestamp))?.genesis_id())
}

/// Inputs to [`devnet_params_digest`].
///
/// **PROVISIONAL.** This is the devnet chain identity beside the genesis
/// block id. It is not a mainnet commitment. `pow_key_id` is the RandomX
/// key's public label, not the key schedule.
#[derive(Clone, Copy)]
pub struct DevnetParamsId<'a> {
    /// Block id of genesis. Binds the genesis header.
    pub genesis_id: [u8; 32],
    /// Shared reorg limit. **PROVISIONAL B-N6.**
    pub reorg_depth: u64,
    /// Note-tree depth. **PROVISIONAL B-N6.**
    pub tree_depth: u8,
    /// Coinbase maturity in blocks.
    pub coinbase_maturity: u64,
    /// Anchor age limit, when one is set.
    pub anchor_max_age: Option<u64>,
    /// How the public coinbase relates to fees. **PROVISIONAL.**
    pub fee_rule: CoinbaseFeeRule,
    /// Public label of the proof-of-work key, such as `scs-testnet-v1`.
    pub pow_key_id: &'a [u8],
}

const PARAMS_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-params/v1";

/// Domain-separated digest of the devnet parameters a handshake must share.
///
/// The digest binds the genesis block id, the compare rule (**B-N5**),
/// coinbase maturity, the reorg limit and tree depth (**B-N6**), anchor age,
/// the coinbase fee rule, and the proof-of-work key label. The peer handshake
/// compares it, so two nodes that disagree on a provisional parameter do not
/// stay connected. **PROVISIONAL.**
#[must_use]
pub fn devnet_params_digest(params: &DevnetParamsId<'_>) -> [u8; 32] {
    let mut message = Vec::new();
    message.extend_from_slice(HASH_ORDER.as_bytes());
    message.push(0);
    message.extend_from_slice(&params.genesis_id);
    message.extend_from_slice(&params.reorg_depth.to_le_bytes());
    message.push(params.tree_depth);
    message.extend_from_slice(&params.coinbase_maturity.to_le_bytes());
    match params.anchor_max_age {
        None => message.push(0),
        Some(age) => {
            message.push(1);
            message.extend_from_slice(&age.to_le_bytes());
        }
    }
    message.push(match params.fee_rule {
        CoinbaseFeeRule::SubsidyPlusFees => 1,
        CoinbaseFeeRule::SubsidyOnly => 2,
    });
    let key_len = u16::try_from(params.pow_key_id.len()).unwrap_or(u16::MAX);
    message.extend_from_slice(&key_len.to_le_bytes());
    message.extend_from_slice(params.pow_key_id);
    scs_crypto::hash::domain_separated_sha3_256(PARAMS_DOMAIN, &message)
}

/// The devnet coinbase at `height`.
///
/// The public amount is the scheduled issuance (the pre-mine at height 0).
/// The one-time key, commitment, encrypted amount and transaction public key
/// are placeholders: `DEVNETCB` and the height, or a domain-separated SHA3
/// mark. They are not keys and not a note. The blinding is the canonical
/// scalar 1, published so the version-1 codec will accept the transaction.
pub fn devnet_coinbase(height: u64) -> Result<CoinbaseTx, ChainError> {
    let amount = Schedule::proposed()
        .expected_coinbase(height, Atomic::ZERO)
        .map_err(ChainError::Emission)?;
    let mut one_time_key = [0u8; 32];
    one_time_key[..8].copy_from_slice(b"DEVNETCB");
    one_time_key[8..16].copy_from_slice(&height.to_le_bytes());
    let mark =
        scs_crypto::hash::domain_separated_sha3_256(COINBASE_MARK_DOMAIN, &height.to_le_bytes());
    let mut blinding = [0u8; 32];
    blinding[0] = 1;
    let mut enc_amount = [0u8; 16];
    enc_amount.copy_from_slice(&amount.get().to_le_bytes());
    let output = CoinbaseOutput {
        one_time_key,
        commitment: mark,
        view_tag: 0,
        enc_amount,
        public_amount: amount,
        blinding,
    };
    let extra = Extra {
        tx_public_key: Some(mark),
        ..Extra::default()
    };
    CoinbaseTx::new(height, output, extra).map_err(ChainError::Coinbase)
}

/// Why a devnet chain could not be built, or a block was not appended.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChainError {
    /// The bytes are not a header.
    Header(HeaderError),
    /// Height or timestamp failed.
    Context(ContextError),
    /// The coinbase amount failed the supply check.
    Supply(SupplyError),
    /// The coinbase could not be built or checked.
    Coinbase(TxError),
    /// The emission schedule refused the amount.
    Emission(EmissionError),
    /// The header is not the canonical encoding of its fields.
    NonCanonical,
    /// The header version is not the devnet version.
    Version(u16),
    /// The parent is not the tip.
    PrevMismatch,
    /// The target field is not the target this chain requires.
    TargetMismatch,
    /// The transaction root is not [`tx_root_v2`](crate::header::tx_root_v2)
    /// of this block. **PROVISIONAL B-N19.**
    TxRootMismatch,
    /// The block's coinbase is not the devnet coinbase for its height.
    CoinbaseMismatch,
    /// The proof-of-work hash does not meet the target.
    PowMiss,
    /// The header hasher failed. The chain was not changed.
    Hash(String),
    /// A timestamp could not be represented.
    TimestampOverflow,
    /// The rollback is deeper than [`ChainParams::reorg_depth`].
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N6.**
    ReorgTooDeep {
        /// Blocks the caller asked to remove.
        depth: u64,
        /// The depth this chain was given.
        max: u64,
    },
    /// The rollback would remove genesis, or the chain has no earlier block.
    NothingToUndo,
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(err) => write!(f, "{err}"),
            Self::Context(err) => write!(f, "{err}"),
            Self::Supply(err) => write!(f, "{err}"),
            Self::Coinbase(err) => write!(f, "{err}"),
            Self::Emission(err) => write!(f, "{err}"),
            Self::NonCanonical => f.write_str("header is not canonical"),
            Self::Version(v) => write!(f, "header version {v} is not the devnet version"),
            Self::PrevMismatch => f.write_str("header does not extend the tip"),
            Self::TargetMismatch => {
                f.write_str("header target is not the target this chain requires")
            }
            Self::TxRootMismatch => f.write_str("header transaction root does not match the block"),
            Self::CoinbaseMismatch => {
                f.write_str("the block coinbase is not the devnet coinbase for that height")
            }
            Self::PowMiss => f.write_str("proof-of-work hash does not meet the target"),
            Self::Hash(err) => write!(f, "header hash failed: {err}"),
            Self::TimestampOverflow => f.write_str("timestamp overflow"),
            Self::ReorgTooDeep { depth, max } => write!(
                f,
                "rollback of {depth} blocks is past the devnet reorg depth {max}"
            ),
            Self::NothingToUndo => f.write_str("no block can be rolled back"),
        }
    }
}

impl std::error::Error for ChainError {}

impl From<HeaderError> for ChainError {
    fn from(err: HeaderError) -> Self {
        Self::Header(err)
    }
}

impl From<ContextError> for ChainError {
    fn from(err: ContextError) -> Self {
        Self::Context(err)
    }
}

impl From<SupplyError> for ChainError {
    fn from(err: SupplyError) -> Self {
        Self::Supply(err)
    }
}

impl From<TxError> for ChainError {
    fn from(err: TxError) -> Self {
        Self::Coinbase(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{HEADER_LEN, NONCE_OFFSET};
    use crate::pow::{meets_target, HeaderHasher};
    use scs_emission::network::TESTNET_TRIVIAL_TARGET_HEX;
    use scs_emission::params::PREMINE;

    #[test]
    fn genesis_at_1_700_000_000_is_pinned() {
        let id = genesis_block_id(1_700_000_000).expect("genesis");
        assert_eq!(
            id,
            [
                180, 191, 124, 235, 127, 167, 38, 253, 243, 64, 201, 106, 40, 242, 108, 141, 222,
                205, 18, 27, 19, 127, 212, 7, 117, 10, 230, 189, 159, 67, 183, 184,
            ]
        );
    }

    #[test]
    fn params_digest_changes_when_the_reorg_depth_changes() {
        let genesis_id = genesis_block_id(1_700_000_000).expect("genesis");
        let base = DevnetParamsId {
            genesis_id,
            reorg_depth: 0,
            tree_depth: 32,
            coinbase_maturity: 60,
            anchor_max_age: None,
            fee_rule: CoinbaseFeeRule::SubsidyPlusFees,
            pow_key_id: b"scs-testnet-v1",
        };
        let other = DevnetParamsId {
            reorg_depth: 8,
            ..base
        };
        assert_ne!(devnet_params_digest(&base), devnet_params_digest(&other));
        let matured = DevnetParamsId {
            coinbase_maturity: 61,
            ..base
        };
        let fees = DevnetParamsId {
            fee_rule: CoinbaseFeeRule::SubsidyOnly,
            ..base
        };
        let aged = DevnetParamsId {
            anchor_max_age: Some(10),
            ..base
        };
        assert_ne!(devnet_params_digest(&base), devnet_params_digest(&matured));
        assert_ne!(devnet_params_digest(&base), devnet_params_digest(&fees));
        assert_ne!(devnet_params_digest(&base), devnet_params_digest(&aged));
    }

    struct FixedHash([u8; 32]);

    impl HeaderHasher for FixedHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            Ok(self.0)
        }
    }

    /// Panics if the chain hashes before a cheap check has failed.
    struct ForbidHash;

    impl HeaderHasher for ForbidHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            panic!("hashed a header that failed a cheap check");
        }
    }

    const GENESIS: u64 = 1_700_000_000;

    fn open() -> Chain {
        Chain::open(ChainParams::devnet_only(GENESIS)).unwrap()
    }

    #[test]
    fn trivial_target_is_the_existing_testnet_constant() {
        assert_eq!(
            U256::from_hex(TESTNET_TRIVIAL_TARGET_HEX).unwrap(),
            U256::MAX
        );
        let chain = open();
        assert_eq!(chain.tip_height(), 0);
        assert_eq!(chain.issued(), PREMINE);
        assert_ne!(chain.tip_id(), [0u8; 32]);
        assert_eq!(chain.genesis_id(), chain.tip_id());
        assert_eq!(chain.genesis_id(), genesis_block_id(GENESIS).unwrap());
    }

    #[test]
    fn template_names_the_next_header() {
        let chain = open();
        let now = GENESIS + 30;
        let template = chain.template(now).unwrap();
        assert_eq!(template.header().height, 1);
        assert_eq!(template.header().prev_id, chain.tip_id());
        assert_eq!(template.header().nonce, 0);
        assert_eq!(template.header_bytes().len(), HEADER_LEN);
        assert_eq!(
            template.coinbase().output().public_amount,
            Schedule::proposed()
                .expected_coinbase(1, Atomic::ZERO)
                .unwrap()
        );
    }

    #[test]
    fn little_endian_compare_accepts_a_low_byte_and_rejects_a_high_byte() {
        let target = U256::from_u64(1);
        let params = ChainParams::devnet_only(GENESIS).with_genesis_target(target);
        let mut chain = Chain::open(params).unwrap();
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();
        let mut low_byte = [0u8; 32];
        low_byte[0] = 1;
        assert!(meets_target(&low_byte, target));
        assert!(chain
            .accept_solved(&bytes, &mut FixedHash(low_byte), now)
            .is_ok());

        let mut other = Chain::open(params).unwrap();
        let mut high_byte = [0u8; 32];
        high_byte[31] = 1;
        assert!(!meets_target(&high_byte, target));
        assert_eq!(
            other.accept_solved(&bytes, &mut FixedHash(high_byte), now),
            Err(ChainError::PowMiss)
        );
        assert_eq!(other.tip_height(), 0);
    }

    #[test]
    fn a_trivial_target_accepts_any_hash_and_then_rejects_a_replay() {
        let mut chain = open();
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();
        let id = chain
            .accept_solved(&bytes, &mut FixedHash([0xab; 32]), now)
            .unwrap();
        assert_eq!(chain.tip_height(), 1);
        assert_eq!(chain.tip_id(), id);
        // The replay fails the parent check, so the chain does not hash it.
        assert_eq!(
            chain.accept_solved(&bytes, &mut ForbidHash, now),
            Err(ChainError::PrevMismatch)
        );
        assert_eq!(chain.tip_height(), 1);
    }

    #[test]
    fn tampered_header_fields_are_refused_and_the_tip_stays() {
        let mut chain = open();
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();

        let mut prev = bytes.clone();
        prev[10] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&prev, &mut ForbidHash, now),
            Err(ChainError::PrevMismatch)
        );

        let mut target = bytes.clone();
        target[NONCE_OFFSET - 1] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&target, &mut ForbidHash, now),
            Err(ChainError::TargetMismatch)
        );

        let mut root = bytes.clone();
        root[HEADER_LEN - 1] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&root, &mut ForbidHash, now),
            Err(ChainError::TxRootMismatch)
        );

        let mut version = bytes.clone();
        version[0] = 2;
        assert_eq!(
            chain.accept_solved(&version, &mut ForbidHash, now),
            Err(ChainError::Version(2))
        );

        assert_eq!(chain.tip_height(), 0);
        assert_eq!(chain.issued(), PREMINE);
    }

    #[test]
    fn timestamp_rules_still_apply() {
        let mut chain = open();
        let now = GENESIS + 30;
        let mut header = *chain.template(now).unwrap().header();
        header.timestamp = GENESIS;
        let early = header.encode();
        assert!(matches!(
            chain.accept_solved(&early, &mut ForbidHash, now),
            Err(ChainError::Context(_))
        ));
        header.timestamp = now + 7_201;
        let late = header.encode();
        assert!(matches!(
            chain.accept_solved(&late, &mut ForbidHash, now),
            Err(ChainError::Context(_))
        ));
        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn a_hasher_failure_does_not_move_the_tip() {
        let mut chain = open();
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();
        struct ErrHash;
        impl HeaderHasher for ErrHash {
            fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
                Err("randomx unavailable".to_string())
            }
        }
        assert_eq!(
            chain.accept_solved(&bytes, &mut ErrHash, now),
            Err(ChainError::Hash("randomx unavailable".to_string()))
        );
        assert_eq!(chain.tip_height(), 0);
    }

    #[test]
    fn rollback_stops_at_the_callers_reorg_depth_and_genesis() {
        let mut chain = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(2)).unwrap();
        assert_eq!(chain.reorg_depth(), 2);
        for step in 1..=3 {
            let now = GENESIS + 30 * step;
            let bytes = chain.template(now).unwrap().header_bytes();
            chain
                .accept_solved(&bytes, &mut FixedHash([0u8; 32]), now)
                .unwrap();
        }
        let tip = chain.tip_id();
        let issued = chain.issued();
        assert_eq!(
            chain.rollback(3),
            Err(ChainError::ReorgTooDeep { depth: 3, max: 2 })
        );
        assert_eq!(chain.tip_id(), tip);
        assert_eq!(chain.issued(), issued);
        assert_eq!(chain.tip_height(), 3);

        chain.rollback(2).unwrap();
        assert_eq!(chain.tip_height(), 1);
        assert_eq!(chain.tip_header().height, 1);
        let fork = chain.tip_id();
        assert_ne!(fork, tip);

        let now = GENESIS + 1_000;
        let bytes = chain.template(now).unwrap().header_bytes();
        let id = chain
            .accept_solved(&bytes, &mut FixedHash([0u8; 32]), now)
            .unwrap();
        assert_eq!(chain.tip_height(), 2);
        assert_eq!(chain.tip_id(), id);
        assert_ne!(id, tip);

        let mut bare = Chain::open(ChainParams::devnet_only(GENESIS).with_reorg_depth(8)).unwrap();
        let genesis = bare.tip_id();
        assert_eq!(bare.rollback(1), Err(ChainError::NothingToUndo));
        assert_eq!(bare.tip_id(), genesis);

        let mut unset = Chain::open(ChainParams::devnet_only(GENESIS)).unwrap();
        let now = GENESIS + 30;
        let bytes = unset.template(now).unwrap().header_bytes();
        unset
            .accept_solved(&bytes, &mut FixedHash([0u8; 32]), now)
            .unwrap();
        assert_eq!(
            unset.rollback(1),
            Err(ChainError::ReorgTooDeep { depth: 1, max: 0 })
        );
        assert_eq!(unset.tip_height(), 1);
    }
}
