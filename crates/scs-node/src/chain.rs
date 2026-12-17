//! In-memory devnet chain.
//!
//! The chain checks each solved header with the rules already in this crate:
//! height and median time past ([`crate::context`]), the ASERT target
//! ([`crate::asert`]), and the version-1 coinbase amount ([`crate::supply`],
//! [`crate::tx`]). Proof of work is the configured [`TargetRule`] applied to
//! a hash the caller computed. This module does not hash.
//!
//! Nothing here is stored. A restart builds a new genesis. Rollback is a
//! later change; B-N6 (reorg depth) is open.
//!
//! The coinbase key fields are placeholders. Amounts follow the emission
//! schedule. They are not a shielded note and not an address
//! (`docs/follow-ups.md`).

use core::fmt;

use scs_emission::{Atomic, EmissionError, Schedule};
use scs_miner::job::{Job, TargetRule};

use crate::context::{BlockTime, ChainContext, ContextError};
use crate::header::{
    block_id, tx_root, BlockHeader, HeaderError, DEVNET_HEADER_VERSION, NONCE_OFFSET,
};
use crate::supply::{SupplyError, SupplyLedger};
use crate::tx::{CoinbaseOutput, CoinbaseTx, Extra, TxError};
use crate::uint256::U256;

/// Domain of the placeholder coinbase mark. Not a key.
const COINBASE_MARK_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-coinbase-placeholder/v1";

/// What a devnet chain is anchored on.
///
/// There is no `Default`. [`Self::devnet_only`] still requires the compare
/// rule, because B-N5 is open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainParams {
    hash_compare: TargetRule,
    genesis_timestamp: u64,
    genesis_target: U256,
}

impl ChainParams {
    /// Devnet parameters.
    ///
    /// `genesis_target` is [`U256::MAX`], the existing testnet trivial
    /// target (`TESTNET_TRIVIAL_TARGET_HEX`). That constant was already
    /// specified for testnet iteration. The compare rule is not given a
    /// value here.
    #[must_use]
    pub fn devnet_only(hash_compare: TargetRule, genesis_timestamp: u64) -> Self {
        Self {
            hash_compare,
            genesis_timestamp,
            genesis_target: U256::MAX,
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

    /// The compare rule.
    #[must_use]
    pub fn hash_compare(self) -> TargetRule {
        self.hash_compare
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
}

/// A header the miner can grind, plus the coinbase it commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTemplate {
    header: BlockHeader,
    rule: TargetRule,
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

    /// The compare rule a job file must name. Taken from the chain, not
    /// chosen here.
    #[must_use]
    pub fn hash_compare(&self) -> TargetRule {
        self.rule
    }

    /// The coinbase the header's transaction root commits to.
    #[must_use]
    pub fn coinbase(&self) -> &CoinbaseTx {
        &self.coinbase
    }

    /// A version-1 job file the miner already understands.
    pub fn to_job_toml(&self) -> Result<String, ChainError> {
        let job = Job::new(
            self.header.encode(),
            NONCE_OFFSET,
            self.header.target,
            self.rule,
            0,
        )
        .map_err(|err| ChainError::Job(err.to_string()))?;
        Ok(job.to_toml())
    }
}

#[derive(Debug)]
struct StoredBlock {
    /// Kept so a later rollback can restore the header. Nothing reads it yet.
    #[allow(dead_code)]
    header: BlockHeader,
    id: [u8; 32],
}

/// One node's view of the devnet chain, in memory.
#[derive(Debug)]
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
            context,
            supply,
            blocks: vec![StoredBlock { header, id }],
        })
    }

    /// The compare rule this chain was opened with.
    #[must_use]
    pub fn hash_compare(&self) -> TargetRule {
        self.params.hash_compare
    }

    /// Height of the tip. Genesis is 0.
    #[must_use]
    pub fn tip_height(&self) -> u64 {
        self.context.tip_height()
    }

    /// Block id of the tip.
    ///
    /// The chain always holds genesis, so this has a block to name.
    #[must_use]
    pub fn tip_id(&self) -> [u8; 32] {
        self.blocks[self.blocks.len() - 1].id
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
        Ok(BlockTemplate {
            header,
            rule: self.params.hash_compare,
            coinbase,
        })
    }

    /// Check a solved header and append it.
    ///
    /// `pow_hash` is the RandomX output of `bytes`. This function compares
    /// it with the target using the chain's rule and does not hash.
    ///
    /// The checks, in order, all before any state changes:
    ///
    /// 1. the bytes are one canonical version-1 header;
    /// 2. the parent is the tip;
    /// 3. the target field is the target this chain requires;
    /// 4. the transaction root is the devnet coinbase for that height;
    /// 5. height and timestamp pass the context rules at `now`;
    /// 6. `pow_hash` meets the target under the configured rule;
    /// 7. the coinbase amount passes the supply ledger.
    ///
    /// A failure leaves the chain as it was. The returned id is the block id,
    /// which is not `pow_hash`.
    pub fn accept_solved(
        &mut self,
        bytes: &[u8],
        pow_hash: &[u8; 32],
        now: u64,
    ) -> Result<[u8; 32], ChainError> {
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
        if header.tx_root != tx_root(&[coinbase.leaf()]) {
            return Err(ChainError::TxRootMismatch);
        }
        let block = BlockTime {
            height: header.height,
            timestamp: header.timestamp,
        };
        self.context.check_next(block, now)?;
        if !self.params.hash_compare.meets(pow_hash, &header.target) {
            return Err(ChainError::PowMiss);
        }
        let totals = coinbase.block_supply(header.height, Atomic::ZERO, Atomic::ZERO)?;

        let mut context = self.context.clone();
        let mut supply = self.supply.clone();
        context.accept(block, now)?;
        supply.apply(totals)?;
        let id = block_id(bytes);
        self.context = context;
        self.supply = supply;
        self.blocks.push(StoredBlock { header, id });
        Ok(id)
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
        tx_root: tx_root(&[coinbase.leaf()]),
    }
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
    /// The transaction root is not the devnet coinbase for that height.
    TxRootMismatch,
    /// The proof-of-work hash does not meet the target under the configured rule.
    PowMiss,
    /// A timestamp could not be represented.
    TimestampOverflow,
    /// The header could not be written as a job file.
    Job(String),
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
            Self::TxRootMismatch => {
                f.write_str("header transaction root is not this chain's coinbase")
            }
            Self::PowMiss => f.write_str("proof-of-work hash does not meet the target"),
            Self::TimestampOverflow => f.write_str("timestamp overflow"),
            Self::Job(err) => write!(f, "job file: {err}"),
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
    use crate::header::HEADER_LEN;
    use scs_emission::network::TESTNET_TRIVIAL_TARGET_HEX;
    use scs_emission::params::PREMINE;
    use scs_miner::job::{target_with_bits, Job};

    const GENESIS: u64 = 1_700_000_000;

    fn open(rule: TargetRule) -> Chain {
        Chain::open(ChainParams::devnet_only(rule, GENESIS)).unwrap()
    }

    #[test]
    fn trivial_target_is_the_existing_testnet_constant() {
        assert_eq!(
            U256::from_hex(TESTNET_TRIVIAL_TARGET_HEX).unwrap(),
            U256::MAX
        );
        let chain = open(TargetRule::LittleEndianAtMost);
        assert_eq!(chain.tip_height(), 0);
        assert_eq!(chain.issued(), PREMINE);
        assert_ne!(chain.tip_id(), [0u8; 32]);
    }

    #[test]
    fn template_is_a_job_file_for_the_configured_rule() {
        let chain = open(TargetRule::BigEndianAtMost);
        let now = GENESIS + 30;
        let template = chain.template(now).unwrap();
        assert_eq!(template.header().height, 1);
        assert_eq!(template.header().prev_id, chain.tip_id());
        assert_eq!(template.header().nonce, 0);
        assert_eq!(template.hash_compare(), TargetRule::BigEndianAtMost);
        assert_eq!(
            template.coinbase().output().public_amount,
            Schedule::proposed()
                .expected_coinbase(1, Atomic::ZERO)
                .unwrap()
        );
        let text = template.to_job_toml().unwrap();
        let job = Job::from_toml(&text).unwrap();
        assert_eq!(job.rule(), TargetRule::BigEndianAtMost);
        assert_eq!(job.nonce_offset(), NONCE_OFFSET);
        assert_eq!(job.blob().len(), HEADER_LEN);
        assert!(text.contains("be-at-most"));
    }

    #[test]
    fn the_configured_rule_decides_the_block() {
        let target = U256::from_be_bytes(target_with_bits(8));
        let params = |rule| ChainParams::devnet_only(rule, GENESIS).with_genesis_target(target);
        let mut little = Chain::open(params(TargetRule::LittleEndianAtMost)).unwrap();
        let mut big = Chain::open(params(TargetRule::BigEndianAtMost)).unwrap();
        let now = GENESIS + 30;
        let bytes = little.template(now).unwrap().header_bytes();
        assert_eq!(bytes, big.template(now).unwrap().header_bytes());

        let mut low_byte = [0u8; 32];
        low_byte[0] = 1;
        assert!(little.accept_solved(&bytes, &low_byte, now).is_ok());
        assert_eq!(
            big.accept_solved(&bytes, &low_byte, now),
            Err(ChainError::PowMiss)
        );
        assert_eq!(big.tip_height(), 0);

        let mut high_byte = [0u8; 32];
        high_byte[31] = 1;
        assert!(big.accept_solved(&bytes, &high_byte, now).is_ok());
        assert_eq!(big.tip_height(), 1);
    }

    #[test]
    fn a_trivial_target_accepts_any_hash_and_then_rejects_a_replay() {
        let mut chain = open(TargetRule::LittleEndianAtMost);
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();
        let id = chain.accept_solved(&bytes, &[0xab; 32], now).unwrap();
        assert_eq!(chain.tip_height(), 1);
        assert_eq!(chain.tip_id(), id);
        assert_eq!(
            chain.accept_solved(&bytes, &[0xab; 32], now),
            Err(ChainError::PrevMismatch)
        );
        assert_eq!(chain.tip_height(), 1);
    }

    #[test]
    fn tampered_header_fields_are_refused_and_the_tip_stays() {
        let mut chain = open(TargetRule::BigEndianAtMost);
        let now = GENESIS + 30;
        let bytes = chain.template(now).unwrap().header_bytes();
        let hash = [0u8; 32];

        let mut prev = bytes.clone();
        prev[10] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&prev, &hash, now),
            Err(ChainError::PrevMismatch)
        );

        let mut target = bytes.clone();
        target[NONCE_OFFSET - 1] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&target, &hash, now),
            Err(ChainError::TargetMismatch)
        );

        let mut root = bytes.clone();
        root[HEADER_LEN - 1] ^= 0xff;
        assert_eq!(
            chain.accept_solved(&root, &hash, now),
            Err(ChainError::TxRootMismatch)
        );

        let mut version = bytes.clone();
        version[0] = 2;
        assert_eq!(
            chain.accept_solved(&version, &hash, now),
            Err(ChainError::Version(2))
        );

        assert_eq!(chain.tip_height(), 0);
        assert_eq!(chain.issued(), PREMINE);
    }

    #[test]
    fn timestamp_rules_still_apply() {
        let mut chain = open(TargetRule::LittleEndianAtMost);
        let now = GENESIS + 30;
        let mut header = *chain.template(now).unwrap().header();
        header.timestamp = GENESIS;
        let early = header.encode();
        assert!(matches!(
            chain.accept_solved(&early, &[0u8; 32], now),
            Err(ChainError::Context(_))
        ));
        header.timestamp = now + 7_201;
        let late = header.encode();
        assert!(matches!(
            chain.accept_solved(&late, &[0u8; 32], now),
            Err(ChainError::Context(_))
        ));
        assert_eq!(chain.tip_height(), 0);
    }
}
