//! Devnet block bodies (PQC M2).
//!
//! A body is a version-1 header, the block's coinbase, and shielded
//! transactions in order. **Private testnet and local development only.**
//! The layout, the size cap, and [`crate::header::tx_root_v2`] are
//! **PROVISIONAL B-N19**, pending Finnian's decision. There is no mainnet
//! body.
//!
//! Decoding rejects trailing bytes, a length that runs past the buffer or
//! the size cap, and a count this module would have to allocate before it
//! could know the bytes are present. A byte string this module accepts
//! re-encodes to those same bytes.
//!
//! A shielded transaction here carries the nullifiers, anchors, and note
//! commitments the ledger already checks. It is not a version-1 standard
//! transaction: membership proofs and range proofs are not in this encoding,
//! and this crate does not verify them.

use core::fmt;

use scs_ledger::{BlockDelta, NoteCommitment, Nullifier, Root, Spend};

use crate::header::{BlockHeader, HeaderError, DEVNET_HEADER_VERSION, HEADER_LEN};
use crate::tx::{shielded_txid, CoinbaseTx, TxError};

/// Most shielded transactions in one block.
///
/// **PROVISIONAL B-N19.** This bounds the vector `decode` allocates. A block
/// that needs more transactions is a new version, not a silent raise.
pub const MAX_TXS_PER_BLOCK: usize = 4_096;

/// Largest encoded block body, in bytes.
///
/// **PROVISIONAL B-N19.** `4_194_304` is the devnet cap until Finnian decides.
pub const BLOCK_SIZE_CAP: usize = 4_194_304;

/// Most spends one shielded transaction may carry.
///
/// **PROVISIONAL B-N19.** This is the input cap proposed in
/// `docs/specs/tx-format.md` §5. It is not a consensus parameter.
pub const MAX_SPENDS_PER_TX: usize = 64;

/// Most note commitments one shielded transaction may carry.
///
/// **PROVISIONAL B-N19.** This is the output cap in `docs/specs/tx-format.md`
/// §4.
pub const MAX_COMMITMENTS_PER_TX: usize = 16;

const SHIELDED_TX_VERSION: u16 = 1;
const SPEND_LEN: usize = 64;
const COMMITMENT_LEN: usize = 32;
/// version, spend count, commitment count.
const MIN_TX_LEN: usize = 2 + 4 + 4;
/// A length prefix plus the shortest transaction.
const MIN_TX_RECORD: usize = 4 + MIN_TX_LEN;

/// A shielded transaction the devnet can apply to the ledger.
///
/// The transaction id is [`txid`](crate::tx::txid) over [`Self::encode`], the
/// same domain as a coinbase id. Proof bytes are not part of this carrier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedTx {
    spends: Vec<Spend>,
    commitments: Vec<NoteCommitment>,
}

impl ShieldedTx {
    /// A transaction with those spends and commitments.
    ///
    /// # Errors
    ///
    /// [`BodyError::Overlong`] when either list is over its cap.
    pub fn new(spends: Vec<Spend>, commitments: Vec<NoteCommitment>) -> Result<Self, BodyError> {
        if spends.len() > MAX_SPENDS_PER_TX || commitments.len() > MAX_COMMITMENTS_PER_TX {
            return Err(BodyError::Overlong);
        }
        Ok(Self {
            spends,
            commitments,
        })
    }

    /// The spends, each nullifier with the anchor it names.
    #[must_use]
    pub fn spends(&self) -> &[Spend] {
        &self.spends
    }

    /// Note commitments, in the order they are appended to the tree.
    #[must_use]
    pub fn commitments(&self) -> &[NoteCommitment] {
        &self.commitments
    }

    /// Transaction id of the canonical encoding.
    #[must_use]
    pub fn txid(&self) -> [u8; 32] {
        shielded_txid(&self.encode())
    }

    /// Canonical bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            MIN_TX_LEN + self.spends.len() * SPEND_LEN + self.commitments.len() * COMMITMENT_LEN,
        );
        out.extend_from_slice(&SHIELDED_TX_VERSION.to_le_bytes());
        out.extend_from_slice(&u32_len(self.spends.len()).to_le_bytes());
        for spend in &self.spends {
            out.extend_from_slice(spend.nullifier.as_bytes());
            out.extend_from_slice(spend.anchor.as_bytes());
        }
        out.extend_from_slice(&u32_len(self.commitments.len()).to_le_bytes());
        for commitment in &self.commitments {
            out.extend_from_slice(commitment.as_bytes());
        }
        out
    }

    /// Decode a shielded transaction that is exactly `bytes`.
    ///
    /// # Errors
    ///
    /// A truncated buffer, a length that does not fit in what is left, a
    /// count over the cap, a version other than 1, or bytes left over.
    pub fn decode(bytes: &[u8]) -> Result<Self, BodyError> {
        let mut rest = bytes;
        let version = read_u16(&mut rest)?;
        if version != SHIELDED_TX_VERSION {
            return Err(BodyError::TxVersion(version));
        }
        let spend_count = read_count(&mut rest, SPEND_LEN, MAX_SPENDS_PER_TX)?;
        let mut spends = Vec::with_capacity(spend_count);
        for _ in 0..spend_count {
            let nullifier = Nullifier::from_bytes(read_array(&mut rest)?);
            let anchor = Root::from_bytes(read_array(&mut rest)?);
            spends.push(Spend { nullifier, anchor });
        }
        let commitment_count = read_count(&mut rest, COMMITMENT_LEN, MAX_COMMITMENTS_PER_TX)?;
        let mut commitments = Vec::with_capacity(commitment_count);
        for _ in 0..commitment_count {
            commitments.push(NoteCommitment::from_bytes(read_array(&mut rest)?));
        }
        if !rest.is_empty() {
            return Err(BodyError::TrailingBytes { left: rest.len() });
        }
        Ok(Self {
            spends,
            commitments,
        })
    }
}

/// A devnet block: header v1, coinbase, and shielded transactions in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBody {
    header: BlockHeader,
    coinbase: CoinbaseTx,
    txs: Vec<ShieldedTx>,
}

impl BlockBody {
    /// Assemble a body. Consensus checks happen at connect, not here.
    #[must_use]
    pub fn new(header: BlockHeader, coinbase: CoinbaseTx, txs: Vec<ShieldedTx>) -> Self {
        Self {
            header,
            coinbase,
            txs,
        }
    }

    /// The version-1 header.
    #[must_use]
    pub fn header(&self) -> &BlockHeader {
        &self.header
    }

    /// The coinbase transaction.
    #[must_use]
    pub fn coinbase(&self) -> &CoinbaseTx {
        &self.coinbase
    }

    /// Shielded transactions, in the order [`crate::header::tx_root_v2`] commits to.
    #[must_use]
    pub fn txs(&self) -> &[ShieldedTx] {
        &self.txs
    }

    /// Coinbase txid, then each shielded txid, in order.
    #[must_use]
    pub fn tx_ids(&self) -> Vec<[u8; 32]> {
        let mut ids = Vec::with_capacity(1 + self.txs.len());
        ids.push(self.coinbase.txid());
        for tx in &self.txs {
            ids.push(tx.txid());
        }
        ids
    }

    /// Reject a body no peer could decode, or that repeats a transaction id.
    ///
    /// `connect` calls this so a locally built body cannot enter the chain
    /// when its encoding is over [`BLOCK_SIZE_CAP`]. An empty shielded
    /// transaction (no spends and no commitments) is rejected, and so is a
    /// second copy of any transaction id in the block, including the coinbase.
    /// **PROVISIONAL B-N19.**
    ///
    /// # Errors
    ///
    /// [`BodyError::TooLarge`], [`BodyError::Overlong`], [`BodyError::EmptyTx`],
    /// or [`BodyError::DuplicateTxid`].
    pub fn check_for_connect(&self) -> Result<(), BodyError> {
        if self.txs.len() > MAX_TXS_PER_BLOCK {
            return Err(BodyError::Overlong);
        }
        let len = self.encode().len();
        if len > BLOCK_SIZE_CAP {
            return Err(BodyError::TooLarge {
                len,
                cap: BLOCK_SIZE_CAP,
            });
        }
        let mut seen = std::collections::HashSet::with_capacity(1 + self.txs.len());
        if !seen.insert(self.coinbase.txid()) {
            return Err(BodyError::DuplicateTxid);
        }
        for tx in &self.txs {
            if tx.spends.is_empty() && tx.commitments.is_empty() {
                return Err(BodyError::EmptyTx);
            }
            if !seen.insert(tx.txid()) {
                return Err(BodyError::DuplicateTxid);
            }
        }
        Ok(())
    }

    /// Ledger effect of the shielded transactions.
    ///
    /// The devnet coinbase placeholder is not a note, so `coinbase` on the
    /// delta stays empty. Fees stay zero: this carrier has no fee field.
    /// **That fee omission is PROVISIONAL B-N19.**
    #[must_use]
    pub fn ledger_delta(&self) -> BlockDelta {
        let mut spends = Vec::new();
        let mut commitments = Vec::new();
        for tx in &self.txs {
            spends.extend_from_slice(tx.spends());
            commitments.extend_from_slice(tx.commitments());
        }
        BlockDelta {
            height: self.header.height,
            spends,
            commitments,
            coinbase: Vec::new(),
        }
    }

    /// Canonical bytes: header, length-prefixed coinbase, length-prefixed transactions.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let coinbase = self.coinbase.encode();
        let mut txs = Vec::with_capacity(self.txs.len());
        for tx in &self.txs {
            txs.push(tx.encode());
        }
        let mut len = HEADER_LEN + 4 + coinbase.len() + 4;
        for tx in &txs {
            len = len.saturating_add(4 + tx.len());
        }
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.header.encode());
        out.extend_from_slice(&u32_len(coinbase.len()).to_le_bytes());
        out.extend_from_slice(&coinbase);
        out.extend_from_slice(&u32_len(txs.len()).to_le_bytes());
        for tx in &txs {
            out.extend_from_slice(&u32_len(tx.len()).to_le_bytes());
            out.extend_from_slice(tx);
        }
        out
    }

    /// Decode a body that is exactly `bytes` and at most [`BLOCK_SIZE_CAP`].
    ///
    /// A length prefix is rejected before any buffer of that length is
    /// allocated. The header must be version 1. The coinbase and each
    /// transaction must occupy exactly the bytes their length prefix names.
    ///
    /// # Errors
    ///
    /// [`BodyError::TooLarge`] above the cap, [`BodyError::Overlong`] for a
    /// length that does not fit, [`BodyError::TrailingBytes`] for bytes after
    /// the last transaction, and the header or coinbase error when those
    /// bytes are not canonical.
    pub fn decode(bytes: &[u8]) -> Result<Self, BodyError> {
        if bytes.len() > BLOCK_SIZE_CAP {
            return Err(BodyError::TooLarge {
                len: bytes.len(),
                cap: BLOCK_SIZE_CAP,
            });
        }
        if bytes.len() < HEADER_LEN {
            return Err(BodyError::Truncated);
        }
        let (header_bytes, mut rest) = bytes.split_at(HEADER_LEN);
        let header = BlockHeader::decode(header_bytes)?;
        if header.version != DEVNET_HEADER_VERSION {
            return Err(BodyError::HeaderVersion(header.version));
        }
        if header.encode().as_slice() != header_bytes {
            return Err(BodyError::NonCanonical);
        }
        let coinbase_len = read_len(&mut rest)?;
        let (coinbase_bytes, after) = rest.split_at(coinbase_len);
        let coinbase = CoinbaseTx::decode(coinbase_bytes)?;
        if coinbase.encode().as_slice() != coinbase_bytes {
            return Err(BodyError::NonCanonical);
        }
        rest = after;
        let tx_cap = (rest.len() / MIN_TX_RECORD).min(MAX_TXS_PER_BLOCK);
        let tx_count = read_count(&mut rest, MIN_TX_RECORD, tx_cap)?;
        let mut txs = Vec::with_capacity(tx_count);
        for _ in 0..tx_count {
            let tx_len = read_len(&mut rest)?;
            if tx_len < MIN_TX_LEN {
                return Err(BodyError::Overlong);
            }
            let (tx_bytes, after) = rest.split_at(tx_len);
            let tx = ShieldedTx::decode(tx_bytes)?;
            if tx.encode().as_slice() != tx_bytes {
                return Err(BodyError::NonCanonical);
            }
            rest = after;
            txs.push(tx);
        }
        if !rest.is_empty() {
            return Err(BodyError::TrailingBytes { left: rest.len() });
        }
        Ok(Self {
            header,
            coinbase,
            txs,
        })
    }
}

/// Why bytes are not a devnet block body or shielded transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyError {
    /// The buffer is longer than [`BLOCK_SIZE_CAP`].
    TooLarge {
        /// The buffer's length.
        len: usize,
        /// The cap.
        cap: usize,
    },
    /// The buffer ended before a field did.
    Truncated,
    /// Bytes remain after the value.
    TrailingBytes {
        /// How many bytes remain.
        left: usize,
    },
    /// A length or a count does not fit in the bytes that are left, or it is
    /// over a cap. Nothing of that size was allocated.
    Overlong,
    /// The header bytes are not a version-1 header's width.
    Header(HeaderError),
    /// The header version is not [`DEVNET_HEADER_VERSION`].
    HeaderVersion(u16),
    /// The coinbase bytes are not a version-1 coinbase.
    Coinbase(TxError),
    /// The shielded transaction version is not 1.
    TxVersion(u16),
    /// The bytes are not the canonical encoding of the value they decode to.
    NonCanonical,
    /// A shielded transaction has no spends and no commitments.
    EmptyTx,
    /// The same transaction id appears twice in the block.
    DuplicateTxid,
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { len, cap } => {
                write!(f, "block body is {len} bytes; the cap is {cap}")
            }
            Self::Truncated => f.write_str("the block body ends early"),
            Self::TrailingBytes { left: 1 } => f.write_str("1 byte is left after the block body"),
            Self::TrailingBytes { left } => {
                write!(f, "{left} bytes are left after the block body")
            }
            Self::Overlong => f.write_str("a length in the block body does not fit"),
            Self::Header(err) => write!(f, "{err}"),
            Self::HeaderVersion(version) => {
                write!(f, "block header version {version} is not 1")
            }
            Self::Coinbase(err) => write!(f, "{err}"),
            Self::TxVersion(version) => {
                write!(f, "shielded transaction version {version} is not 1")
            }
            Self::NonCanonical => f.write_str("the block body is not canonical"),
            Self::EmptyTx => f.write_str("a shielded transaction has no spends and no commitments"),
            Self::DuplicateTxid => f.write_str("a transaction id is repeated in the block"),
        }
    }
}

impl std::error::Error for BodyError {}

impl From<HeaderError> for BodyError {
    fn from(err: HeaderError) -> Self {
        Self::Header(err)
    }
}

impl From<TxError> for BodyError {
    fn from(err: TxError) -> Self {
        Self::Coinbase(err)
    }
}

fn u32_len(len: usize) -> u32 {
    u32::try_from(len).expect("a checked body length fits in u32")
}

fn read_u16(rest: &mut &[u8]) -> Result<u16, BodyError> {
    let bytes = read_exact(rest, 2)?;
    Ok(u16::from_le_bytes(bytes.try_into().expect("2 bytes")))
}

fn read_array<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], BodyError> {
    let bytes = read_exact(rest, N)?;
    bytes.try_into().map_err(|_| BodyError::Truncated)
}

fn read_exact<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], BodyError> {
    if rest.len() < len {
        return Err(BodyError::Truncated);
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Ok(head)
}

/// A byte length that is present in `rest` and within [`BLOCK_SIZE_CAP`].
fn read_len(rest: &mut &[u8]) -> Result<usize, BodyError> {
    if rest.len() < 4 {
        return Err(BodyError::Truncated);
    }
    let len = u32::from_le_bytes(rest[..4].try_into().expect("4 bytes"));
    let len = usize::try_from(len).map_err(|_| BodyError::Overlong)?;
    if len > BLOCK_SIZE_CAP || len > rest.len() - 4 {
        return Err(BodyError::Overlong);
    }
    *rest = &rest[4..];
    Ok(len)
}

/// A count whose `count * item` bytes are present, and whose count is at most `cap`.
///
/// `cap` is applied before any allocation of `count` elements.
fn read_count(rest: &mut &[u8], item: usize, cap: usize) -> Result<usize, BodyError> {
    if rest.len() < 4 {
        return Err(BodyError::Truncated);
    }
    let count = u32::from_le_bytes(rest[..4].try_into().expect("4 bytes"));
    let count = usize::try_from(count).map_err(|_| BodyError::Overlong)?;
    if count > cap {
        return Err(BodyError::Overlong);
    }
    let Some(bytes) = count.checked_mul(item) else {
        return Err(BodyError::Overlong);
    };
    if bytes > rest.len() - 4 {
        return Err(BodyError::Overlong);
    }
    *rest = &rest[4..];
    Ok(count)
}
