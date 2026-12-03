//! Version-1 transactions: the coinbase codec and the transaction ids.
//!
//! `docs/specs/tx-format.md` defines the format. This module decodes and
//! encodes the one transaction type a node can check without
//! private-transaction cryptography: the coinbase (§9). It accepts one byte
//! string per transaction and no other. Decoding and then encoding gives back
//! the bytes that were decoded, and a byte string for which that would not
//! hold is refused (§5: canonicality is consensus).
//!
//! It checks the layout of §5, §6.2, §8.1 and §12, and the coinbase rules of
//! §9 that are about bytes: one input of type 3, one output of type 2, a zero
//! fee, a transaction public key, no burn tag, and an empty witness. Decoding
//! reads the bytes in order and reports the first fault it meets. The two
//! rules on which extra tags a coinbase carries are checked once every extra
//! field has been read, and bytes left over are checked last.
//!
//! What it leaves to other code:
//!
//! - Standard and burn transactions are refused with
//!   [`TxError::Unsupported`]. Checking one needs CLSAG and range-proof
//!   verification, which wait on upstream releases (#15), so a node has to
//!   refuse them for now in any case.
//! - Points are kept as bytes and not decoded. Checking that `commitment` is
//!   `blinding·G + public_amount·H` needs the generator `H`, which this
//!   repository does not fix yet. Checking `enc_amount` and the view tag
//!   needs the Carrot derivation, which is not pinned (§16).
//! - The coinbase input's height has to be the block's, and its amount the
//!   schedule's. [`CoinbaseTx::block_supply`] hands both to the
//!   [`SupplyLedger`](crate::SupplyLedger), which checks them.
//! - The block header and the Merkle tree are not specified (§11). This
//!   module computes the leaf that §11 requires of them and stops there.

use core::fmt;

use scs_crypto::hash::blake2b_256;
use scs_emission::Atomic;

use crate::supply::BlockSupply;

mod extra;

pub use extra::{Extra, EXTRA_VALUE_CAP};

/// The transaction format version this module implements.
pub const VERSION: u16 = 1;

/// Input type 3, the coinbase input (§6.2).
const COINBASE_INPUT: u8 = 3;
/// Output type 2, the coinbase stealth output (§8.1).
const COINBASE_OUTPUT: u8 = 2;

/// Domain of [`txid`] (§11).
const TXID_DOMAIN: &[u8] = b"scs-coin/txid/v1";
/// Domain of [`witness_id`] (§11).
const WITNESS_DOMAIN: &[u8] = b"scs-coin/witness/v1";
/// Domain of [`leaf`] (§11).
const LEAF_DOMAIN: &[u8] = b"scs-coin/leaf/v1";

/// What a transaction is: its `tx_type` byte (§5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TxType {
    /// `0`: spends earlier outputs into confidential outputs.
    Standard,
    /// `1`: a block's new coins.
    Coinbase,
    /// `2`: removes coins from the supply in public.
    Burn,
}

impl TxType {
    /// The byte that encodes this type.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        match self {
            Self::Standard => 0,
            Self::Coinbase => 1,
            Self::Burn => 2,
        }
    }

    /// The type `byte` encodes, if it encodes one.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Standard),
            1 => Some(Self::Coinbase),
            2 => Some(Self::Burn),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Coinbase => "coinbase",
            Self::Burn => "burn",
        }
    }
}

/// The output of a coinbase transaction: output type 2 (§8.1, §9).
///
/// The keys, the commitment and the encrypted amount are kept as bytes and
/// are not checked here. See the module documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoinbaseOutput {
    /// The one-time stealth public key.
    pub one_time_key: [u8; 32],
    /// The Pedersen commitment to `public_amount` under `blinding`.
    pub commitment: [u8; 32],
    /// The view tag.
    pub view_tag: u8,
    /// The amount under the recipient's mask.
    pub enc_amount: [u8; 16],
    /// The amount in clear, in atomic units.
    pub public_amount: Atomic,
    /// The commitment's blinding factor, published so anyone can open it.
    pub blinding: [u8; 32],
}

/// A version-1 coinbase transaction (§9).
///
/// It is built only by [`Self::new`] or [`Self::decode`], which check it,
/// so [`Self::encode`] cannot fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseTx {
    height: u64,
    output: CoinbaseOutput,
    extra: Extra,
}

impl CoinbaseTx {
    /// Bytes of a coinbase before its extra fields: version, type, fee, the
    /// input count and input, and the output count and output.
    const LEN_BEFORE_EXTRA: usize = 2 + 1 + 16 + 4 + (1 + 8) + 4 + (1 + 32 + 32 + 1 + 16 + 16 + 32);

    /// The coinbase of the block at `height`.
    ///
    /// `extra` must carry a transaction public key and no burn tag, and
    /// stay under [`EXTRA_VALUE_CAP`].
    pub fn new(height: u64, output: CoinbaseOutput, extra: Extra) -> Result<Self, TxError> {
        extra.check_coinbase()?;
        Ok(Self {
            height,
            output,
            extra,
        })
    }

    /// Decode a coinbase transaction that is exactly `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, TxError> {
        let mut reader = Reader::new(bytes);
        let version = reader.u16()?;
        if version != VERSION {
            return Err(TxError::UnsupportedVersion(version));
        }
        let tx_type = reader.u8()?;
        match TxType::from_byte(tx_type) {
            Some(TxType::Coinbase) => {}
            Some(other) => return Err(TxError::Unsupported(other)),
            None => return Err(TxError::UnknownTxType(tx_type)),
        }
        let fee = reader.u128()?;
        if fee != 0 {
            return Err(TxError::CoinbaseFee(fee));
        }
        let inputs = reader.u32()?;
        if inputs != 1 {
            return Err(TxError::CoinbaseInputCount(inputs));
        }
        let input_type = reader.u8()?;
        if input_type != COINBASE_INPUT {
            return Err(TxError::CoinbaseInputType(input_type));
        }
        let height = reader.u64()?;
        let outputs = reader.u32()?;
        if outputs != 1 {
            return Err(TxError::CoinbaseOutputCount(outputs));
        }
        let output_type = reader.u8()?;
        if output_type != COINBASE_OUTPUT {
            return Err(TxError::CoinbaseOutputType(output_type));
        }
        // Fields are read in the order they are written here.
        let output = CoinbaseOutput {
            one_time_key: reader.array()?,
            commitment: reader.array()?,
            view_tag: reader.u8()?,
            enc_amount: reader.array()?,
            public_amount: Atomic::new(reader.u128()?),
            blinding: reader.array()?,
        };
        let extra = Extra::decode(&mut reader)?;
        extra.check_coinbase()?;
        // A coinbase's witness is empty, so the transaction ends here.
        reader.finish()?;
        Ok(Self {
            height,
            output,
            extra,
        })
    }

    /// The transaction's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN_BEFORE_EXTRA + self.extra.encoded_len());
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.push(TxType::Coinbase.to_byte());
        out.extend_from_slice(&0u128.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.push(COINBASE_INPUT);
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.push(COINBASE_OUTPUT);
        let output = &self.output;
        out.extend_from_slice(&output.one_time_key);
        out.extend_from_slice(&output.commitment);
        out.push(output.view_tag);
        out.extend_from_slice(&output.enc_amount);
        out.extend_from_slice(&output.public_amount.get().to_le_bytes());
        out.extend_from_slice(&output.blinding);
        self.extra.encode_into(&mut out);
        out
    }

    /// Height in the coinbase input. It has to be the block's height.
    #[must_use]
    pub const fn height(&self) -> u64 {
        self.height
    }

    /// The coinbase output.
    #[must_use]
    pub const fn output(&self) -> &CoinbaseOutput {
        &self.output
    }

    /// The extra fields.
    #[must_use]
    pub const fn extra(&self) -> &Extra {
        &self.extra
    }

    /// The transaction id (§11).
    ///
    /// The witness of a coinbase is empty, so its encoding is exactly the
    /// version, type and prefix that the id covers.
    #[must_use]
    pub fn txid(&self) -> [u8; 32] {
        txid(&self.encode())
    }

    /// The witness id (§11): the id of the empty witness.
    #[must_use]
    pub fn witness_id(&self) -> [u8; 32] {
        witness_id(&[])
    }

    /// The leaf a block commits to for this transaction (§11).
    #[must_use]
    pub fn leaf(&self) -> [u8; 32] {
        leaf(&self.txid(), &self.witness_id())
    }

    /// The block's totals as the supply ledger takes them, with this
    /// coinbase's height and amount.
    ///
    /// `fees` and `burned` are the sums over the block's other transactions.
    /// The ledger checks the height against the chain, which is the rule that
    /// the coinbase input carries the block's height, and the amount against
    /// the schedule.
    #[must_use]
    pub const fn block_supply(&self, fees: Atomic, burned: Atomic) -> BlockSupply {
        BlockSupply {
            height: self.height,
            coinbase: self.output.public_amount,
            fees,
            burned,
        }
    }
}

/// The transaction id (§11) of a transaction whose version, type and prefix
/// encode to `version_type_and_prefix`.
#[must_use]
pub fn txid(version_type_and_prefix: &[u8]) -> [u8; 32] {
    domain_hash(TXID_DOMAIN, &[version_type_and_prefix])
}

/// The witness id (§11) of the witness `witness`.
#[must_use]
pub fn witness_id(witness: &[u8]) -> [u8; 32] {
    domain_hash(WITNESS_DOMAIN, &[witness])
}

/// The leaf (§11) a block commits to for a transaction.
#[must_use]
pub fn leaf(txid: &[u8; 32], witness_id: &[u8; 32]) -> [u8; 32] {
    domain_hash(LEAF_DOMAIN, &[txid, witness_id])
}

/// BLAKE2b-256 of `domain || 0x00 || parts`.
fn domain_hash(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let len = parts.iter().map(|part| part.len()).sum::<usize>();
    let mut input = Vec::with_capacity(domain.len() + 1 + len);
    input.extend_from_slice(domain);
    input.push(0);
    for part in parts {
        input.extend_from_slice(part);
    }
    blake2b_256(&input)
}

/// Reads a byte string from the front and never past its end.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], TxError> {
        let (head, rest) = self.rest.split_at_checked(len).ok_or(TxError::Truncated)?;
        self.rest = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TxError> {
        self.take(N)?.try_into().map_err(|_| TxError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, TxError> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    fn u16(&mut self) -> Result<u16, TxError> {
        self.array().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Result<u32, TxError> {
        self.array().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Result<u64, TxError> {
        self.array().map(u64::from_le_bytes)
    }

    fn u128(&mut self) -> Result<u128, TxError> {
        self.array().map(u128::from_le_bytes)
    }

    /// Succeeds if every byte has been read.
    fn finish(self) -> Result<(), TxError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(TxError::TrailingBytes {
                left: self.rest.len(),
            })
        }
    }
}

/// Why bytes are not a valid version-1 coinbase transaction, or the fields
/// of one do not make one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxError {
    /// The bytes end before the transaction does.
    Truncated,
    /// Bytes are left over after the transaction.
    TrailingBytes { left: usize },
    /// A version this module does not implement.
    UnsupportedVersion(u16),
    /// A `tx_type` byte that is not 0, 1 or 2.
    UnknownTxType(u8),
    /// A standard or burn transaction. Checking one needs CLSAG and range
    /// proofs, which are not linked yet.
    Unsupported(TxType),
    /// A coinbase whose fee is not zero.
    CoinbaseFee(u128),
    /// A coinbase with other than one input.
    CoinbaseInputCount(u32),
    /// A coinbase input that is not of type 3.
    CoinbaseInputType(u8),
    /// A coinbase with other than one output.
    CoinbaseOutputCount(u32),
    /// A coinbase output that is not of type 2.
    CoinbaseOutputType(u8),
    /// An extra tag that version 1 does not define.
    UnknownExtraTag(u8),
    /// Extra tag `0x20`, the swap adaptor hint, which version 1 refuses.
    SwapHintInVersion1,
    /// An extra tag that is not greater than the one before it.
    ExtraTagOrder { previous: u8, tag: u8 },
    /// An extra value whose length does not fit its tag.
    ExtraLength { tag: u8, len: u16 },
    /// Extra values over [`EXTRA_VALUE_CAP`] bytes in total.
    ExtraTooLarge { len: usize, cap: usize },
    /// No transaction public key (extra tag `0x01`).
    MissingTxPublicKey,
    /// A burn tag (extra tag `0x30`) on a transaction that is not a burn.
    BurnTagNotAllowed,
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "the transaction ends early"),
            Self::TrailingBytes { left: 1 } => {
                write!(f, "1 byte is left after the transaction")
            }
            Self::TrailingBytes { left } => {
                write!(f, "{left} bytes are left after the transaction")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "transaction version {version} is not supported")
            }
            Self::UnknownTxType(byte) => write!(f, "transaction type {byte} does not exist"),
            Self::Unsupported(tx_type) => {
                write!(f, "{} transactions cannot be checked yet", tx_type.name())
            }
            Self::CoinbaseFee(fee) => write!(f, "the coinbase has a fee of {fee}, not zero"),
            Self::CoinbaseInputCount(count) => {
                write!(f, "the coinbase has {count} inputs, not one")
            }
            Self::CoinbaseInputType(input_type) => {
                write!(f, "the coinbase input has type {input_type}, not 3")
            }
            Self::CoinbaseOutputCount(count) => {
                write!(f, "the coinbase has {count} outputs, not one")
            }
            Self::CoinbaseOutputType(output_type) => {
                write!(f, "the coinbase output has type {output_type}, not 2")
            }
            Self::UnknownExtraTag(tag) => {
                write!(f, "extra tag {tag:#04x} does not exist in version 1")
            }
            Self::SwapHintInVersion1 => write!(
                f,
                "extra tag 0x20, the swap adaptor hint, is invalid in version 1"
            ),
            Self::ExtraTagOrder { previous, tag } => write!(
                f,
                "extra tag {tag:#04x} follows {previous:#04x}; tags are unique and ascending"
            ),
            Self::ExtraLength { tag, len } => {
                write!(f, "extra tag {tag:#04x} cannot have a {len}-byte value")
            }
            Self::ExtraTooLarge { len, cap } => {
                write!(f, "extra values come to {len} bytes, over the cap of {cap}")
            }
            Self::MissingTxPublicKey => {
                write!(f, "the transaction public key (extra tag 0x01) is missing")
            }
            Self::BurnTagNotAllowed => {
                write!(f, "a burn tag (extra tag 0x30) is allowed only on a burn")
            }
        }
    }
}

impl std::error::Error for TxError {}

#[cfg(test)]
mod tests;
