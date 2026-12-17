//! Devnet block header.
//!
//! This layout exists so a local node can hand a miner a hashing blob. It is
//! not a consensus decision. The settled header, which bytes RandomX hashes,
//! and how that hash is compared with the target are open
//! (`docs/mining.md`, `docs/follow-ups.md`).
//!
//! Version 1 is 118 bytes, little-endian:
//!
//! ```text
//! version   u16
//! height    u64
//! prev_id   [u8; 32]   block id of the parent; 32 zero bytes at genesis
//! timestamp u64        unix seconds
//! target    [u8; 32]   big-endian target this block has to meet
//! nonce     u32        the only field a miner changes; job-file offset 82
//! tx_root   [u8; 32]   commitment to the block's transaction leaves
//! ```
//!
//! The block id is a domain-separated SHA3-256 of these bytes. It is not the
//! RandomX output. Proof of work is RandomX over the same bytes.

use core::fmt;

use scs_crypto::hash::domain_separated_sha3_256;

/// Header version this devnet writes. Not a settled consensus version.
pub const DEVNET_HEADER_VERSION: u16 = 1;

/// Byte offset of the 4-byte little-endian nonce inside a version-1 header.
pub const NONCE_OFFSET: usize = 2 + 8 + 32 + 8 + 32;

/// Width of the nonce. Job files write the same four bytes.
pub const NONCE_LEN: usize = 4;

/// Encoded length of a version-1 header.
pub const HEADER_LEN: usize = NONCE_OFFSET + NONCE_LEN + 32;

const BLOCK_ID_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-block-id/v1";
const TX_ROOT_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-tx-root/v1";

/// Domain of [`tx_root_v2`].
///
/// **PROVISIONAL B-N19, PQC M2.** The tag is not a mainnet commitment.
pub const TX_ROOT_V2_DOMAIN: &[u8] = b"scs-coin/testnet/devnet-tx-root/v2";

const _: () = assert!(NONCE_OFFSET == 82);
const _: () = assert!(HEADER_LEN == 118);
const _: () = assert!(NONCE_LEN == 4);

/// A version-1 devnet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Header version. The devnet accepts [`DEVNET_HEADER_VERSION`] only.
    pub version: u16,
    /// Block height. Genesis is 0.
    pub height: u64,
    /// Block id of the parent. Genesis uses 32 zero bytes.
    pub prev_id: [u8; 32],
    /// Unix timestamp, seconds.
    pub timestamp: u64,
    /// Big-endian target the proof-of-work hash has to meet.
    pub target: [u8; 32],
    /// Miner nonce.
    pub nonce: u32,
    /// Transaction-leaf commitment. See [`tx_root`].
    pub tx_root: [u8; 32],
}

/// Why bytes are not a version-1 header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum HeaderError {
    /// The byte string is not [`HEADER_LEN`] bytes.
    Length(usize),
}

impl fmt::Display for HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(n) => write!(f, "header is {n} bytes; version 1 is {HEADER_LEN}"),
        }
    }
}

impl std::error::Error for HeaderError {}

impl BlockHeader {
    /// Encode the header. The nonce sits at [`NONCE_OFFSET`].
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.prev_id);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.target);
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.tx_root);
        debug_assert_eq!(out.len(), HEADER_LEN);
        out
    }

    /// Decode a header that is exactly [`HEADER_LEN`] bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, HeaderError> {
        if bytes.len() != HEADER_LEN {
            return Err(HeaderError::Length(bytes.len()));
        }
        let mut input = bytes;
        Ok(Self {
            version: u16::from_le_bytes(take(&mut input)),
            height: u64::from_le_bytes(take(&mut input)),
            prev_id: take(&mut input),
            timestamp: u64::from_le_bytes(take(&mut input)),
            target: take(&mut input),
            nonce: u32::from_le_bytes(take(&mut input)),
            tx_root: take(&mut input),
        })
    }

    /// Block id of this header: SHA3-256 over [`Self::encode`], not RandomX.
    #[must_use]
    pub fn id(self) -> [u8; 32] {
        block_id(&self.encode())
    }
}

/// Domain-separated SHA3-256 of an encoded header.
#[must_use]
pub fn block_id(header: &[u8]) -> [u8; 32] {
    domain_separated_sha3_256(BLOCK_ID_DOMAIN, header)
}

/// Commitment to transaction leaves, in block order.
///
/// One leaf is the coinbase leaf from `tx`. Further leaves, when a block
/// carries them, are appended in the same order.
///
/// This is the v1 flat hash. New blocks commit with [`tx_root_v2`].
#[must_use]
pub fn tx_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(leaves.len().saturating_mul(32));
    for leaf in leaves {
        msg.extend_from_slice(leaf);
    }
    domain_separated_sha3_256(TX_ROOT_DOMAIN, &msg)
}

/// Domain-separated SHA3-256 Merkle root over transaction ids.
///
/// `ids` is the coinbase txid followed by the shielded-transaction txids, in
/// block order. **PROVISIONAL B-N19, PQC M2.** Header v1 still stores the
/// result in the same 32-byte `tx_root` field.
///
/// A leaf is `SHA3-ds(domain, 0x00 || id)`. An internal node is
/// `SHA3-ds(domain, 0x01 || left || right)`. An odd node at the end of a
/// level is promoted. It is not duplicated, so a one-id block is not the
/// same root as a two-id block of that id twice.
#[must_use]
pub fn tx_root_v2(ids: &[[u8; 32]]) -> [u8; 32] {
    if ids.is_empty() {
        return domain_separated_sha3_256(TX_ROOT_V2_DOMAIN, &[0x02]);
    }
    let mut level: Vec<[u8; 32]> = ids.iter().copied().map(tx_root_v2_leaf).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut index = 0;
        while index < level.len() {
            if index + 1 < level.len() {
                next.push(tx_root_v2_node(level[index], level[index + 1]));
                index += 2;
            } else {
                next.push(level[index]);
                index += 1;
            }
        }
        level = next;
    }
    level[0]
}

fn tx_root_v2_leaf(id: [u8; 32]) -> [u8; 32] {
    let mut message = [0u8; 33];
    message[0] = 0x00;
    message[1..].copy_from_slice(&id);
    domain_separated_sha3_256(TX_ROOT_V2_DOMAIN, &message)
}

fn tx_root_v2_node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut message = [0u8; 65];
    message[0] = 0x01;
    message[1..33].copy_from_slice(&left);
    message[33..].copy_from_slice(&right);
    domain_separated_sha3_256(TX_ROOT_V2_DOMAIN, &message)
}

fn take<const N: usize>(input: &mut &[u8]) -> [u8; N] {
    let (head, rest) = input.split_at(N);
    *input = rest;
    let mut out = [0u8; N];
    out.copy_from_slice(head);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> BlockHeader {
        BlockHeader {
            version: DEVNET_HEADER_VERSION,
            height: 7,
            prev_id: [0x11; 32],
            timestamp: 1_700_000_000,
            target: [0xff; 32],
            nonce: 0x0403_0201,
            tx_root: [0x22; 32],
        }
    }

    #[test]
    fn encode_and_decode_round_trip() {
        let header = sample();
        let bytes = header.encode();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(BlockHeader::decode(&bytes).unwrap(), header);
        assert_eq!(header.id(), block_id(&bytes));
    }

    #[test]
    fn nonce_is_four_little_endian_bytes_at_the_job_offset() {
        let bytes = sample().encode();
        assert_eq!(
            &bytes[NONCE_OFFSET..NONCE_OFFSET + NONCE_LEN],
            &0x0403_0201u32.to_le_bytes()
        );
        assert_eq!(NONCE_LEN, 4);
    }

    #[test]
    fn a_different_nonce_is_a_different_block_id() {
        let mut other = sample();
        other.nonce = sample().nonce.wrapping_add(1);
        assert_ne!(sample().id(), other.id());
    }

    #[test]
    fn length_is_exact() {
        let bytes = sample().encode();
        assert_eq!(
            BlockHeader::decode(&bytes[..bytes.len() - 1]),
            Err(HeaderError::Length(HEADER_LEN - 1))
        );
        let mut long = bytes;
        long.push(0);
        assert_eq!(
            BlockHeader::decode(&long),
            Err(HeaderError::Length(HEADER_LEN + 1))
        );
    }

    #[test]
    fn tx_root_covers_leaf_order() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        assert_ne!(tx_root(&[a]), tx_root(&[b]));
        assert_ne!(tx_root(&[a, b]), tx_root(&[b, a]));
        assert_eq!(tx_root(&[a]), tx_root(&[a]));
    }

    #[test]
    fn tx_root_v2_is_a_merkle_root_and_differs_from_v1() {
        let coinbase = [3u8; 32];
        let first = [4u8; 32];
        let second = [5u8; 32];
        assert_ne!(tx_root_v2(&[coinbase]), tx_root(&[coinbase]));
        assert_ne!(
            tx_root_v2(&[coinbase, first]),
            tx_root_v2(&[first, coinbase])
        );
        assert_ne!(tx_root_v2(&[coinbase]), tx_root_v2(&[coinbase, coinbase]));
        let leaf = |id: [u8; 32]| tx_root_v2_leaf(id);
        let promoted = tx_root_v2_node(tx_root_v2_node(leaf(coinbase), leaf(first)), leaf(second));
        assert_eq!(tx_root_v2(&[coinbase, first, second]), promoted);
        assert_eq!(TX_ROOT_V2_DOMAIN, b"scs-coin/testnet/devnet-tx-root/v2");
    }
}
