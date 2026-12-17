//! Byte encodings of block deltas, journal payloads and the parameters.
//!
//! All integers little-endian. Decoding is strict: counts must match the
//! length exactly, and trailing bytes are an error.

use scs_emission::network::TESTNET_MAGIC;

use crate::state::{BlockDelta, LedgerParams};
use crate::tree::TreeHasher;
use crate::types::{NoteCommitment, Nullifier, Root};

/// Encode a delta:
/// `u64 height | u32 n | n × nullifier | u32 m | m × commitment | u32 n | n × anchor`.
///
/// The nullifier list and the anchor list are the spends, in the same order,
/// so the two counts are equal.
pub(crate) fn encode_delta(d: &BlockDelta) -> Vec<u8> {
    let n = d.spends.len() * 2 + d.commitments.len();
    let mut out = Vec::with_capacity(8 + 12 + 32 * n);
    out.extend_from_slice(&d.height.to_le_bytes());
    put_list(&mut out, d.spends.iter().map(|s| s.nullifier.as_bytes()));
    put_list(&mut out, d.commitments.iter().map(NoteCommitment::as_bytes));
    put_list(&mut out, d.spends.iter().map(|s| s.anchor.as_bytes()));
    out
}

fn put_list<'a>(out: &mut Vec<u8>, items: impl ExactSizeIterator<Item = &'a [u8; 32]>) {
    let len = u32::try_from(items.len()).expect("a block holds fewer than 2^32 items");
    out.extend_from_slice(&len.to_le_bytes());
    for item in items {
        out.extend_from_slice(item);
    }
}

/// Decode a delta followed by exactly `trailer` more bytes, which are
/// returned.
pub(crate) fn decode_delta(bytes: &[u8]) -> Option<(BlockDelta, &[u8])> {
    let mut r = Reader(bytes);
    let height = r.u64()?;
    let nullifiers: Vec<Nullifier> = r.list()?.into_iter().map(Nullifier::from_bytes).collect();
    let commitments = r
        .list()?
        .into_iter()
        .map(NoteCommitment::from_bytes)
        .collect();
    let anchors: Vec<Root> = r.list()?.into_iter().map(Root::from_bytes).collect();
    if nullifiers.len() != anchors.len() {
        return None;
    }
    let spends = nullifiers
        .into_iter()
        .zip(anchors)
        .map(|(nullifier, anchor)| crate::state::Spend { nullifier, anchor })
        .collect();
    Some((
        BlockDelta {
            height,
            spends,
            commitments,
        },
        r.0,
    ))
}

/// The journal header body: network magic, tree-hash id, and parameters.
pub(crate) fn encode_params<H: TreeHasher>(p: &LedgerParams) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 2 + H::ID.len() + 1 + 1 + 8 + 8);
    out.extend_from_slice(&TESTNET_MAGIC);
    let id_len = u16::try_from(H::ID.len()).expect("tree hasher id under 64 KiB");
    out.extend_from_slice(&id_len.to_le_bytes());
    out.extend_from_slice(H::ID);
    out.push(p.tree_depth);
    match p.anchors.max_age {
        None => {
            out.push(0);
            out.extend_from_slice(&0u64.to_le_bytes());
        }
        Some(age) => {
            out.push(1);
            out.extend_from_slice(&age.to_le_bytes());
        }
    }
    out.extend_from_slice(&p.max_reorg_depth.to_le_bytes());
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn list(&mut self) -> Option<Vec<[u8; 32]>> {
        let n = self.u32()? as usize;
        // Bound the allocation by the bytes actually present.
        let bytes = self.take(n.checked_mul(32)?)?;
        let (chunks, rest) = bytes.as_chunks::<32>();
        debug_assert!(rest.is_empty());
        Some(chunks.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_delta, encode_delta};
    use crate::state::{BlockDelta, Spend};
    use crate::types::{NoteCommitment, Nullifier, Root};

    fn sample() -> BlockDelta {
        BlockDelta {
            height: 7,
            spends: vec![
                Spend {
                    nullifier: Nullifier::from_bytes([1; 32]),
                    anchor: Root::from_bytes([4; 32]),
                },
                Spend {
                    nullifier: Nullifier::from_bytes([2; 32]),
                    anchor: Root::from_bytes([5; 32]),
                },
            ],
            commitments: vec![NoteCommitment::from_bytes([3; 32])],
        }
    }

    #[test]
    fn round_trip() {
        let d = sample();
        let mut bytes = encode_delta(&d);
        // height, 2 nullifiers, 1 commitment, 2 anchors.
        assert_eq!(bytes.len(), 8 + 4 + 64 + 4 + 32 + 4 + 64);
        let (back, rest) = decode_delta(&bytes).expect("decode");
        assert_eq!(back, d);
        assert!(rest.is_empty());
        bytes.extend_from_slice(b"tail");
        let (_, rest) = decode_delta(&bytes).expect("decode");
        assert_eq!(rest, b"tail");
    }

    #[test]
    fn truncation_and_huge_counts_are_rejected() {
        let bytes = encode_delta(&sample());
        for cut in 0..bytes.len() {
            if let Some((_, rest)) = decode_delta(&bytes[..cut]) {
                panic!("decoded a {cut}-byte prefix with {} left", rest.len());
            }
        }
        let mut huge = 7u64.to_le_bytes().to_vec();
        huge.extend_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_delta(&huge).is_none());
    }

    #[test]
    fn a_nullifier_list_longer_than_the_anchor_list_is_rejected() {
        let mut bytes = encode_delta(&sample());
        // The anchor count sits after height, the nullifier list and the
        // commitment list: 8 + 4 + 64 + 4 + 32.
        let anchor_count_at = 8 + 4 + 64 + 4 + 32;
        bytes[anchor_count_at..anchor_count_at + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes.truncate(bytes.len() - 32);
        assert!(decode_delta(&bytes).is_none());
    }
}
