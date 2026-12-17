//! Test helpers. The tree hash here is a test stand-in, not a proposal.

#![allow(dead_code)]

use std::path::PathBuf;

use scs_ledger::{
    AnchorRule, BlockDelta, LedgerParams, NoteCommitment, Nullifier, Root, Spend, TreeHasher,
};

#[derive(Clone, Debug)]
pub struct TestHash;

impl TreeHasher for TestHash {
    const ID: &'static [u8] = b"test/sha3-256";
    fn empty_leaf(&self) -> [u8; 32] {
        [0u8; 32]
    }
    fn combine(&self, level: u8, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut m = [0u8; 65];
        m[0] = level;
        m[1..33].copy_from_slice(l);
        m[33..].copy_from_slice(r);
        scs_crypto::domain_separated_sha3_256(b"test/tree", &m)
    }
    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        // One encoding: the raw digest. There is no second form to fold.
        Some(*bytes)
    }
}

/// A different hash, to check the journal refuses to mix them.
#[derive(Clone, Debug)]
pub struct OtherHash;

impl TreeHasher for OtherHash {
    const ID: &'static [u8] = b"test/other";
    fn empty_leaf(&self) -> [u8; 32] {
        [1u8; 32]
    }
    fn combine(&self, _level: u8, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
        let mut m = [0u8; 64];
        m[..32].copy_from_slice(l);
        m[32..].copy_from_slice(r);
        scs_crypto::sha3_256(&m)
    }
    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        Some(*bytes)
    }
}

pub fn params(max_age: Option<u64>, max_reorg_depth: u64) -> LedgerParams {
    LedgerParams {
        tree_depth: 32,
        anchors: AnchorRule { max_age },
        max_reorg_depth,
        // PROVISIONAL, pending Finnian's decision.
        coinbase_maturity: scs_ledger::PROVISIONAL_COINBASE_MATURITY_BLOCKS,
    }
}

pub fn nf(i: u64) -> Nullifier {
    Nullifier::from_bytes(scs_crypto::domain_separated_sha3_256(
        b"test/nf",
        &i.to_le_bytes(),
    ))
}

pub fn cm(i: u64) -> NoteCommitment {
    NoteCommitment::from_bytes(scs_crypto::domain_separated_sha3_256(
        b"test/cm",
        &i.to_le_bytes(),
    ))
}

/// One anchor is repeated for every nullifier. Several anchors must match
/// the nullifiers one for one. An empty anchor list means the block spends
/// nothing: an anchor cannot be named without its spend.
pub fn delta(height: u64, nfs: &[u64], cms: &[u64], anchors: &[Root]) -> BlockDelta {
    let spends = if anchors.len() == 1 {
        nfs.iter()
            .map(|&i| Spend {
                nullifier: nf(i),
                anchor: anchors[0],
            })
            .collect()
    } else {
        assert_eq!(nfs.len(), anchors.len(), "each spend needs its own anchor");
        nfs.iter()
            .zip(anchors)
            .map(|(&i, anchor)| Spend {
                nullifier: nf(i),
                anchor: *anchor,
            })
            .collect()
    };
    BlockDelta {
        height,
        spends,
        commitments: cms.iter().map(|&i| cm(i)).collect(),
        coinbase: Vec::new(),
    }
}

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("scs-ledger-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir(&path).expect("mkdir");
        Self(path)
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
