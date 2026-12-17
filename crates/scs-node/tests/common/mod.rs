//! Shared stand-ins for the devnet integration tests.
//!
//! The tree hash is a test double. It is not a proposal for the circuit hash.

#![allow(dead_code)]

use std::path::PathBuf;

use scs_ledger::{AnchorRule, LedgerParams, NoteCommitment, Nullifier, TreeHasher};

/// Every byte string is its own canonical encoding.
#[derive(Clone, Copy, Debug)]
pub struct TestHash;

impl TreeHasher for TestHash {
    const ID: &'static [u8] = b"devnet-test/sha3-256";

    fn empty_leaf(&self) -> [u8; 32] {
        [0u8; 32]
    }

    fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut message = [0u8; 65];
        message[0] = level;
        message[1..33].copy_from_slice(left);
        message[33..].copy_from_slice(right);
        scs_crypto::domain_separated_sha3_256(b"devnet-test/tree", &message)
    }

    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        Some(*bytes)
    }
}

pub fn params(maturity: u64, max_reorg_depth: u64, max_age: Option<u64>) -> LedgerParams {
    LedgerParams {
        tree_depth: 8,
        anchors: AnchorRule { max_age },
        max_reorg_depth,
        coinbase_maturity: maturity,
    }
}

pub fn cm(byte: u8) -> NoteCommitment {
    let mut bytes = [0u8; 32];
    bytes[0] = byte;
    NoteCommitment::from_bytes(bytes)
}

pub fn nf(value: u32) -> Nullifier {
    let mut bytes = [0u8; 32];
    bytes[..4].copy_from_slice(&value.to_le_bytes());
    Nullifier::from_bytes(bytes)
}

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("scs-devnet-{tag}-{}-{nanos}", std::process::id()));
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
