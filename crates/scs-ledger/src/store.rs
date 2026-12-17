//! Ledger state backed by the journal.
//!
//! Every change is validated in memory first, written to the journal and
//! flushed, and only then applied. A rejected block never reaches the
//! journal, and an acknowledged block survives a crash. On open, the journal
//! is replayed through the same validation, and the state digest stored in
//! each record is compared with the recomputed one, so a record that
//! replays to a different state is caught as [`StoreError::DigestMismatch`].
//!
//! The journal grows without bound. Snapshots and compaction, and the choice
//! of a storage engine (the architecture names LMDB or redb), are later work.

use std::path::Path;

use crate::codec;
use crate::journal::{Journal, Tail};
use crate::state::{BlockDelta, LedgerParams, LedgerState};
use crate::tree::TreeHasher;
use crate::StoreError;

const KIND_BLOCK: u8 = 1;
const KIND_UNDO: u8 = 2;

/// What [`LedgerStore::open`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenReport {
    /// Block records replayed.
    pub blocks: u64,
    /// Undo records replayed.
    pub undos: u64,
    /// Whether an incomplete final record was cut off.
    pub tail: Tail,
}

/// The ledger state and its journal.
#[derive(Debug)]
pub struct LedgerStore<H> {
    state: LedgerState<H>,
    journal: Journal,
}

impl<H: TreeHasher + Clone> LedgerStore<H> {
    /// Open or create the ledger journal at `path`, and replay it.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]. [`StoreError::HeaderMismatch`] means the journal
    /// was written for another network, tree hash or parameter set.
    pub fn open(
        path: &Path,
        hasher: H,
        params: LedgerParams,
    ) -> Result<(Self, OpenReport), StoreError> {
        let mut state = LedgerState::new(hasher, params)?;
        let body = codec::encode_params::<H>(&params);
        let (mut journal, records, tail, legacy_body) = Journal::open(path, &body)?;

        let mut report = OpenReport {
            blocks: 0,
            undos: 0,
            tail,
        };
        if let Some(v1_body) = legacy_body {
            if v1_body != codec::encode_params_v1::<H>(&params) {
                return Err(StoreError::HeaderMismatch);
            }
            let mut rewritten = Vec::new();
            for record in records {
                match record.kind {
                    KIND_BLOCK => {
                        let (delta, rest) = codec::decode_delta_v1(&record.payload)
                            .ok_or(StoreError::BadRecord("block delta"))?;
                        if digest_only(rest).is_none() {
                            return Err(StoreError::BadRecord("block digest"));
                        }
                        // A version-1 record has no coinbase field, so replay
                        // has an empty coinbase queue. The stored version-1
                        // digest is not the version-2 digest and is not compared.
                        let post = state.preview(&delta)?;
                        state.apply(delta.clone())?;
                        let mut payload = codec::encode_delta(&delta);
                        payload.extend_from_slice(&post);
                        rewritten.push((KIND_BLOCK, payload));
                        report.blocks += 1;
                    }
                    KIND_UNDO => {
                        let (height, _) =
                            decode_undo(&record.payload).ok_or(StoreError::BadRecord("undo"))?;
                        let (tip, post) = state.preview_undo()?;
                        if tip != height {
                            return Err(StoreError::BadRecord("undo height"));
                        }
                        state.undo_tip()?;
                        let mut payload = Vec::with_capacity(8 + 32);
                        payload.extend_from_slice(&height.to_le_bytes());
                        payload.extend_from_slice(&post);
                        rewritten.push((KIND_UNDO, payload));
                        report.undos += 1;
                    }
                    _ => return Err(StoreError::BadRecord("kind")),
                }
            }
            journal.rewrite_v2(&body, &rewritten)?;
            return Ok((Self { state, journal }, report));
        }
        for record in records {
            match record.kind {
                KIND_BLOCK => {
                    let (delta, rest) = codec::decode_delta(&record.payload)
                        .ok_or(StoreError::BadRecord("block delta"))?;
                    let stored = digest_only(rest).ok_or(StoreError::BadRecord("block digest"))?;
                    let height = delta.height;
                    let got = state.apply(delta)?;
                    if got != stored {
                        return Err(StoreError::DigestMismatch { height });
                    }
                    report.blocks += 1;
                }
                KIND_UNDO => {
                    let (height, stored) =
                        decode_undo(&record.payload).ok_or(StoreError::BadRecord("undo"))?;
                    let (tip, _) = state.preview_undo()?;
                    if tip != height {
                        return Err(StoreError::BadRecord("undo height"));
                    }
                    let got = state.undo_tip()?;
                    if got != stored {
                        return Err(StoreError::DigestMismatch { height });
                    }
                    report.undos += 1;
                }
                _ => return Err(StoreError::BadRecord("kind")),
            }
        }
        Ok((Self { state, journal }, report))
    }

    /// The current state. Read-only: every change goes through the journal.
    #[must_use]
    pub fn state(&self) -> &LedgerState<H> {
        &self.state
    }

    /// The state, so [`crate::rollback_together`] can move it with a chain.
    ///
    /// A caller that rolls the state back must already have appended the
    /// matching undo with [`Self::record_undo`]. Otherwise the journal and
    /// the state diverge, and the next open reports it.
    #[must_use]
    pub fn state_mut(&mut self) -> &mut LedgerState<H> {
        &mut self.state
    }

    /// The journal head, which commits to every record. Record it outside
    /// the data directory to detect a rewritten journal.
    #[must_use]
    pub fn journal_head(&self) -> [u8; 32] {
        self.journal.head()
    }

    /// Validate `delta`, write it durably, then apply it. Returns the new
    /// state digest.
    ///
    /// # Errors
    ///
    /// [`StoreError::Ledger`] if the block breaks a ledger rule (nothing is
    /// written), or a journal error (nothing is applied).
    pub fn commit_block(&mut self, delta: BlockDelta) -> Result<[u8; 32], StoreError> {
        let post = self.state.preview(&delta)?;
        let mut payload = codec::encode_delta(&delta);
        payload.extend_from_slice(&post);
        self.journal.append(KIND_BLOCK, &payload)?;
        let got = self.state.apply(delta)?;
        debug_assert_eq!(got, post);
        Ok(got)
    }

    /// Append an undo record and do not apply it.
    ///
    /// `height` and `post` are what [`LedgerState::preview_undo`] reported
    /// before the rollback. The caller then rolls the state back through
    /// [`crate::rollback_together`], which is the public reorg entry.
    /// Writing the record first means a crash keeps the undo: the next open
    /// replays it.
    ///
    /// # Errors
    ///
    /// A journal error. The state is unchanged.
    pub fn record_undo(&mut self, height: u64, post: [u8; 32]) -> Result<(), StoreError> {
        let mut payload = Vec::with_capacity(8 + 32);
        payload.extend_from_slice(&height.to_le_bytes());
        payload.extend_from_slice(&post);
        self.journal.append(KIND_UNDO, &payload)
    }

    /// Roll back the tip block, durably. Returns the new state digest.
    ///
    /// Crate-private. Outside this crate the public path is
    /// [`crate::rollback_together_with_store`], which moves the chain and
    /// this journal together.
    ///
    /// # Errors
    ///
    /// [`StoreError::Ledger`] with [`crate::LedgerError::NothingToUndo`] if
    /// no block can be rolled back, or a journal error.
    pub(crate) fn undo_tip(&mut self) -> Result<[u8; 32], StoreError> {
        let (height, post) = self.state.preview_undo()?;
        let mut payload = Vec::with_capacity(8 + 32);
        payload.extend_from_slice(&height.to_le_bytes());
        payload.extend_from_slice(&post);
        self.journal.append(KIND_UNDO, &payload)?;
        let got = self.state.undo_tip()?;
        debug_assert_eq!(got, post);
        Ok(got)
    }

    /// Roll back `depth` blocks. On failure the memory state and the journal
    /// length return to where this call started.
    pub(crate) fn rollback_depth(&mut self, depth: u64) -> Result<(), StoreError> {
        if depth == 0 {
            return Ok(());
        }
        let saved_state = self.state.clone();
        let saved_len = self.journal.byte_len();
        let saved_head = self.journal.head();
        for _ in 0..depth {
            if let Err(err) = self.undo_tip() {
                self.state = saved_state;
                if self.journal.byte_len() != saved_len
                    && self.journal.rewind(saved_len, saved_head).is_err()
                {
                    return Err(StoreError::Poisoned);
                }
                return Err(err);
            }
        }
        Ok(())
    }
}

fn digest_only(bytes: &[u8]) -> Option<[u8; 32]> {
    bytes.try_into().ok()
}

fn decode_undo(bytes: &[u8]) -> Option<(u64, [u8; 32])> {
    if bytes.len() != 8 + 32 {
        return None;
    }
    let height = u64::from_le_bytes(bytes[..8].try_into().ok()?);
    Some((height, bytes[8..].try_into().ok()?))
}

#[cfg(test)]
mod migrate {
    use super::*;
    use crate::journal::encode_v1_file;
    use crate::tree::TreeHasher;
    use crate::AnchorRule;
    use crate::PROVISIONAL_COINBASE_MATURITY_BLOCKS;

    #[derive(Clone)]
    struct IdHash;

    impl TreeHasher for IdHash {
        const ID: &'static [u8] = b"migrate-test";
        fn empty_leaf(&self) -> [u8; 32] {
            [0; 32]
        }
        fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
            let mut m = [0u8; 65];
            m[0] = level;
            m[1..33].copy_from_slice(left);
            m[33..].copy_from_slice(right);
            scs_crypto::domain_separated_sha3_256(b"migrate", &m)
        }
        fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*bytes)
        }
    }

    fn v1_block(height: u64, commitment: [u8; 32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&commitment);
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0u8; 32]);
        out
    }

    fn test_params() -> LedgerParams {
        LedgerParams {
            tree_depth: 4,
            anchors: AnchorRule { max_age: None },
            max_reorg_depth: 4,
            coinbase_maturity: PROVISIONAL_COINBASE_MATURITY_BLOCKS,
        }
    }

    fn temp_journal(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "scs-ledger-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn side(path: &std::path::Path, suffix: &str) -> std::path::PathBuf {
        let mut name = path.file_name().unwrap().to_os_string();
        name.push(suffix);
        path.with_file_name(name)
    }

    fn cleanup(path: &std::path::Path) {
        for suffix in ["", ".v1.bak", ".v1.bak.tmp", ".v2.tmp"] {
            let file = if suffix.is_empty() {
                path.to_path_buf()
            } else {
                side(path, suffix)
            };
            let _ = std::fs::remove_file(file);
        }
    }

    #[test]
    fn a_version_1_journal_is_rewritten_as_version_2() {
        let path = temp_journal("v1");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let payload = v1_block(0, [9; 32]);
        let bytes = encode_v1_file(&body, &[(KIND_BLOCK, &payload)]);
        std::fs::write(&path, &bytes).unwrap();

        let (store, report) = LedgerStore::open(&path, IdHash, params).expect("migrate");
        assert_eq!(report.blocks, 1);
        assert_eq!(store.state().commitment_count(), 1);
        assert_eq!(store.state().next_height(), 1);

        let migrated = std::fs::read(&path).unwrap();
        let version = u16::from_le_bytes(migrated[8..10].try_into().unwrap());
        assert_eq!(version, 2);
        assert_eq!(std::fs::read(side(&path, ".v1.bak")).unwrap(), bytes);
        drop(store);

        let (again, report) = LedgerStore::open(&path, IdHash, params).expect("reopen");
        assert_eq!(report.blocks, 1);
        assert_eq!(again.state().commitment_count(), 1);
        cleanup(&path);
    }

    #[test]
    fn an_interrupted_migration_leaves_version_1_intact() {
        let path = temp_journal("interrupt");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let bytes = encode_v1_file(&body, &[(KIND_BLOCK, &v1_block(0, [9; 32]))]);
        std::fs::write(&path, &bytes).unwrap();

        crate::journal::INTERRUPT_MIGRATION_BEFORE_RENAME.with(|flag| flag.set(true));
        let opened = LedgerStore::open(&path, IdHash, params);
        crate::journal::INTERRUPT_MIGRATION_BEFORE_RENAME.with(|flag| flag.set(false));
        assert!(matches!(
            opened,
            Err(StoreError::Io(std::io::ErrorKind::Interrupted))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(std::fs::read(side(&path, ".v1.bak")).unwrap(), bytes);
        let version = u16::from_le_bytes(std::fs::read(&path).unwrap()[8..10].try_into().unwrap());
        assert_eq!(version, 1);
        cleanup(&path);
    }

    #[test]
    fn a_tampered_version_1_journal_is_refused_and_not_rewritten() {
        let path = temp_journal("tamper");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let mut bytes = encode_v1_file(&body, &[(KIND_BLOCK, &v1_block(0, [9; 32]))]);
        let link_at = 14 + body.len();
        bytes[link_at] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        let opened = LedgerStore::open(&path, IdHash, params);
        assert!(matches!(
            opened,
            Err(StoreError::Corrupt {
                reason: "header link",
                ..
            })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(!side(&path, ".v1.bak").exists());
        cleanup(&path);
    }

    #[test]
    fn a_version_1_record_with_unequal_spend_lists_is_refused() {
        let path = temp_journal("mismatch");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&[1u8; 32]);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[0u8; 32]);
        let bytes = encode_v1_file(&body, &[(KIND_BLOCK, &payload)]);
        std::fs::write(&path, &bytes).unwrap();
        let opened = LedgerStore::open(&path, IdHash, params);
        assert!(matches!(opened, Err(StoreError::BadRecord("block delta"))));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        cleanup(&path);
    }

    #[test]
    fn a_version_1_final_link_flip_is_not_rewritten() {
        let path = temp_journal("v1-link");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let mut bytes = encode_v1_file(&body, &[(KIND_BLOCK, &v1_block(0, [9; 32]))]);
        let end = bytes.len() - 1;
        bytes[end] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let opened = LedgerStore::open(&path, IdHash, params);
        assert!(matches!(
            opened,
            Err(StoreError::Corrupt {
                reason: "record link",
                ..
            })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(!side(&path, ".v1.bak").exists());
        cleanup(&path);
    }

    #[test]
    fn a_version_1_zero_body_is_a_torn_tail() {
        let path = temp_journal("v1-zero");
        let params = test_params();
        let body = codec::encode_params_v1::<IdHash>(&params);
        let mut bytes = encode_v1_file(&body, &[(KIND_BLOCK, &v1_block(0, [9; 32]))]);
        let body_len = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
        let record = 14 + body_len + 32;
        bytes[record + 13..].fill(0);
        std::fs::write(&path, &bytes).unwrap();
        let (_store, report) = LedgerStore::open(&path, IdHash, params).expect("torn v1");
        assert!(matches!(report.tail, crate::journal::Tail::Torn { .. }));
        cleanup(&path);
    }

    #[test]
    fn undo_records_replay() {
        use crate::{BlockDelta, NoteCommitment};

        let path = temp_journal("undo");
        let params = test_params();
        let digest = {
            let (mut store, _) = LedgerStore::open(&path, IdHash, params).expect("open");
            let mut digests = Vec::new();
            for height in 0..5 {
                let mut commitment = [0u8; 32];
                commitment[0] = u8::try_from(height).expect("height");
                digests.push(
                    store
                        .commit_block(BlockDelta {
                            height,
                            spends: Vec::new(),
                            commitments: vec![NoteCommitment::from_bytes(commitment)],
                            coinbase: Vec::new(),
                        })
                        .expect("block"),
                );
            }
            assert_eq!(store.undo_tip().expect("undo"), digests[3]);
            assert_eq!(store.undo_tip().expect("undo"), digests[2]);
            store
                .commit_block(BlockDelta {
                    height: 3,
                    spends: Vec::new(),
                    commitments: vec![NoteCommitment::from_bytes([9; 32])],
                    coinbase: Vec::new(),
                })
                .expect("branch");
            let digest = store.state().state_digest();
            drop(store);
            digest
        };
        let (store, report) = LedgerStore::open(&path, IdHash, params).expect("replay");
        assert_eq!(report.blocks, 6);
        assert_eq!(report.undos, 2);
        assert_eq!(store.state().state_digest(), digest);
        assert_eq!(store.state().next_height(), 4);
        cleanup(&path);
    }
}
