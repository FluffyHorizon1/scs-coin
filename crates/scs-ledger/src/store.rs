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
        let (journal, records, tail) = Journal::open(path, &body)?;

        let mut report = OpenReport {
            blocks: 0,
            undos: 0,
            tail,
        };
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

    /// Roll back the tip block, durably. Returns the new state digest.
    ///
    /// # Errors
    ///
    /// [`StoreError::Ledger`] with [`crate::LedgerError::NothingToUndo`] if
    /// no block can be rolled back, or a journal error.
    pub fn undo_tip(&mut self) -> Result<[u8; 32], StoreError> {
        let (height, post) = self.state.preview_undo()?;
        let mut payload = Vec::with_capacity(8 + 32);
        payload.extend_from_slice(&height.to_le_bytes());
        payload.extend_from_slice(&post);
        self.journal.append(KIND_UNDO, &payload)?;
        let got = self.state.undo_tip()?;
        debug_assert_eq!(got, post);
        Ok(got)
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
