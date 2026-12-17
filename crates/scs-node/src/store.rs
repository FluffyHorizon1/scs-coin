//! Append-only devnet chain store (PQC M2).
//!
//! **Private testnet and local development only. PROVISIONAL.** The file
//! format is not a consensus commitment. There is no mainnet store.
//!
//! The store sits next to the `scs-ledger` journal. A block is durable only
//! when both files have it. Disconnect writes the ledger undo, then the
//! chain undo, then moves memory through [`crate::rollback_together`].
//! A crash drops an uncommitted tail. A damaged tail that is not a torn
//! write is refused, and the file is not shortened past it.
//!
//! No embedded database. This module uses `std::fs` only.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use scs_emission::network::TESTNET_NETWORK_ID;
use scs_ledger::{BlockDelta, LedgerParams, LedgerState, LedgerStore, StoreError, TreeHasher};

use crate::body::{BlockBody, BLOCK_SIZE_CAP};
use crate::chain::{devnet_coinbase, Chain, ChainError, ChainParams};
use crate::header::tx_root_v2;
use crate::pow::HeaderHasher;
use crate::shielded::DevnetStateError;
use crate::uint256::U256;
use crate::{rollback_together, rollback_together_with_store};

const MAGIC: [u8; 8] = *b"SCSCHN\0\0";
const VERSION: u16 = 1;
const HEADER_DOMAIN: &[u8] = b"scs-coin/testnet/chain-store/header/v1";
const HEAD_DOMAIN: &[u8] = b"scs-coin/testnet/chain-store/head/v1";
const RECORD_DOMAIN: &[u8] = b"scs-coin/testnet/chain-store/record/v1";
const KIND_BLOCK: u8 = 1;
const KIND_UNDO: u8 = 2;
/// Payload cap for a block record: length prefix, body, digest, and work.
const BLOCK_RECORD_CAP: usize = 4 + BLOCK_SIZE_CAP + 64;
/// Payload cap for an undo record: height, digest, and work.
const UNDO_RECORD_CAP: usize = 72;
const RECORD_HEAD: usize = 4 + 1 + 8;
const LINK_LEN: usize = 32;
const DIGEST_LEN: usize = 32;

/// Why the chain store could not be opened or updated.
#[derive(Debug)]
#[non_exhaustive]
pub enum ChainStoreError {
    /// The header chain or its rollback refused the step.
    Chain(ChainError),
    /// The shielded ledger or its journal refused the step.
    Ledger(StoreError),
    /// Disconnect refused, and nothing was written.
    Rollback(DevnetStateError),
    /// The chain file and the ledger journal do not describe one tip.
    Mismatch(&'static str),
    /// The chain file is damaged before a torn tail.
    Corrupt {
        /// Byte offset of the damage.
        offset: u64,
        /// What failed.
        reason: &'static str,
    },
    /// The chain file was written for other parameters.
    Header,
    /// Cumulative work did not fit, or a record's work did not match.
    Work,
    /// A filesystem error.
    Io(std::io::ErrorKind),
    /// The body is over the cap or repeats a transaction id.
    ///
    /// **PROVISIONAL B-N19.** Nothing was written.
    Body(crate::body::BodyError),
    /// An I/O error happened after a durable write. Further calls are refused
    /// until the directory is opened again, which recovers the journal tip.
    Closed,
}

impl std::fmt::Display for ChainStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Chain(err) => write!(f, "{err}"),
            Self::Ledger(err) => write!(f, "{err}"),
            Self::Rollback(err) => write!(f, "{err}"),
            Self::Mismatch(what) => write!(f, "chain store and ledger journal disagree: {what}"),
            Self::Corrupt { offset, reason } => {
                write!(f, "chain store damaged at byte {offset}: {reason}")
            }
            Self::Header => f.write_str("chain store belongs to another devnet"),
            Self::Work => f.write_str("cumulative work does not match the chain"),
            Self::Io(kind) => write!(f, "I/O error: {kind}"),
            Self::Body(err) => write!(f, "{err}"),
            Self::Closed => f.write_str("the chain store is closed after a failed durable write"),
        }
    }
}

impl std::error::Error for ChainStoreError {}

impl From<ChainError> for ChainStoreError {
    fn from(err: ChainError) -> Self {
        Self::Chain(err)
    }
}

impl From<StoreError> for ChainStoreError {
    fn from(err: StoreError) -> Self {
        Self::Ledger(err)
    }
}

impl From<scs_ledger::LedgerError> for ChainStoreError {
    fn from(err: scs_ledger::LedgerError) -> Self {
        Self::Ledger(StoreError::Ledger(err))
    }
}

impl From<DevnetStateError> for ChainStoreError {
    fn from(err: DevnetStateError) -> Self {
        Self::Rollback(err)
    }
}

impl From<std::io::Error> for ChainStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.kind())
    }
}

/// A devnet chain and its ledger journal, both on disk.
///
/// **PROVISIONAL, PQC M2.** Private testnet only.
#[derive(Debug)]
pub struct DevnetDisk<H> {
    directory: PathBuf,
    chain: Chain,
    ledger: LedgerStore<H>,
    files: ChainFile,
    work: U256,
    chain_params: ChainParams,
    /// Set after an I/O error that may have left the chain file behind the journal.
    /// Further use is refused until the directory is opened again.
    poisoned: bool,
}

impl<H: TreeHasher + Clone> DevnetDisk<H> {
    /// Open `directory`, or create it and write genesis.
    ///
    /// `genesis` is applied only when both files are empty. On a later open
    /// the journal is replayed and `genesis` is not applied again.
    ///
    /// # Errors
    ///
    /// A damaged file, a parameter mismatch, or a tip the journal does not
    /// share. A torn tail is cut off. An uncommitted block at the end is
    /// cut off so the tip matches the journal.
    pub fn open<R: HeaderHasher>(
        directory: &Path,
        hasher: H,
        mut ledger_params: LedgerParams,
        chain_params: ChainParams,
        genesis: BlockDelta,
        pow: &mut R,
    ) -> Result<Self, ChainStoreError> {
        ledger_params.max_reorg_depth = chain_params.reorg_depth();
        std::fs::create_dir_all(directory)?;
        let empty_digest = LedgerState::new(hasher.clone(), ledger_params)?.state_digest();
        let chain_path = directory.join("chain");
        let ledger_path = directory.join("ledger");
        let body = header_body::<H>(&chain_params, &ledger_params);
        let mut files = ChainFile::open(&chain_path, &body)?;
        let (ledger, _) = LedgerStore::open(&ledger_path, hasher, ledger_params)?;
        let records = files.records.clone();
        let kept = align(&records, &ledger, empty_digest)?;
        if kept < records.len() {
            let offset = if kept == 0 {
                files.header_end
            } else {
                records[kept - 1].end
            };
            files.truncate(offset)?;
        }
        let records = files.records.clone();
        let mut disk = Self {
            directory: directory.to_path_buf(),
            chain: Chain::open(chain_params)?,
            ledger,
            files,
            work: U256::ZERO,
            chain_params,
            poisoned: false,
        };
        if disk.ledger.state().next_height() == 0 && disk.files.records.is_empty() {
            disk.commit_genesis(genesis)?;
            return Ok(disk);
        }
        disk.replay(&records, pow)?;
        disk.check_tip()?;
        Ok(disk)
    }

    /// The header chain.
    ///
    /// # Errors
    ///
    /// [`ChainStoreError::Closed`] after the store was poisoned. The
    /// in-memory chain may have moved without a matching file write, so it
    /// is not returned.
    pub fn chain(&self) -> Result<&Chain, ChainStoreError> {
        self.ensure_open()?;
        Ok(&self.chain)
    }

    /// The shielded ledger.
    ///
    /// # Errors
    ///
    /// [`ChainStoreError::Closed`] after the store was poisoned.
    pub fn ledger(&self) -> Result<&LedgerState<H>, ChainStoreError> {
        self.ensure_open()?;
        Ok(self.ledger.state())
    }

    /// Cumulative work of the tip.
    ///
    /// **PROVISIONAL.** Each block adds `2^(256 - bit_length(target))`, and
    /// at least 1. This is not a consensus work formula.
    ///
    /// # Errors
    ///
    /// [`ChainStoreError::Closed`] after the store was poisoned.
    pub fn cumulative_work(&self) -> Result<U256, ChainStoreError> {
        self.ensure_open()?;
        Ok(self.work)
    }

    /// Path of the chain file, for crash tests.
    #[must_use]
    pub fn chain_file(&self) -> PathBuf {
        self.directory.join("chain")
    }

    /// Append `body` to the chain and the ledger, or leave both as they were.
    ///
    /// The chain record is written first. The ledger journal is written
    /// second. A crash between them reopens at the pre-block tip.
    ///
    /// # Errors
    ///
    /// A header, proof-of-work, or ledger failure. A failure after the chain
    /// record is written cuts that record back off.
    pub fn connect_block<R: HeaderHasher>(
        &mut self,
        body: &BlockBody,
        pow: &mut R,
        now: u64,
    ) -> Result<[u8; 32], ChainStoreError> {
        self.ensure_open()?;
        let (digest, work, id, trial) = self.prepare_block(body, pow, now)?;
        let mark = self.files.len;
        if let Err(err) = self.files.append_block(&body.encode(), digest, work) {
            self.poisoned = true;
            return Err(err);
        }
        if let Err(err) = self.ledger.commit_block(body.ledger_delta()) {
            if self.files.truncate(mark).is_err() {
                self.poisoned = true;
            }
            return Err(err.into());
        }
        // The trial chain already passed proof of work. Installing it here
        // is not a second hash: a hasher failure after the journal commit
        // would leave the files ahead of memory.
        self.chain = trial;
        self.work = work;
        Ok(id)
    }

    /// [`Self::connect_block`] when `pow_hash` was already checked.
    ///
    /// Does not call [`HeaderHasher`]. The chain record and the ledger
    /// journal still commit together: a journal failure truncates the chain
    /// record. **The body must match the header.**
    ///
    /// # Errors
    ///
    /// A header, coinbase, proof-of-work, or ledger failure. Nothing stays
    /// half-written.
    pub fn connect_prehashed(
        &mut self,
        body: &BlockBody,
        pow_hash: [u8; 32],
        now: u64,
    ) -> Result<[u8; 32], ChainStoreError> {
        self.ensure_open()?;
        let (digest, work, id, trial) = self.prepare_prehashed(body, pow_hash, now)?;
        let mark = self.files.len;
        if let Err(err) = self.files.append_block(&body.encode(), digest, work) {
            self.poisoned = true;
            return Err(err);
        }
        if let Err(err) = self.ledger.commit_block(body.ledger_delta()) {
            if self.files.truncate(mark).is_err() {
                self.poisoned = true;
            }
            return Err(err.into());
        }
        self.chain = trial;
        self.work = work;
        Ok(id)
    }

    /// Roll back `depth` blocks in both files, or change neither.
    ///
    /// The chain, the in-memory ledger, and the journal move through
    /// [`rollback_together_with_store`]. The chain file records the same
    /// undos after that call returns. A crash before those records are
    /// durable reopens at the journal tip.
    ///
    /// # Errors
    ///
    /// The shared reorg limit refuses `depth`. Nothing is written in that case.
    pub fn disconnect(&mut self, depth: u64) -> Result<(), ChainStoreError> {
        self.ensure_open()?;
        if depth == 0 {
            return Ok(());
        }
        let plan = self.plan_undo(depth)?;
        rollback_together_with_store(&mut self.chain, &mut self.ledger, depth)?;
        for step in &plan {
            if let Err(err) = self.files.append_undo(step.height, step.post, step.work) {
                self.poisoned = true;
                return Err(err);
            }
        }
        self.work = plan[plan.len() - 1].work;
        Ok(())
    }

    fn ensure_open(&self) -> Result<(), ChainStoreError> {
        if self.poisoned {
            Err(ChainStoreError::Closed)
        } else {
            Ok(())
        }
    }

    fn commit_genesis(&mut self, genesis: BlockDelta) -> Result<(), ChainStoreError> {
        if genesis.height != 0 || self.chain.tip_height() != 0 {
            return Err(ChainStoreError::Mismatch("genesis"));
        }
        let digest = self.ledger.state().preview(&genesis)?;
        let body = genesis_body(&self.chain)?;
        let work = block_work(self.chain_params.genesis_target());
        let mark = self.files.len;
        self.files.append_block(&body.encode(), digest, work)?;
        if let Err(err) = self.ledger.commit_block(genesis) {
            if self.files.truncate(mark).is_err() {
                self.poisoned = true;
            }
            return Err(err.into());
        }
        self.work = work;
        Ok(())
    }

    fn prepare_block<R: HeaderHasher>(
        &self,
        body: &BlockBody,
        pow: &mut R,
        now: u64,
    ) -> Result<([u8; 32], U256, [u8; 32], Chain), ChainStoreError> {
        body.check_for_connect().map_err(ChainStoreError::Body)?;
        let expected = self
            .chain
            .tip_height()
            .checked_add(1)
            .ok_or(ChainError::TimestampOverflow)?;
        if body.header().height != expected || self.ledger.state().next_height() != expected {
            return Err(ChainStoreError::Mismatch("height"));
        }
        let coinbase = devnet_coinbase(body.header().height)?;
        if body.coinbase().encode() != coinbase.encode() {
            return Err(ChainError::CoinbaseMismatch.into());
        }
        let root = tx_root_v2(&body.tx_ids());
        if body.header().tx_root != root {
            return Err(ChainError::TxRootMismatch.into());
        }
        let digest = self.ledger.state().preview(&body.ledger_delta())?;
        let work = self
            .work
            .checked_add(block_work(U256::from_be_bytes(body.header().target)))
            .ok_or(ChainStoreError::Work)?;
        let mut trial = self.chain.clone();
        let id = trial.accept_with_root(&body.header().encode(), pow, now, root)?;
        Ok((digest, work, id, trial))
    }

    fn prepare_prehashed(
        &self,
        body: &BlockBody,
        pow_hash: [u8; 32],
        now: u64,
    ) -> Result<([u8; 32], U256, [u8; 32], Chain), ChainStoreError> {
        body.check_for_connect().map_err(ChainStoreError::Body)?;
        let expected = self
            .chain
            .tip_height()
            .checked_add(1)
            .ok_or(ChainError::TimestampOverflow)?;
        if body.header().height != expected || self.ledger.state().next_height() != expected {
            return Err(ChainStoreError::Mismatch("height"));
        }
        let coinbase = devnet_coinbase(body.header().height)?;
        if body.coinbase().encode() != coinbase.encode() {
            return Err(ChainError::CoinbaseMismatch.into());
        }
        let root = tx_root_v2(&body.tx_ids());
        if body.header().tx_root != root {
            return Err(ChainError::TxRootMismatch.into());
        }
        let digest = self.ledger.state().preview(&body.ledger_delta())?;
        let work = self
            .work
            .checked_add(block_work(U256::from_be_bytes(body.header().target)))
            .ok_or(ChainStoreError::Work)?;
        let mut trial = self.chain.clone();
        let id = trial.accept_prehashed(&body.header().encode(), pow_hash, now, root)?;
        Ok((digest, work, id, trial))
    }

    fn plan_undo(&self, depth: u64) -> Result<Vec<UndoStep>, ChainStoreError> {
        let mut chain = self.chain.clone();
        let mut ledger = self.ledger.state().clone();
        let mut work = self.work;
        let mut plan = Vec::new();
        for _ in 0..depth {
            let (height, post) = ledger.preview_undo().map_err(StoreError::from)?;
            let target = U256::from_be_bytes(chain.tip_header().target);
            work = work
                .checked_sub(block_work(target))
                .ok_or(ChainStoreError::Work)?;
            rollback_together(&mut chain, &mut ledger, 1)?;
            plan.push(UndoStep { height, post, work });
        }
        Ok(plan)
    }

    fn replay<R: HeaderHasher>(
        &mut self,
        records: &[Record],
        pow: &mut R,
    ) -> Result<(), ChainStoreError> {
        let mut expect_genesis = true;
        for record in records {
            match record.kind {
                KIND_BLOCK => {
                    let payload = self.files.read_payload(record)?;
                    let (body, digest, work) = decode_block(&payload)?;
                    if expect_genesis {
                        expect_genesis = false;
                        if body.header().id() != self.chain.genesis_id() {
                            return Err(ChainStoreError::Mismatch("genesis id"));
                        }
                        if work != block_work(self.chain_params.genesis_target()) {
                            return Err(ChainStoreError::Work);
                        }
                        self.work = work;
                        let _ = (body, digest);
                    } else {
                        let now = body.header().timestamp;
                        let root = tx_root_v2(&body.tx_ids());
                        self.chain
                            .accept_with_root(&body.header().encode(), pow, now, root)?;
                        if work
                            != self
                                .work
                                .checked_add(block_work(U256::from_be_bytes(body.header().target)))
                                .ok_or(ChainStoreError::Work)?
                        {
                            return Err(ChainStoreError::Work);
                        }
                        self.work = work;
                        let _ = digest;
                    }
                }
                KIND_UNDO => {
                    // The journal has already replayed this undo. Only the
                    // header chain is rebuilt here. A caller's disconnect
                    // goes through [`rollback_together`]; this is not one.
                    expect_genesis = false;
                    let payload = self.files.read_payload(record)?;
                    let (height, _post, work) = decode_undo(&payload)?;
                    let removed = block_work(U256::from_be_bytes(self.chain.tip_header().target));
                    let expect = self
                        .work
                        .checked_sub(removed)
                        .ok_or(ChainStoreError::Work)?;
                    self.chain.rollback(1)?;
                    if height == 0 || self.chain.tip_height() != height - 1 || work != expect {
                        return Err(ChainStoreError::Mismatch("undo"));
                    }
                    self.work = work;
                }
                _ => {
                    return Err(ChainStoreError::Corrupt {
                        offset: record.end,
                        reason: "record kind",
                    })
                }
            }
        }
        Ok(())
    }

    fn check_tip(&self) -> Result<(), ChainStoreError> {
        let ledger_next = self.ledger.state().next_height();
        let chain_next = self.chain.tip_height().saturating_add(1);
        if ledger_next == 0 {
            return Err(ChainStoreError::Mismatch("ledger has no genesis"));
        }
        if chain_next != ledger_next {
            return Err(ChainStoreError::Mismatch("tip height"));
        }
        let Some(last) = self.files.records.last() else {
            return Err(ChainStoreError::Mismatch("no chain records"));
        };
        let digest = match last.kind {
            KIND_BLOCK | KIND_UNDO => last.digest,
            _ => {
                return Err(ChainStoreError::Corrupt {
                    offset: last.end,
                    reason: "record kind",
                })
            }
        };
        if digest != self.ledger.state().state_digest() {
            return Err(ChainStoreError::Mismatch("tip digest"));
        }
        Ok(())
    }

    /// The next append fails, as a full disk would, and poisons the store.
    #[cfg(test)]
    fn testing_fail_next_append(&mut self) {
        self.files.fail_appends = 1;
    }

    /// Write the chain record and not the ledger. The next open drops it.
    #[cfg(test)]
    fn testing_leave_block_uncommitted<R: HeaderHasher>(
        &mut self,
        body: &BlockBody,
        pow: &mut R,
        now: u64,
    ) -> Result<(), ChainStoreError> {
        let (digest, work, _, _) = self.prepare_block(body, pow, now)?;
        self.files.append_block(&body.encode(), digest, work)?;
        Ok(())
    }
}

struct UndoStep {
    height: u64,
    post: [u8; 32],
    work: U256,
}

fn genesis_body(chain: &Chain) -> Result<BlockBody, ChainError> {
    let coinbase = devnet_coinbase(0)?;
    Ok(BlockBody::new(
        *chain.genesis_header(),
        coinbase,
        Vec::new(),
    ))
}

/// PROVISIONAL block work: `2^(256 - bit_length(target))`, at least 1.
fn block_work(target: U256) -> U256 {
    let bits = target.bit_len();
    if bits == 0 || bits >= 256 {
        return U256::ONE;
    }
    U256::ONE.checked_shl(256 - bits).unwrap_or(U256::ONE)
}

fn header_body<H: TreeHasher>(chain: &ChainParams, ledger: &LedgerParams) -> Vec<u8> {
    let mut out = Vec::new();
    let id = TESTNET_NETWORK_ID.as_bytes();
    out.extend_from_slice(&(id.len() as u16).to_le_bytes());
    out.extend_from_slice(id);
    out.extend_from_slice(&chain.genesis_timestamp().to_le_bytes());
    out.extend_from_slice(&chain.genesis_target().to_be_bytes());
    out.extend_from_slice(&chain.reorg_depth().to_le_bytes());
    out.push(ledger.tree_depth);
    out.extend_from_slice(&ledger.coinbase_maturity.to_le_bytes());
    match ledger.anchors.max_age {
        None => out.push(0),
        Some(age) => {
            out.push(1);
            out.extend_from_slice(&age.to_le_bytes());
        }
    }
    let hash_id = H::ID;
    out.extend_from_slice(&(hash_id.len() as u16).to_le_bytes());
    out.extend_from_slice(hash_id);
    out
}

/// Compact index of one chain-file record. The payload stays on disk.
#[derive(Clone, Debug)]
struct Record {
    kind: u8,
    /// File offset of the payload bytes.
    payload_at: u64,
    payload_len: u32,
    end: u64,
    /// Block height, or the height an undo removes.
    height: u64,
    /// Ledger digest after this record.
    digest: [u8; 32],
    /// Cumulative work after this record. Kept with the index so a scan
    /// does not have to recompute it from the body.
    #[allow(dead_code)]
    work: U256,
    /// Hash link at the end of this record.
    link: [u8; 32],
}

#[derive(Debug)]
struct ChainFile {
    file: File,
    len: u64,
    head: [u8; 32],
    /// Link of the file header. It is the head when no record is kept.
    header_link: [u8; 32],
    header_end: u64,
    records: Vec<Record>,
    /// Test hook: the next N appends fail before they write.
    #[cfg(test)]
    fail_appends: u32,
}

impl ChainFile {
    fn open(path: &Path, body: &[u8]) -> Result<Self, ChainStoreError> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(ChainStoreError::Io(std::io::ErrorKind::WouldBlock))
            }
            Err(std::fs::TryLockError::Error(err)) => return Err(err.into()),
        }
        let header = encode_header(body);
        let header_link = scs_crypto::domain_separated_sha3_256(HEADER_DOMAIN, &header);
        let header_end = (header.len() + LINK_LEN) as u64;
        if file.metadata()?.len() == 0 {
            file.write_all(&header)?;
            file.write_all(&header_link)?;
            file.sync_all()?;
            sync_parent(path)?;
            return Ok(Self {
                file,
                len: header_end,
                head: header_link,
                header_link,
                header_end,
                records: Vec::new(),
                #[cfg(test)]
                fail_appends: 0,
            });
        }
        let file_len = file.metadata()?.len();
        let mut prefix = vec![0u8; header_end as usize];
        file.seek(SeekFrom::Start(0))?;
        let read = read_upto(&mut file, &mut prefix)?;
        if (read as u64) < header_end || prefix[..header.len()] != header[..] {
            if read >= 8 && prefix[..8] == MAGIC[..] {
                return Err(ChainStoreError::Header);
            }
            return Err(ChainStoreError::Corrupt {
                offset: 0,
                reason: "file header",
            });
        }
        if prefix[header.len()..header_end as usize] != header_link {
            return Err(ChainStoreError::Corrupt {
                offset: header.len() as u64,
                reason: "header link",
            });
        }
        let (records, end, head, torn) = scan(&mut file, header_end, header_link, file_len)?;
        if let Some(at) = torn {
            file.set_len(at)?;
            file.sync_all()?;
        }
        Ok(Self {
            file,
            len: end,
            head,
            header_link,
            header_end,
            records,
            #[cfg(test)]
            fail_appends: 0,
        })
    }

    fn read_payload(&mut self, record: &Record) -> Result<Vec<u8>, ChainStoreError> {
        let mut payload = vec![0u8; record.payload_len as usize];
        self.file.seek(SeekFrom::Start(record.payload_at))?;
        self.file.read_exact(&mut payload)?;
        Ok(payload)
    }

    fn append_block(
        &mut self,
        body: &[u8],
        digest: [u8; 32],
        work: U256,
    ) -> Result<(), ChainStoreError> {
        let mut payload = Vec::with_capacity(4 + body.len() + 32 + 32);
        let len = u32::try_from(body.len()).map_err(|_| ChainStoreError::Corrupt {
            offset: self.len,
            reason: "block length",
        })?;
        payload.extend_from_slice(&len.to_le_bytes());
        payload.extend_from_slice(body);
        payload.extend_from_slice(&digest);
        payload.extend_from_slice(&work.to_be_bytes());
        self.append(KIND_BLOCK, &payload)
    }

    fn append_undo(
        &mut self,
        height: u64,
        post: [u8; 32],
        work: U256,
    ) -> Result<(), ChainStoreError> {
        let mut payload = Vec::with_capacity(8 + 32 + 32);
        payload.extend_from_slice(&height.to_le_bytes());
        payload.extend_from_slice(&post);
        payload.extend_from_slice(&work.to_be_bytes());
        self.append(KIND_UNDO, &payload)
    }

    fn append(&mut self, kind: u8, payload: &[u8]) -> Result<(), ChainStoreError> {
        #[cfg(test)]
        if self.fail_appends > 0 {
            self.fail_appends -= 1;
            return Err(ChainStoreError::Io(std::io::ErrorKind::StorageFull));
        }
        let len = u32::try_from(payload.len()).map_err(|_| ChainStoreError::Corrupt {
            offset: self.len,
            reason: "record length",
        })?;
        let (bytes, link) = encode_record(&self.head, kind, len, payload);
        let start = self.len;
        self.file.seek(SeekFrom::Start(self.len))?;
        if let Err(err) = self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.sync_data())
        {
            let _ = self.file.set_len(start);
            return Err(err.into());
        }
        self.len += bytes.len() as u64;
        self.head = link;
        let (height, digest, work) = index_of(kind, payload)?;
        self.records.push(Record {
            kind,
            payload_at: start + RECORD_HEAD as u64,
            payload_len: len,
            end: self.len,
            height,
            digest,
            work,
            link,
        });
        Ok(())
    }

    fn truncate(&mut self, offset: u64) -> Result<(), ChainStoreError> {
        self.file.set_len(offset)?;
        self.file.sync_all()?;
        self.len = offset;
        self.records.retain(|record| record.end <= offset);
        self.head = match self.records.last() {
            Some(last) => last.link,
            None if offset == self.header_end => self.header_link,
            None => {
                return Err(ChainStoreError::Corrupt {
                    offset,
                    reason: "truncate",
                })
            }
        };
        Ok(())
    }
}

fn encode_header(body: &[u8]) -> Vec<u8> {
    let mut header = Vec::with_capacity(8 + 2 + 4 + body.len());
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&VERSION.to_le_bytes());
    let len = u32::try_from(body.len()).expect("header body fits");
    header.extend_from_slice(&len.to_le_bytes());
    header.extend_from_slice(body);
    header
}

fn encode_record(prev: &[u8; 32], kind: u8, len: u32, payload: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let link = record_link(prev, len, kind, payload);
    let mut out = Vec::with_capacity(RECORD_HEAD + payload.len() + LINK_LEN);
    out.extend_from_slice(&len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&head_tag(prev, len, kind));
    out.extend_from_slice(payload);
    out.extend_from_slice(&link);
    (out, link)
}

fn head_tag(prev: &[u8; 32], len: u32, kind: u8) -> [u8; 8] {
    let mut message = [0u8; 32 + 4 + 1];
    message[..32].copy_from_slice(prev);
    message[32..36].copy_from_slice(&len.to_le_bytes());
    message[36] = kind;
    let digest = scs_crypto::domain_separated_sha3_256(HEAD_DOMAIN, &message);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&digest[..8]);
    tag
}

fn record_link(prev: &[u8; 32], len: u32, kind: u8, payload: &[u8]) -> [u8; 32] {
    let mut message = Vec::with_capacity(32 + 4 + 1 + payload.len());
    message.extend_from_slice(prev);
    message.extend_from_slice(&len.to_le_bytes());
    message.push(kind);
    message.extend_from_slice(payload);
    scs_crypto::domain_separated_sha3_256(RECORD_DOMAIN, &message)
}

type Scan = (Vec<Record>, u64, [u8; 32], Option<u64>);

fn scan(
    file: &mut File,
    start: u64,
    mut prev: [u8; 32],
    file_len: u64,
) -> Result<Scan, ChainStoreError> {
    let mut records = Vec::new();
    let mut at = start;
    loop {
        if at >= file_len {
            return Ok((records, at, prev, None));
        }
        let mut head = [0u8; RECORD_HEAD];
        file.seek(SeekFrom::Start(at))?;
        let got = read_upto(file, &mut head)?;
        if got == 0 {
            return Ok((records, at, prev, None));
        }
        if got < RECORD_HEAD {
            return Ok((records, at, prev, Some(at)));
        }
        let len = u32::from_le_bytes(head[..4].try_into().expect("4 bytes"));
        let kind = head[4];
        if head[5..13] != head_tag(&prev, len, kind) {
            if tail_is_zero(file, at, file_len)? {
                return Ok((records, at, prev, Some(at)));
            }
            return Err(ChainStoreError::Corrupt {
                offset: at,
                reason: "record header",
            });
        }
        let len_us = len as usize;
        let cap = match kind {
            KIND_BLOCK => BLOCK_RECORD_CAP,
            KIND_UNDO => UNDO_RECORD_CAP,
            _ => {
                return Err(ChainStoreError::Corrupt {
                    offset: at,
                    reason: "record kind",
                });
            }
        };
        if len_us > cap {
            return Err(ChainStoreError::Corrupt {
                offset: at,
                reason: "record length",
            });
        }
        let end = RECORD_HEAD + len_us + LINK_LEN;
        if at.saturating_add(end as u64) > file_len {
            return Ok((records, at, prev, Some(at)));
        }
        let mut payload = vec![0u8; len_us];
        file.read_exact(&mut payload)?;
        let mut stored = [0u8; LINK_LEN];
        file.read_exact(&mut stored)?;
        let link = record_link(&prev, len, kind, &payload);
        if stored != link {
            if payload.iter().chain(stored.iter()).all(|byte| *byte == 0)
                && at + end as u64 == file_len
            {
                return Ok((records, at, prev, Some(at)));
            }
            return Err(ChainStoreError::Corrupt {
                offset: at,
                reason: "record link",
            });
        }
        let (height, digest, work) = index_of(kind, &payload)?;
        let record_end = at + end as u64;
        records.push(Record {
            kind,
            payload_at: at + RECORD_HEAD as u64,
            payload_len: len,
            end: record_end,
            height,
            digest,
            work,
            link,
        });
        prev = link;
        at = record_end;
    }
}

fn index_of(kind: u8, payload: &[u8]) -> Result<(u64, [u8; 32], U256), ChainStoreError> {
    match kind {
        KIND_BLOCK => {
            let (body, digest, work) = decode_block(payload)?;
            Ok((body.header().height, digest, work))
        }
        KIND_UNDO => {
            let (height, post, work) = decode_undo(payload)?;
            Ok((height, post, work))
        }
        _ => Err(ChainStoreError::Corrupt {
            offset: 0,
            reason: "record kind",
        }),
    }
}

fn read_upto(file: &mut File, buf: &mut [u8]) -> Result<usize, ChainStoreError> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(filled)
}

fn tail_is_zero(file: &mut File, at: u64, file_len: u64) -> Result<bool, ChainStoreError> {
    if at >= file_len {
        return Ok(true);
    }
    file.seek(SeekFrom::Start(at))?;
    let mut buf = [0u8; 4096];
    let mut left = file_len - at;
    while left > 0 {
        let take = left.min(buf.len() as u64) as usize;
        let n = read_upto(file, &mut buf[..take])?;
        if n == 0 || buf[..n].iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

fn decode_block(payload: &[u8]) -> Result<(BlockBody, [u8; 32], U256), ChainStoreError> {
    if payload.len() < 4 + DIGEST_LEN + 32 {
        return Err(ChainStoreError::Corrupt {
            offset: 0,
            reason: "block payload",
        });
    }
    let len = u32::from_le_bytes(payload[..4].try_into().expect("4 bytes")) as usize;
    let rest = &payload[4..];
    if rest.len() != len + DIGEST_LEN + 32 {
        return Err(ChainStoreError::Corrupt {
            offset: 0,
            reason: "block payload",
        });
    }
    let body = BlockBody::decode(&rest[..len]).map_err(|_| ChainStoreError::Corrupt {
        offset: 0,
        reason: "block body",
    })?;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&rest[len..len + 32]);
    let mut work = [0u8; 32];
    work.copy_from_slice(&rest[len + 32..]);
    Ok((body, digest, U256::from_be_bytes(work)))
}

fn decode_undo(payload: &[u8]) -> Result<(u64, [u8; 32], U256), ChainStoreError> {
    if payload.len() != 8 + 32 + 32 {
        return Err(ChainStoreError::Corrupt {
            offset: 0,
            reason: "undo payload",
        });
    }
    let height = u64::from_le_bytes(payload[..8].try_into().expect("8 bytes"));
    let mut post = [0u8; 32];
    post.copy_from_slice(&payload[8..40]);
    let mut work = [0u8; 32];
    work.copy_from_slice(&payload[40..]);
    Ok((height, post, U256::from_be_bytes(work)))
}

/// Decide how many records share the ledger tip.
///
/// The ledger wins. Records after that tip are an uncommitted suffix.
fn align<H: TreeHasher + Clone>(
    records: &[Record],
    ledger: &LedgerStore<H>,
    empty_digest: [u8; 32],
) -> Result<usize, ChainStoreError> {
    let next = ledger.state().next_height();
    if next == 0 {
        if records.is_empty() {
            return Ok(0);
        }
        if records.len() == 1 && record_parent_is_empty(&records[0], empty_digest)? {
            return Ok(0);
        }
        return Err(ChainStoreError::Mismatch("empty ledger"));
    }
    let tip_height = next - 1;
    let mut matched = None;
    let mut height: Option<u64> = None;
    for (index, record) in records.iter().enumerate() {
        match record.kind {
            KIND_BLOCK => {
                let expected = height.map(|h| h + 1).unwrap_or(0);
                if record.height != expected {
                    return Err(ChainStoreError::Corrupt {
                        offset: record.end,
                        reason: "block height",
                    });
                }
                height = Some(record.height);
                if record.height == tip_height && record.digest == ledger.state().state_digest() {
                    matched = Some(index + 1);
                }
            }
            KIND_UNDO => {
                if height != Some(record.height) {
                    return Err(ChainStoreError::Corrupt {
                        offset: record.end,
                        reason: "undo height",
                    });
                }
                height = record.height.checked_sub(1);
                if height == Some(tip_height) && record.digest == ledger.state().state_digest() {
                    matched = Some(index + 1);
                }
                if record.height == 0 {
                    height = None;
                    if next == 0 && record.digest == ledger.state().state_digest() {
                        matched = Some(index + 1);
                    }
                }
            }
            _ => {
                return Err(ChainStoreError::Corrupt {
                    offset: record.end,
                    reason: "record kind",
                })
            }
        }
    }
    matched.ok_or(ChainStoreError::Mismatch("tip digest"))
}

fn record_parent_is_empty(
    record: &Record,
    empty_digest: [u8; 32],
) -> Result<bool, ChainStoreError> {
    // A height-0 block's parent state is the empty ledger. Its own digest is
    // the state after genesis, so it must differ from `empty_digest`.
    Ok(record.kind == KIND_BLOCK && record.height == 0 && record.digest != empty_digest)
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), ChainStoreError> {
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), ChainStoreError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::ShieldedTx;
    use crate::header::tx_root_v2;
    use crate::shielded::ProvisionalDevnetTree;
    use scs_ledger::{AnchorRule, NoteCommitment, Nullifier, Spend};

    const GENESIS: u64 = 1_700_000_000;

    struct ZeroHash;

    impl HeaderHasher for ZeroHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            Ok([0u8; 32])
        }
    }

    struct FailHash;

    impl HeaderHasher for FailHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            Err("pow".to_string())
        }
    }

    struct Temp {
        path: PathBuf,
    }

    impl Temp {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("scs-chain-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&path).expect("mkdir");
            Self { path }
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn open_at(dir: &Path, pow: &mut ZeroHash) -> DevnetDisk<ProvisionalDevnetTree> {
        DevnetDisk::open(
            dir,
            ProvisionalDevnetTree,
            LedgerParams {
                tree_depth: 8,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 8,
                coinbase_maturity: 60,
            },
            ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
            BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            },
            pow,
        )
        .expect("open")
    }

    fn push(disk: &mut DevnetDisk<ProvisionalDevnetTree>, pow: &mut ZeroHash, shielded: bool) {
        let now = GENESIS + 30 * (disk.chain().expect("open").tip_height() + 1);
        let template = disk.chain().expect("open").template(now).expect("template");
        let coinbase = template.coinbase().clone();
        let mut header = *template.header();
        let txs = if shielded {
            let anchor = disk.ledger().expect("open").root();
            let tx = ShieldedTx::new(
                vec![Spend {
                    nullifier: Nullifier::from_bytes([9; 32]),
                    anchor,
                }],
                vec![NoteCommitment::from_bytes([8; 32])],
            )
            .expect("tx");
            vec![tx]
        } else {
            Vec::new()
        };
        let provisional = BlockBody::new(header, coinbase.clone(), txs.clone());
        header.tx_root = tx_root_v2(&provisional.tx_ids());
        let body = BlockBody::new(header, coinbase, txs);
        disk.connect_block(&body, pow, now).expect("connect");
    }

    #[derive(PartialEq, Eq, Debug)]
    struct Tip {
        id: [u8; 32],
        height: u64,
        work: U256,
        root: [u8; 32],
        digest: [u8; 32],
        nullifiers: Vec<scs_ledger::Nullifier>,
        anchors: Vec<scs_ledger::Root>,
    }

    fn tip(disk: &DevnetDisk<ProvisionalDevnetTree>) -> Tip {
        Tip {
            id: disk.chain().expect("open").tip_id(),
            height: disk.chain().expect("open").tip_height(),
            work: disk.cumulative_work().expect("open"),
            root: *disk.ledger().expect("open").root().as_bytes(),
            digest: disk.ledger().expect("open").state_digest(),
            nullifiers: disk.ledger().expect("open").spent_nullifiers(),
            anchors: disk.ledger().expect("open").anchor_roots(),
        }
    }

    #[test]
    fn a_hash_failure_writes_nothing_and_the_next_block_still_connects() {
        let dir = Temp::new("hash-fail");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        let before = disk.chain().expect("open").tip_id();
        let now = GENESIS + 30;
        let template = disk.chain().expect("open").template(now).expect("template");
        let body = BlockBody::new(*template.header(), template.coinbase().clone(), Vec::new());
        let err = disk
            .connect_block(&body, &mut FailHash, now)
            .expect_err("hash");
        assert!(matches!(err, ChainStoreError::Chain(ChainError::Hash(_))));
        assert_eq!(disk.chain().expect("open").tip_id(), before);
        assert_eq!(disk.ledger().expect("open").next_height(), 1);
        push(&mut disk, &mut pow, false);
        assert_ne!(disk.chain().expect("open").tip_id(), before);
    }

    #[test]
    fn an_io_error_after_rollback_poisons_the_store_until_reopen() {
        let dir = Temp::new("poison");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        push(&mut disk, &mut pow, false);
        let before = disk.chain().expect("open").tip_height();
        let stale = {
            let now = GENESIS + 90;
            let template = disk.chain().expect("open").template(now).expect("template");
            BlockBody::new(*template.header(), template.coinbase().clone(), Vec::new())
        };
        disk.testing_fail_next_append();
        let err = disk.disconnect(1).expect_err("undo write");
        assert!(matches!(err, ChainStoreError::Io(_)));
        assert!(matches!(disk.chain(), Err(ChainStoreError::Closed)));
        assert!(matches!(disk.ledger(), Err(ChainStoreError::Closed)));
        assert!(matches!(
            disk.cumulative_work(),
            Err(ChainStoreError::Closed)
        ));
        let again = disk.connect_block(&stale, &mut pow, GENESIS + 90);
        assert!(matches!(again, Err(ChainStoreError::Closed)));
        drop(disk);
        let disk = open_at(&dir.path, &mut pow);
        assert_eq!(disk.chain().expect("open").tip_height(), before - 1);
    }

    #[test]
    fn a_crash_between_the_journal_undo_and_the_chain_undo_reopens_at_the_journal() {
        let dir = Temp::new("undo-crash");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        push(&mut disk, &mut pow, false);
        push(&mut disk, &mut pow, false);
        let path = disk.chain_file();
        let before_file = std::fs::read(&path).expect("read chain");
        disk.disconnect(1).expect("disconnect");
        std::fs::write(&path, &before_file).expect("restore chain file");
        let journal_height = disk.chain().expect("open").tip_height();
        drop(disk);
        let mut disk = open_at(&dir.path, &mut pow);
        assert_eq!(disk.chain().expect("open").tip_height(), journal_height);
        push(&mut disk, &mut pow, false);
        let height = disk.chain().expect("open").tip_height();
        drop(disk);
        let disk = open_at(&dir.path, &mut pow);
        assert_eq!(disk.chain().expect("open").tip_height(), height);
    }

    #[test]
    fn restart_replays_blocks_including_a_shielded_transaction() {
        let dir = Temp::new("restart");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        push(&mut disk, &mut pow, false);
        push(&mut disk, &mut pow, true);
        push(&mut disk, &mut pow, false);
        disk.disconnect(1).expect("disconnect");
        let before = tip(&disk);
        assert!(before.height >= 1);
        assert_eq!(before.nullifiers.len(), 1);
        drop(disk);
        let disk = open_at(&dir.path, &mut pow);
        assert_eq!(tip(&disk), before);
    }

    #[test]
    fn a_torn_tail_and_an_uncommitted_block_reopen_at_the_previous_tip() {
        let dir = Temp::new("torn");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        push(&mut disk, &mut pow, true);
        let before = tip(&disk);
        let path = disk.chain_file();
        drop(disk);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let disk = open_at(&dir.path, &mut pow);
        assert_eq!(tip(&disk), before);

        let now = GENESIS + 30 * (disk.chain().expect("open").tip_height() + 1);
        let template = disk.chain().expect("open").template(now).unwrap();
        let mut header = *template.header();
        let coinbase = template.coinbase().clone();
        let provisional = BlockBody::new(header, coinbase.clone(), Vec::new());
        header.tx_root = tx_root_v2(&provisional.tx_ids());
        let body = BlockBody::new(header, coinbase, Vec::new());
        drop(disk);
        let mut disk = open_at(&dir.path, &mut pow);
        disk.testing_leave_block_uncommitted(&body, &mut pow, now)
            .unwrap();
        drop(disk);
        let disk = open_at(&dir.path, &mut pow);
        assert_eq!(tip(&disk), before);
        assert_eq!(disk.chain().expect("open").tip_height(), before.height);
        assert_eq!(disk.ledger().expect("open").state_digest(), before.digest);
    }

    #[test]
    fn a_damaged_record_link_is_refused_and_the_file_is_not_truncated() {
        let dir = Temp::new("corrupt");
        let mut pow = ZeroHash;
        let mut disk = open_at(&dir.path, &mut pow);
        push(&mut disk, &mut pow, false);
        let path = disk.chain_file();
        drop(disk);
        let mut bytes = std::fs::read(&path).unwrap();
        let len = bytes.len() as u64;
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();
        let err = DevnetDisk::open(
            &dir.path,
            ProvisionalDevnetTree,
            LedgerParams {
                tree_depth: 8,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 8,
                coinbase_maturity: 60,
            },
            ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
            BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            },
            &mut pow,
        );
        assert!(
            matches!(err, Err(ChainStoreError::Corrupt { .. })),
            "{err:?}"
        );
        assert_eq!(std::fs::metadata(&path).unwrap().len(), len);
    }

    #[test]
    fn a_huge_record_length_is_refused_before_allocation() {
        let dir = Temp::new("huge-len");
        let mut pow = ZeroHash;
        let disk = open_at(&dir.path, &mut pow);
        let path = disk.chain_file();
        drop(disk);
        let bytes = std::fs::read(&path).unwrap();
        let prev: [u8; 32] = bytes[bytes.len() - 32..].try_into().unwrap();
        let len = u32::MAX;
        let mut extra = Vec::with_capacity(RECORD_HEAD);
        extra.extend_from_slice(&len.to_le_bytes());
        extra.push(KIND_BLOCK);
        extra.extend_from_slice(&head_tag(&prev, len, KIND_BLOCK));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, &extra).unwrap();
        drop(file);
        let err = DevnetDisk::open(
            &dir.path,
            ProvisionalDevnetTree,
            LedgerParams {
                tree_depth: 8,
                anchors: AnchorRule { max_age: None },
                max_reorg_depth: 8,
                coinbase_maturity: 60,
            },
            ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
            BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            },
            &mut pow,
        );
        assert!(
            matches!(
                err,
                Err(ChainStoreError::Corrupt {
                    reason: "record length",
                    ..
                })
            ),
            "{err:?}"
        );
    }
}
