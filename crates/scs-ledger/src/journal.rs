//! A hash-chained, append-only journal file.
//!
//! # What it protects against
//!
//! - **Crashes.** Each record is written and flushed (`fsync`) before the
//!   caller is told it is stored. A crash part-way through an append leaves
//!   an incomplete final record, which [`Journal::open`] detects, reports
//!   and cuts off. Nothing that was acknowledged is lost.
//! - **Silent corruption.** Every record carries a SHA3-256 link over the
//!   previous link and its own bytes, and its header carries a short tag
//!   over its length. A flipped bit anywhere before the final record is a
//!   hard [`StoreError::Corrupt`] error naming the offset, never a silent
//!   repair: the journal is not truncated past a damaged record.
//! - **Mixing chains.** The file header binds the network, the tree hash
//!   and the ledger parameters. A journal from another network or another
//!   parameter set refuses to open.
//! - **Two writers.** The file is locked exclusively while open.
//!
//! # What it does not protect against
//!
//! Anyone who can write the data directory can rewrite the journal and
//! recompute every link. The links make tampering evident only against a
//! head value held somewhere else ([`Journal::head`]). Anchoring that value
//! (in block headers, or signed with the node's ML-DSA identity key) is an
//! open design decision.
//!
//! [`Journal::open`] reads the whole file into memory to verify it. Streaming
//! replay belongs with snapshots and compaction, which are not built.
//!
//! # Layout
//!
//! ```text
//! file   = header record*
//! header = "SCSLDGR\0" | u16 version=2 | u32 body_len | body | [32] header_link
//! record = u32 len | u8 kind | [8] head_tag | payload(len) | [32] link
//!
//! header_link = SHA3-ds("…/journal/header/v1", magic..body)
//! head_tag    = SHA3-ds("…/journal/head/v1", prev_link | len | kind)[..8]
//! link        = SHA3-ds("…/journal/record/v1", prev_link | len | kind | payload)
//! ```
//!
//! `SHA3-ds` is [`scs_crypto::domain_separated_sha3_256`]. The first
//! record's `prev_link` is `header_link`.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::StoreError;

const MAGIC: [u8; 8] = *b"SCSLDGR\0";
const VERSION: u16 = 2;
const HEADER_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/header/v1";
const HEAD_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/head/v1";
const RECORD_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/record/v1";

/// Largest record payload. A valid header claiming more is corruption.
pub const MAX_PAYLOAD: u32 = 64 * 1024 * 1024;
/// Largest header body.
const MAX_BODY: u32 = 64 * 1024;

const RECORD_HEAD_LEN: usize = 4 + 1 + 8;
const LINK_LEN: usize = 32;

/// One journal record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The caller's record type.
    pub kind: u8,
    /// The caller's bytes.
    pub payload: Vec<u8>,
}

/// How the end of the file looked when it was opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tail {
    /// The file ended on a record boundary.
    Clean,
    /// An incomplete final record (a crash during an append) was cut off.
    Torn {
        /// Offset of the cut.
        at: u64,
        /// Bytes removed.
        discarded: u64,
    },
}

/// An open journal. Holds an exclusive lock on the file.
#[derive(Debug)]
pub struct Journal {
    file: File,
    len: u64,
    head: [u8; 32],
    poisoned: bool,
}

impl Journal {
    /// Open the journal at `path`, creating it with header `body` if it does
    /// not exist, and return every record in order.
    ///
    /// # Errors
    ///
    /// [`StoreError::Locked`] if another process has it open,
    /// [`StoreError::HeaderMismatch`] if `body` differs from the file's,
    /// [`StoreError::Corrupt`] for damage before the final record, and
    /// [`StoreError::Io`] for filesystem errors.
    pub fn open(path: &Path, body: &[u8]) -> Result<(Self, Vec<Record>, Tail), StoreError> {
        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|&l| l <= MAX_BODY)
            .ok_or(StoreError::HeaderMismatch)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }

        let header = encode_header(body, body_len);
        let header_link = scs_crypto::domain_separated_sha3_256(HEADER_DOMAIN, &header);

        let file_len = file.metadata()?.len();
        if file_len == 0 {
            file.write_all(&header)?;
            file.write_all(&header_link)?;
            file.sync_all()?;
            sync_parent(path)?;
            let len = (header.len() + LINK_LEN) as u64;
            return Ok((
                Self {
                    file,
                    len,
                    head: header_link,
                    poisoned: false,
                },
                Vec::new(),
                Tail::Clean,
            ));
        }

        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;

        let hl = header.len() + LINK_LEN;
        if bytes.len() < hl || bytes[..8] != MAGIC {
            return Err(StoreError::Corrupt {
                offset: 0,
                reason: "file header",
            });
        }
        if bytes[..header.len()] != header[..] {
            return Err(StoreError::HeaderMismatch);
        }
        if bytes[header.len()..hl] != header_link {
            return Err(StoreError::Corrupt {
                offset: header.len() as u64,
                reason: "header link",
            });
        }

        let (records, end, head, tail) = scan(&bytes, hl, header_link)?;
        if let Tail::Torn { at, .. } = tail {
            file.set_len(at)?;
            file.sync_all()?;
        }
        debug_assert_eq!(end as u64, tail_len(tail, bytes.len() as u64));
        Ok((
            Self {
                file,
                len: end as u64,
                head,
                poisoned: false,
            },
            records,
            tail,
        ))
    }

    /// Append one record and flush it to disk. When this returns `Ok`, the
    /// record survives a crash.
    ///
    /// # Errors
    ///
    /// [`StoreError::Io`] if the write or flush fails; the partial record is
    /// cut off again. If even that fails the journal is poisoned and every
    /// later call returns [`StoreError::Poisoned`]; reopening repairs it.
    pub fn append(&mut self, kind: u8, payload: &[u8]) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        let len = u32::try_from(payload.len())
            .ok()
            .filter(|&l| l <= MAX_PAYLOAD)
            .ok_or(StoreError::RecordTooLarge)?;
        let (bytes, link) = encode_record(&self.head, kind, len, payload);

        let result = self
            .file
            .seek(SeekFrom::Start(self.len))
            .and_then(|_| self.file.write_all(&bytes))
            .and_then(|()| self.file.sync_data());
        if let Err(e) = result {
            let rollback = self
                .file
                .set_len(self.len)
                .and_then(|()| self.file.sync_data());
            if rollback.is_err() {
                self.poisoned = true;
            }
            return Err(e.into());
        }
        self.len += bytes.len() as u64;
        self.head = link;
        Ok(())
    }

    /// The link of the last record (or of the header, if there is none).
    /// It commits to the whole file.
    #[must_use]
    pub fn head(&self) -> [u8; 32] {
        self.head
    }

    /// The file's length in bytes.
    #[must_use]
    pub fn byte_len(&self) -> u64 {
        self.len
    }
}

fn tail_len(tail: Tail, file_len: u64) -> u64 {
    match tail {
        Tail::Clean => file_len,
        Tail::Torn { at, .. } => at,
    }
}

fn encode_header(body: &[u8], body_len: u32) -> Vec<u8> {
    let mut h = Vec::with_capacity(8 + 2 + 4 + body.len());
    h.extend_from_slice(&MAGIC);
    h.extend_from_slice(&VERSION.to_le_bytes());
    h.extend_from_slice(&body_len.to_le_bytes());
    h.extend_from_slice(body);
    h
}

fn head_tag(prev: &[u8; 32], len: u32, kind: u8) -> [u8; 8] {
    let mut m = [0u8; 32 + 4 + 1];
    m[..32].copy_from_slice(prev);
    m[32..36].copy_from_slice(&len.to_le_bytes());
    m[36] = kind;
    let d = scs_crypto::domain_separated_sha3_256(HEAD_DOMAIN, &m);
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&d[..8]);
    tag
}

fn link(prev: &[u8; 32], len: u32, kind: u8, payload: &[u8]) -> [u8; 32] {
    let mut m = Vec::with_capacity(32 + 4 + 1 + payload.len());
    m.extend_from_slice(prev);
    m.extend_from_slice(&len.to_le_bytes());
    m.push(kind);
    m.extend_from_slice(payload);
    scs_crypto::domain_separated_sha3_256(RECORD_DOMAIN, &m)
}

fn encode_record(prev: &[u8; 32], kind: u8, len: u32, payload: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let l = link(prev, len, kind, payload);
    let mut out = Vec::with_capacity(RECORD_HEAD_LEN + payload.len() + LINK_LEN);
    out.extend_from_slice(&len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&head_tag(prev, len, kind));
    out.extend_from_slice(payload);
    out.extend_from_slice(&l);
    (out, l)
}

type Scan = (Vec<Record>, usize, [u8; 32], Tail);

/// Walk the records from `start`. Anything wrong with the final record is a
/// torn tail; anything wrong earlier is corruption.
fn scan(bytes: &[u8], start: usize, mut prev: [u8; 32]) -> Result<Scan, StoreError> {
    let mut records = Vec::new();
    let mut at = start;
    let torn = |at: usize| Tail::Torn {
        at: at as u64,
        discarded: (bytes.len() - at) as u64,
    };
    loop {
        let rest = &bytes[at..];
        if rest.is_empty() {
            return Ok((records, at, prev, Tail::Clean));
        }
        if rest.len() < RECORD_HEAD_LEN {
            return Ok((records, at, prev, torn(at)));
        }
        let len = u32::from_le_bytes(rest[..4].try_into().expect("4 bytes"));
        let kind = rest[4];
        if rest[5..13] != head_tag(&prev, len, kind) {
            // A crash can leave a zero-filled tail. Anything else is damage.
            if rest.iter().all(|&b| b == 0) {
                return Ok((records, at, prev, torn(at)));
            }
            return Err(StoreError::Corrupt {
                offset: at as u64,
                reason: "record header",
            });
        }
        if len > MAX_PAYLOAD {
            return Err(StoreError::Corrupt {
                offset: at as u64,
                reason: "record length",
            });
        }
        let end = RECORD_HEAD_LEN + len as usize + LINK_LEN;
        if rest.len() < end {
            return Ok((records, at, prev, torn(at)));
        }
        let payload = &rest[RECORD_HEAD_LEN..RECORD_HEAD_LEN + len as usize];
        let l = link(&prev, len, kind, payload);
        if rest[end - LINK_LEN..end] != l {
            if rest.len() == end {
                return Ok((records, at, prev, torn(at)));
            }
            return Err(StoreError::Corrupt {
                offset: at as u64,
                reason: "record link",
            });
        }
        records.push(Record {
            kind,
            payload: payload.to_vec(),
        });
        prev = l;
        at += end;
    }
}

#[cfg(unix)]
fn sync_parent(path: &Path) -> Result<(), StoreError> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) -> Result<(), StoreError> {
    Ok(())
}
