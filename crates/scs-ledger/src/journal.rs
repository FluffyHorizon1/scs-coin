//! A hash-chained, append-only journal file.
//!
//! # What it protects against
//!
//! - **Crashes.** Each record is written and flushed (`fsync`) before the
//!   caller is told it is stored. A crash part-way through an append leaves
//!   an incomplete final record, which [`Journal::open`] detects, reports
//!   and cuts off. A full-length record that fails its link is corruption
//!   and is not cut off. Nothing that was acknowledged is lost.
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
//! header_link = SHA3-ds("…/journal/header/v2", magic..body)
//! A version-1 file uses the v1 header domain. On open it is copied to
//! `<name>.v1.bak`, and a version-2 file is fsynced beside it and renamed
//! over the original. A failure before that rename leaves version 1 in place.
//! head_tag    = SHA3-ds("…/journal/head/v1", prev_link | len | kind)[..8]
//! link        = SHA3-ds("…/journal/record/v1", prev_link | len | kind | payload)
//! ```
//!
//! `SHA3-ds` is [`scs_crypto::domain_separated_sha3_256`]. The first
//! record's `prev_link` is `header_link`.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[cfg(test)]
thread_local! {
    pub(crate) static INTERRUPT_MIGRATION_BEFORE_RENAME: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

use crate::StoreError;

const MAGIC: [u8; 8] = *b"SCSLDGR\0";
const VERSION: u16 = 2;
const HEADER_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/header/v2";
const HEADER_DOMAIN_V1: &[u8] = b"scs-coin/testnet/ledger/journal/header/v1";
const VERSION_V1: u16 = 1;
const HEAD_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/head/v1";
const RECORD_DOMAIN: &[u8] = b"scs-coin/testnet/ledger/journal/record/v1";

/// Largest record payload. A valid header claiming more is corruption.
pub const MAX_PAYLOAD: u32 = 64 * 1024 * 1024;
/// Largest header body.
const MAX_BODY: u32 = 64 * 1024;

const RECORD_HEAD_LEN: usize = 4 + 1 + 8;
const LINK_LEN: usize = 32;

/// An opened journal: the handle, its records, how the file ended, and the
/// version-1 header body when that file still has to be rewritten.
type Opened = (Journal, Vec<Record>, Tail, Option<Vec<u8>>);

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
    path: PathBuf,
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
    pub fn open(path: &Path, body: &[u8]) -> Result<Opened, StoreError> {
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
                    path: path.to_path_buf(),
                    len,
                    head: header_link,
                    poisoned: false,
                },
                Vec::new(),
                Tail::Clean,
                None,
            ));
        }

        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(0))?;
        file.read_to_end(&mut bytes)?;

        let hl = header.len() + LINK_LEN;
        if bytes.len() < 8 + 2 + 4 || bytes[..8] != MAGIC {
            return Err(StoreError::Corrupt {
                offset: 0,
                reason: "file header",
            });
        }
        let mut version_bytes = [0u8; 2];
        version_bytes.copy_from_slice(&bytes[8..10]);
        if u16::from_le_bytes(version_bytes) == VERSION_V1 {
            return open_v1(path, file, &bytes);
        }
        if bytes.len() < hl {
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
                path: path.to_path_buf(),
                len: end as u64,
                head,
                poisoned: false,
            },
            records,
            tail,
            None,
        ))
    }

    /// Replace this version-1 file with a version-2 journal of `records`.
    ///
    /// `body` is the version-2 header body. Each record is `(kind, payload)`.
    ///
    /// The version-2 image is written to a temporary file in the same
    /// directory and fsynced. The version-1 bytes are copied to
    /// `<name>.v1.bak` and fsynced. The temporary file is then renamed over
    /// the original, and the directory is fsynced. A failure before that
    /// rename leaves the version-1 file unchanged.
    pub fn rewrite_v2(&mut self, body: &[u8], records: &[(u8, Vec<u8>)]) -> Result<(), StoreError> {
        let (image, head) = encode_v2_image(body, records)?;
        let tmp = side_path(&self.path, ".v2.tmp")?;
        let bak_tmp = side_path(&self.path, ".v1.bak.tmp")?;
        let bak = side_path(&self.path, ".v1.bak")?;
        write_synced(&tmp, &image)?;

        self.file.seek(SeekFrom::Start(0))?;
        let mut v1 = Vec::new();
        self.file.read_to_end(&mut v1)?;
        write_synced(&bak_tmp, &v1)?;
        std::fs::rename(&bak_tmp, &bak)?;
        sync_parent(&self.path)?;

        #[cfg(test)]
        if INTERRUPT_MIGRATION_BEFORE_RENAME.with(std::cell::Cell::get) {
            return Err(StoreError::Io(std::io::ErrorKind::Interrupted));
        }

        let new_file = open_locked(&tmp)?;
        std::fs::rename(&tmp, &self.path)?;
        sync_parent(&self.path)?;
        self.file = new_file;
        self.len = image.len() as u64;
        self.head = head;
        self.poisoned = false;
        Ok(())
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

    /// Cut the file back to a length and link this process recorded earlier.
    ///
    /// Used when a multi-block undo cannot finish, so the journal does not
    /// keep records the memory state no longer matches.
    pub(crate) fn rewind(&mut self, len: u64, head: [u8; 32]) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        let result = self.file.set_len(len).and_then(|()| self.file.sync_data());
        if let Err(err) = result {
            self.poisoned = true;
            return Err(err.into());
        }
        self.len = len;
        self.head = head;
        Ok(())
    }
}

fn tail_len(tail: Tail, file_len: u64) -> u64 {
    match tail {
        Tail::Clean => file_len,
        Tail::Torn { at, .. } => at,
    }
}

fn open_v1(path: &Path, file: File, bytes: &[u8]) -> Result<Opened, StoreError> {
    let body_len = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let header_len = 8 + 2 + 4 + body_len;
    let link_at = header_len + LINK_LEN;
    if bytes.len() < link_at {
        return Err(StoreError::Corrupt {
            offset: 0,
            reason: "file header",
        });
    }
    let header = &bytes[..header_len];
    let mut link = [0u8; LINK_LEN];
    link.copy_from_slice(&bytes[header_len..link_at]);
    let expect = scs_crypto::domain_separated_sha3_256(HEADER_DOMAIN_V1, header);
    if link != expect {
        return Err(StoreError::Corrupt {
            offset: header_len as u64,
            reason: "header link",
        });
    }
    let (records, end, head, tail) = scan(bytes, link_at, link)?;
    let file = match tail {
        Tail::Torn { at, .. } => {
            file.set_len(at)?;
            file.sync_all()?;
            file
        }
        Tail::Clean => file,
    };
    Ok((
        Journal {
            file,
            path: path.to_path_buf(),
            len: end as u64,
            head,
            poisoned: false,
        },
        records,
        tail,
        Some(bytes[14..header_len].to_vec()),
    ))
}

/// A version-1 journal file, for the migration test.
#[cfg(test)]
pub(crate) fn encode_v1_file(body: &[u8], records: &[(u8, &[u8])]) -> Vec<u8> {
    let body_len = u32::try_from(body.len()).expect("header body fits");
    let mut header = Vec::new();
    header.extend_from_slice(&MAGIC);
    header.extend_from_slice(&VERSION_V1.to_le_bytes());
    header.extend_from_slice(&body_len.to_le_bytes());
    header.extend_from_slice(body);
    let mut prev = scs_crypto::domain_separated_sha3_256(HEADER_DOMAIN_V1, &header);
    let mut out = header;
    out.extend_from_slice(&prev);
    for (kind, payload) in records {
        let len = u32::try_from(payload.len()).expect("record fits");
        let (rec, next) = encode_record(&prev, *kind, len, payload);
        out.extend_from_slice(&rec);
        prev = next;
    }
    out
}

fn encode_v2_image(
    body: &[u8],
    records: &[(u8, Vec<u8>)],
) -> Result<(Vec<u8>, [u8; 32]), StoreError> {
    let body_len = u32::try_from(body.len())
        .ok()
        .filter(|&l| l <= MAX_BODY)
        .ok_or(StoreError::HeaderMismatch)?;
    let header = encode_header(body, body_len);
    let mut prev = scs_crypto::domain_separated_sha3_256(HEADER_DOMAIN, &header);
    let mut out = header;
    out.extend_from_slice(&prev);
    for (kind, payload) in records {
        let len = u32::try_from(payload.len())
            .ok()
            .filter(|&l| l <= MAX_PAYLOAD)
            .ok_or(StoreError::RecordTooLarge)?;
        let (rec, next) = encode_record(&prev, *kind, len, payload);
        out.extend_from_slice(&rec);
        prev = next;
    }
    Ok((out, prev))
}

fn side_path(path: &Path, suffix: &str) -> Result<PathBuf, StoreError> {
    let name = path
        .file_name()
        .ok_or(StoreError::Io(std::io::ErrorKind::InvalidInput))?;
    let mut owned = name.to_os_string();
    owned.push(suffix);
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    Ok(dir.join(owned))
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_locked(path: &Path) -> Result<File, StoreError> {
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(StoreError::Locked),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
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

/// Walk the records from `start`. A short or zero-filled final record is a
/// torn tail. A full-length record that fails its link is corruption, as is
/// damage before the final record.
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
            // A short final record is a crash. A full-length record whose
            // link fails is an acknowledged block with a flipped bit, unless
            // the bytes after a valid header are all zero (a zero-filled tail).
            let body = &rest[RECORD_HEAD_LEN..end];
            if rest.len() == end && body.iter().all(|&b| b == 0) {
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
