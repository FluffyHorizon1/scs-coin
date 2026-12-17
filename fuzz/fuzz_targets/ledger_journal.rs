//! Ledger journal and block-delta decoders on arbitrary file contents.
//!
//! Untrusted input: the journal is read back from disk after a crash, a
//! torn write or tampering, and every record payload is decoded as a block
//! delta or an undo record on replay. Two modes, picked by the first byte:
//! - raw: the input is the whole journal file. `Journal::open` and
//!   `LedgerStore::open` must return `Ok` or `Err`, never panic or
//!   allocate without bound (this covers the version-1 path too).
//! - records: a genuine version-2 header is written, then fuzz-chosen
//!   `(kind, payload)` records are appended through `Journal::append`, so
//!   every hash link is valid and the payloads reach the delta decoder. The
//!   file is then optionally cut or bit-flipped. Without damage, reopening
//!   must return exactly the appended records with a clean tail.
//! - genuine rollback (first byte has bit 2 set): a real ledger is built
//!   through `LedgerStore::commit_block` and rolled back through the public
//!   `rollback_together_with_store`, so depth-2 and deeper reorgs write the
//!   `KIND_UNDO_BATCH` (kind 3) record with its genuine digests. The file
//!   is then left alone, cut, bit-flipped or given trailing bytes. Undamaged
//!   reopen must reproduce the same state, and damaged reopen must either
//!   fail or land on a whole checkpoint, never on a half-applied reorg.
//!
//! One file in the temp directory is reused for every input, so a long run
//! does not fill /tmp.
#![no_main]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use scs_ledger::journal::{Journal, Tail};
use scs_ledger::{
    rollback_together_with_store, AnchorRule, BlockDelta, ChainRollback, LedgerParams, LedgerStore,
    ReorgProof,
};
use scs_node::ProvisionalDevnetTree;

fn params() -> LedgerParams {
    LedgerParams {
        tree_depth: 32,
        anchors: AnchorRule { max_age: None },
        max_reorg_depth: 8,
        coinbase_maturity: 60,
    }
}

/// A header chain stand-in for the genuine rollback mode: a height that
/// consumes the `ReorgProof` it is handed.
#[derive(Clone)]
struct Tip {
    limit: u64,
    height: u64,
}

impl ChainRollback for Tip {
    type Error = &'static str;

    fn reorg_depth(&self) -> u64 {
        self.limit
    }

    fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), Self::Error> {
        let _consumed = proof;
        self.height = self.height.checked_sub(depth).ok_or("past genesis")?;
        Ok(())
    }
}

fn small_params() -> LedgerParams {
    LedgerParams {
        tree_depth: 8,
        anchors: AnchorRule { max_age: None },
        max_reorg_depth: 4,
        coinbase_maturity: 2,
    }
}

fn empty_block(height: u64) -> BlockDelta {
    BlockDelta {
        height,
        spends: vec![],
        commitments: vec![],
        coinbase: vec![],
    }
}

/// Input: [blocks][damage][depths...]. Builds 2..=7 empty blocks, then up
/// to three rollbacks of depth 0..=4 (some refused: the state must not move),
/// then damages the file and reopens it.
fn genuine(data: &[u8], path: &PathBuf) {
    let [blocks, damage, rest @ ..] = data else {
        return;
    };
    let blocks = 2 + u64::from(blocks % 6);
    let _ = fs::remove_file(path);
    let mut checkpoints = Vec::new();
    let (final_digest, final_undos);
    {
        let (mut store, _) =
            LedgerStore::open(path, ProvisionalDevnetTree, small_params()).expect("create");
        checkpoints.push(store.state().state_digest());
        for h in 0..blocks {
            checkpoints.push(store.commit_block(empty_block(h)).expect("block"));
        }
        let mut tip = Tip {
            limit: store.state().max_reorg_depth(),
            height: store.state().next_height(),
        };
        let mut undone = 0u64;
        for d in rest.iter().take(3) {
            let depth = u64::from(d % 5);
            let before = store.state().state_digest();
            let len = fs::metadata(path).expect("stat").len();
            match rollback_together_with_store(&mut tip, &mut store, depth) {
                Ok(()) => {
                    undone += depth;
                    checkpoints.push(store.state().state_digest());
                }
                Err(_) => {
                    assert_eq!(
                        store.state().state_digest(),
                        before,
                        "refused rollback moved"
                    );
                    assert_eq!(fs::metadata(path).expect("stat").len(), len, "journal grew");
                }
            }
            assert_eq!(
                tip.height,
                store.state().next_height(),
                "chain and ledger split"
            );
        }
        final_digest = store.state().state_digest();
        final_undos = undone;
    }

    let len = fs::metadata(path).expect("stat").len();
    match damage % 4 {
        0 => {
            let (store, report) =
                LedgerStore::open(path, ProvisionalDevnetTree, small_params()).expect("reopen");
            assert_eq!(report.tail, Tail::Clean);
            assert_eq!(report.undos, final_undos);
            assert_eq!(store.state().state_digest(), final_digest);
            return;
        }
        1 => {
            let cut = u64::from(damage >> 2).min(len);
            let file = fs::OpenOptions::new().write(true).open(path).expect("open");
            file.set_len(len - cut).expect("truncate");
        }
        2 => {
            let mut bytes = fs::read(path).expect("read");
            let at = (usize::from(*damage) * 131 + rest.len()) % bytes.len();
            bytes[at] ^= 1 << (damage % 8);
            fs::write(path, &bytes).expect("write");
        }
        _ => {
            let mut bytes = fs::read(path).expect("read");
            bytes.extend_from_slice(rest);
            fs::write(path, &bytes).expect("write");
        }
    }
    if let Ok((store, _)) = LedgerStore::open(path, ProvisionalDevnetTree, small_params()) {
        assert!(
            checkpoints.contains(&store.state().state_digest()),
            "damaged journal opened to a state that is not a whole checkpoint"
        );
    }
}

struct Fixed {
    path: PathBuf,
    /// The version-2 header and its link, as `LedgerStore` writes them.
    header: Vec<u8>,
    /// The header body `Journal::open` must be given.
    body: Vec<u8>,
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let path =
            std::env::temp_dir().join(format!("scs-fuzz-journal-{}.bin", std::process::id()));
        let _ = fs::remove_file(&path);
        {
            let _store = LedgerStore::open(&path, ProvisionalDevnetTree, params()).expect("create");
        }
        let header = fs::read(&path).expect("read header");
        let body_len = u32::from_le_bytes(header[10..14].try_into().unwrap()) as usize;
        let body = header[14..14 + body_len].to_vec();
        Fixed { path, header, body }
    })
}

fn cleanup_side_files(path: &PathBuf) {
    for suffix in [".v1.bak", ".v1.bak.tmp", ".v2.tmp"] {
        let mut p = path.clone().into_os_string();
        p.push(suffix);
        let _ = fs::remove_file(PathBuf::from(p));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let f = fixed();
    cleanup_side_files(&f.path);

    if mode & 4 != 0 {
        genuine(rest, &f.path);
        cleanup_side_files(&f.path);
        return;
    }

    if mode & 1 == 0 {
        // Raw file contents. An empty file would be created afresh: skip it.
        if rest.is_empty() {
            return;
        }
        fs::write(&f.path, rest).expect("write");
        let _ = Journal::open(&f.path, &f.body);
        fs::write(&f.path, rest).expect("write");
        let _ = LedgerStore::open(&f.path, ProvisionalDevnetTree, params());
        return;
    }

    // Records: [damage][count] then per record [kind][len][payload...]
    if rest.len() < 2 {
        return;
    }
    let damage = rest[0];
    let count = usize::from(rest[1] % 8);
    let mut input = &rest[2..];
    fs::write(&f.path, &f.header).expect("write header");
    let mut appended = Vec::new();
    {
        let (mut journal, records, tail, legacy) =
            Journal::open(&f.path, &f.body).expect("genuine header opens");
        assert!(records.is_empty());
        assert_eq!(tail, Tail::Clean);
        assert!(legacy.is_none());
        for _ in 0..count {
            if input.len() < 2 {
                break;
            }
            let kind = input[0] % 4;
            let len = usize::from(input[1]).min(input.len() - 2);
            let payload = &input[2..2 + len];
            input = &input[2 + len..];
            journal.append(kind, payload).expect("append");
            appended.push((kind, payload.to_vec()));
        }
    }

    let len = fs::metadata(&f.path).expect("stat").len();
    match damage % 4 {
        0 => {
            // No damage: the journal hands back exactly what was appended.
            let (_j, records, tail, _) = Journal::open(&f.path, &f.body).expect("reopen");
            assert_eq!(tail, Tail::Clean);
            let got: Vec<(u8, Vec<u8>)> =
                records.into_iter().map(|r| (r.kind, r.payload)).collect();
            assert_eq!(got, appended, "journal records changed across a reopen");
        }
        1 => {
            // Torn tail: cut off up to 255 bytes.
            let cut = u64::from(damage >> 2).min(len);
            let file = fs::OpenOptions::new()
                .write(true)
                .open(&f.path)
                .expect("open");
            file.set_len(len - cut).expect("truncate");
        }
        2 => {
            // A flipped bit at a fuzz-chosen offset.
            let mut bytes = fs::read(&f.path).expect("read");
            if !bytes.is_empty() {
                let at = (usize::from(damage) * 131 + input.len()) % bytes.len();
                bytes[at] ^= 1 << (damage % 8);
                fs::write(&f.path, &bytes).expect("write");
            }
        }
        _ => {
            // Trailing garbage after the last record.
            let mut bytes = fs::read(&f.path).expect("read");
            bytes.extend_from_slice(input);
            fs::write(&f.path, &bytes).expect("write");
        }
    }
    // Replay through the ledger: the payloads are decoded as block deltas
    // and undo records here.
    let _ = LedgerStore::open(&f.path, ProvisionalDevnetTree, params());
});
