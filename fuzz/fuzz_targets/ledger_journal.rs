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
//!
//! One file in the temp directory is reused for every input, so a long run
//! does not fill /tmp.
#![no_main]

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use scs_ledger::journal::{Journal, Tail};
use scs_ledger::{AnchorRule, LedgerParams, LedgerStore};
use scs_node::ProvisionalDevnetTree;

fn params() -> LedgerParams {
    LedgerParams {
        tree_depth: 32,
        anchors: AnchorRule { max_age: None },
        max_reorg_depth: 8,
        coinbase_maturity: 60,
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
