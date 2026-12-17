//! The journal-backed store: durability, crash recovery, corruption, locking.

mod common;

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use common::{delta, nf, params, OtherHash, TempDir, TestHash};
use scs_ledger::journal::Tail;
use scs_ledger::{
    rollback_together_with_store, ChainRollback, JointRollback, LedgerError, LedgerParams,
    LedgerStore, ReorgProof, StoreError,
};

fn open(path: &Path) -> (LedgerStore<TestHash>, scs_ledger::OpenReport) {
    LedgerStore::open(path, TestHash, params(None, 8)).expect("open")
}

/// Genesis plus `n` blocks, each spending two fresh nullifiers.
fn build(store: &mut LedgerStore<TestHash>, n: u64) -> Vec<[u8; 32]> {
    let mut digests = vec![store
        .commit_block(delta(0, &[], &[0, 1, 2], &[]))
        .expect("genesis")];
    let a0 = store.state().root();
    for h in 1..=n {
        digests.push(
            store
                .commit_block(delta(h, &[2 * h, 2 * h + 1], &[100 + h], &[a0]))
                .expect("block"),
        );
    }
    digests
}

fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).expect("meta").len()
}

#[derive(Clone)]
struct Tip {
    limit: u64,
    height: u64,
    fail: bool,
}

impl ChainRollback for Tip {
    type Error = &'static str;

    fn reorg_depth(&self) -> u64 {
        self.limit
    }

    fn rollback(&mut self, depth: u64, proof: ReorgProof) -> Result<(), Self::Error> {
        let _consumed = proof;
        if self.fail {
            return Err("chain refused");
        }
        self.height -= depth;
        Ok(())
    }
}

#[test]
fn coupled_store_rollback_moves_the_journal_with_the_chain() {
    let dir = TempDir::new("coupled");
    let path = dir.file("ledger.journal");
    let digest = {
        let (mut store, _) = open(&path);
        build(&mut store, 4);
        let before_len = file_len(&path);
        let before_height = store.state().next_height();
        assert_eq!(before_height, 5);

        let mut split = Tip {
            limit: 2,
            height: before_height,
            fail: false,
        };
        assert_eq!(
            rollback_together_with_store(&mut split, &mut store, 1).unwrap_err(),
            JointRollback::SplitLimit {
                chain: 2,
                ledger: 8
            }
        );
        assert_eq!(store.state().next_height(), before_height);
        assert_eq!(file_len(&path), before_len);
        assert_eq!(split.height, before_height);

        let mut refused = Tip {
            limit: 8,
            height: before_height,
            fail: true,
        };
        assert_eq!(
            rollback_together_with_store(&mut refused, &mut store, 2).unwrap_err(),
            JointRollback::Chain("chain refused")
        );
        assert_eq!(store.state().next_height(), before_height);
        assert_eq!(file_len(&path), before_len);
        assert_eq!(refused.height, before_height);

        let mut chain = Tip {
            limit: 8,
            height: before_height,
            fail: false,
        };
        rollback_together_with_store(&mut chain, &mut store, 2).expect("coupled");
        assert_eq!(chain.height, before_height - 2);
        assert_eq!(store.state().next_height(), before_height - 2);
        let digest = store.state().state_digest();
        drop(store);
        digest
    };
    let (store, report) = open(&path);
    assert_eq!(report.undos, 2);
    assert_eq!(store.state().next_height(), 3);
    assert_eq!(store.state().state_digest(), digest);
}

#[test]
fn a_three_block_reorg_is_one_journal_record_and_a_torn_tail_drops_it() {
    let dir = TempDir::new("batch");
    let path = dir.file("ledger.journal");
    let (pre_height, pre_digest, before, after, bytes) = {
        let (mut store, _) = open(&path);
        build(&mut store, 4);
        let pre_height = store.state().next_height();
        let pre_digest = store.state().state_digest();
        let before = file_len(&path);
        let mut chain = Tip {
            limit: 8,
            height: pre_height,
            fail: false,
        };
        rollback_together_with_store(&mut chain, &mut store, 3).expect("batch");
        assert_eq!(store.state().next_height(), pre_height - 3);
        let after = file_len(&path);
        // One undo record is 85 bytes. Three of them are 255. One batch of
        // three steps is 169: the journal head, the u32 count, three
        // height/digest pairs, and the record link.
        assert_eq!(after - before, 169, "one batch record, not three undos");
        let digest = store.state().state_digest();
        drop(store);
        let (store, report) = open(&path);
        assert_eq!(report.tail, Tail::Clean);
        assert_eq!(report.undos, 3);
        assert_eq!(store.state().next_height(), pre_height - 3);
        assert_eq!(store.state().state_digest(), digest);
        let bytes = std::fs::read(&path).expect("read");
        (pre_height, pre_digest, before, after, bytes)
    };

    let start = usize::try_from(before).unwrap();
    let end = usize::try_from(after).unwrap();
    for cut in start..end {
        let cut_path = dir.file(&format!("cut-{cut}"));
        std::fs::write(&cut_path, &bytes[..cut]).expect("cut");
        let (store, report) = open(&cut_path);
        assert_eq!(
            store.state().next_height(),
            pre_height,
            "cut {cut} applied part of the batch"
        );
        assert_eq!(store.state().state_digest(), pre_digest);
        if cut == start {
            assert_eq!(report.tail, Tail::Clean);
            assert_eq!(report.undos, 0);
        } else {
            assert!(
                matches!(report.tail, Tail::Torn { .. }),
                "{:?}",
                report.tail
            );
            assert_eq!(report.undos, 0);
        }
    }
}

#[test]
fn reopen_replays_to_the_same_state() {
    let dir = TempDir::new("reopen");
    let path = dir.file("ledger.journal");
    let (digest, head) = {
        let (mut s, report) = open(&path);
        assert_eq!(report.blocks, 0);
        build(&mut s, 20);
        (s.state().state_digest(), s.journal_head())
    };
    let (s, report) = open(&path);
    assert_eq!(report.blocks, 21);
    assert_eq!(report.undos, 0);
    assert_eq!(report.tail, Tail::Clean);
    assert_eq!(s.state().state_digest(), digest);
    assert_eq!(s.journal_head(), head);
    assert!(s.state().is_spent(&nf(40)));
}

#[test]
fn rejected_block_is_not_written() {
    let dir = TempDir::new("reject");
    let path = dir.file("ledger.journal");
    let (mut s, _) = open(&path);
    build(&mut s, 2);
    let len = file_len(&path);
    let head = s.journal_head();
    let a0 = s.state().root();
    let err = s.commit_block(delta(3, &[2], &[], &[a0])).unwrap_err();
    assert_eq!(
        err,
        StoreError::Ledger(LedgerError::NullifierAlreadySpent(nf(2)))
    );
    assert_eq!(file_len(&path), len);
    assert_eq!(s.journal_head(), head);
}

#[test]
fn torn_final_record_is_cut_off_and_reported() {
    let dir = TempDir::new("torn");
    let path = dir.file("ledger.journal");
    let digests = {
        let (mut s, _) = open(&path);
        build(&mut s, 4)
    };
    let full = file_len(&path);
    // Simulate a crash part-way through the last append, at every cut.
    let original = std::fs::read(&path).expect("read");
    // Cut the file at every byte inside the last record, from the end back
    // to the record's start, where the tail becomes clean.
    let mut torn_cuts = 0;
    for cut in (1..full).rev() {
        std::fs::write(&path, &original[..cut as usize]).expect("write");
        let (s, report) = open(&path);
        let Tail::Torn { at, discarded } = report.tail else {
            assert_eq!(report.blocks, 4, "clean cut is the record boundary");
            break;
        };
        torn_cuts += 1;
        assert_eq!(at + discarded, cut);
        assert_eq!(report.blocks, 4, "cut {cut}");
        assert_eq!(s.state().state_digest(), digests[3], "cut {cut}");
        drop(s);
        // The cut was made durable.
        assert_eq!(file_len(&path), at);
    }
    assert!(torn_cuts > 100);

    // A zero-filled tail (another common crash shape) is also torn.
    let mut zeroed = original.clone();
    zeroed.extend_from_slice(&[0u8; 300]);
    std::fs::write(&path, &zeroed).expect("write");
    let (s, report) = open(&path);
    assert_eq!(
        report.tail,
        Tail::Torn {
            at: full,
            discarded: 300
        }
    );
    assert_eq!(s.state().state_digest(), digests[4]);
}

#[test]
fn damage_before_the_final_record_is_a_hard_error() {
    let dir = TempDir::new("corrupt");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 6);
    }
    let original = std::fs::read(&path).expect("read");
    let len = original.len();
    // Flip one byte at a time across the middle of the file.
    let mut hard = 0;
    for at in (64..len - 400).step_by(37) {
        let mut b = original.clone();
        b[at] ^= 0x20;
        std::fs::write(&path, &b).expect("write");
        match LedgerStore::open(&path, TestHash, params(None, 8)) {
            Err(StoreError::Corrupt { .. }) | Err(StoreError::HeaderMismatch) => hard += 1,
            Err(other) => panic!("byte {at}: unexpected {other:?}"),
            Ok((s, report)) => panic!(
                "byte {at}: opened with {} blocks, tail {:?}",
                report.blocks,
                s.state().next_height()
            ),
        }
        // The damaged file was not "repaired" by truncation.
        assert_eq!(std::fs::read(&path).expect("read").len(), len);
    }
    assert!(hard > 10);
}

#[test]
fn a_full_length_final_record_with_a_bad_link_is_not_truncated() {
    let dir = TempDir::new("full-link");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 3);
    }
    let original = std::fs::read(&path).expect("read");
    let mut damaged = original.clone();
    let at = damaged.len() - 40;
    damaged[at] ^= 0x20;
    std::fs::write(&path, &damaged).expect("write");
    match LedgerStore::open(&path, TestHash, params(None, 8)) {
        Err(StoreError::Corrupt {
            reason: "record link",
            ..
        }) => {}
        other => panic!("expected a hard error, got {other:?}"),
    }
    assert_eq!(std::fs::read(&path).expect("read"), damaged);
}

fn last_record_start(bytes: &[u8]) -> usize {
    let body_len = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let mut at = 14 + body_len + 32;
    let mut last = at;
    while at + 13 <= bytes.len() {
        let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let next = at + 13 + len + 32;
        if next > bytes.len() {
            break;
        }
        last = at;
        if next == bytes.len() {
            break;
        }
        at = next;
    }
    last
}

#[test]
fn a_flipped_byte_in_the_final_link_is_not_truncated() {
    let dir = TempDir::new("link-flip");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 2);
    }
    let original = std::fs::read(&path).expect("read");
    let mut damaged = original.clone();
    let end = damaged.len() - 1;
    damaged[end] ^= 0xff;
    std::fs::write(&path, &damaged).expect("write");
    match LedgerStore::open(&path, TestHash, params(None, 8)) {
        Err(StoreError::Corrupt {
            reason: "record link",
            ..
        }) => {}
        other => panic!("expected a hard error, got {other:?}"),
    }
    assert_eq!(std::fs::read(&path).expect("read"), damaged);
}

#[test]
fn a_full_length_zero_body_is_a_torn_tail() {
    let dir = TempDir::new("zero-body");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 2);
    }
    let original = std::fs::read(&path).expect("read");
    let start = last_record_start(&original);
    let mut damaged = original.clone();
    damaged[start + 13..].fill(0);
    std::fs::write(&path, &damaged).expect("write");
    let (_store, report) = LedgerStore::open(&path, TestHash, params(None, 8)).expect("torn");
    assert!(matches!(report.tail, Tail::Torn { .. }));
    assert_eq!(std::fs::read(&path).expect("read").len(), start);
}

#[test]
fn journal_is_bound_to_parameters_and_hash() {
    let dir = TempDir::new("params");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 1);
    }
    let other_params = LedgerStore::open(&path, TestHash, params(Some(10), 8));
    assert_eq!(other_params.unwrap_err(), StoreError::HeaderMismatch);
    let other_depth = LedgerStore::open(
        &path,
        TestHash,
        LedgerParams {
            tree_depth: 20,
            ..params(None, 8)
        },
    );
    assert_eq!(other_depth.unwrap_err(), StoreError::HeaderMismatch);
    let other_hash = LedgerStore::open(&path, OtherHash, params(None, 8));
    assert_eq!(other_hash.unwrap_err(), StoreError::HeaderMismatch);
    let mut other_maturity = params(None, 8);
    other_maturity.coinbase_maturity = 2;
    let wrong_delay = LedgerStore::open(&path, TestHash, other_maturity);
    assert_eq!(wrong_delay.unwrap_err(), StoreError::HeaderMismatch);
    // The right parameters still open it.
    let (s, report) = open(&path);
    assert_eq!(report.blocks, 2);
    drop(s);
}

#[test]
fn rewritten_record_with_valid_links_is_caught_by_state_digest() {
    // An attacker who rewrites a record and recomputes its links still
    // has to make the stored state digest match the replay. Here the
    // stored digest is wrong and the links are recomputed: replay refuses.
    let dir = TempDir::new("digest");
    let path = dir.file("ledger.journal");
    {
        let (mut s, _) = open(&path);
        build(&mut s, 1);
    }
    // Append a record by hand whose payload decodes but whose digest lies.
    let (s, _) = open(&path);
    let head = s.journal_head();
    let len = file_len(&path);
    drop(s);
    let mut payload = Vec::new();
    payload.extend_from_slice(&2u64.to_le_bytes());
    for _ in 0..3 {
        payload.extend_from_slice(&0u32.to_le_bytes());
    }
    payload.extend_from_slice(&[0xAB; 32]);
    let record = hand_record(&head, 1, &payload);
    let mut f = OpenOptions::new().write(true).open(&path).expect("open");
    f.seek(SeekFrom::Start(len)).expect("seek");
    f.write_all(&record).expect("write");
    drop(f);
    assert_eq!(
        LedgerStore::open(&path, TestHash, params(None, 8)).unwrap_err(),
        StoreError::DigestMismatch { height: 2 }
    );
}

/// Re-implements the record encoding from the journal docs.
fn hand_record(prev: &[u8; 32], kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len() as u32;
    let mut m = Vec::new();
    m.extend_from_slice(prev);
    m.extend_from_slice(&len.to_le_bytes());
    m.push(kind);
    let tag = scs_crypto::domain_separated_sha3_256(b"scs-coin/testnet/ledger/journal/head/v1", &m);
    m.extend_from_slice(payload);
    let link =
        scs_crypto::domain_separated_sha3_256(b"scs-coin/testnet/ledger/journal/record/v1", &m);
    let mut out = Vec::new();
    out.extend_from_slice(&len.to_le_bytes());
    out.push(kind);
    out.extend_from_slice(&tag[..8]);
    out.extend_from_slice(payload);
    out.extend_from_slice(&link);
    out
}

#[test]
fn second_open_is_locked_out() {
    let dir = TempDir::new("lock");
    let path = dir.file("ledger.journal");
    let (s, _) = open(&path);
    assert_eq!(
        LedgerStore::open(&path, TestHash, params(None, 8)).unwrap_err(),
        StoreError::Locked
    );
    drop(s);
    let (_s, _) = open(&path);
}

#[test]
fn not_a_journal_is_refused() {
    let dir = TempDir::new("garbage");
    let path = dir.file("ledger.journal");
    std::fs::write(&path, b"this is not a ledger journal, just some text").expect("write");
    assert!(matches!(
        LedgerStore::open(&path, TestHash, params(None, 8)).unwrap_err(),
        StoreError::Corrupt { offset: 0, .. }
    ));
}
