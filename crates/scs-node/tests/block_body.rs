//! PQC M2 block bodies. Private testnet only.
//!
//! **tx_root v2 and the 4,194,304-byte cap are PROVISIONAL B-N19.**

mod common;

use common::{params, TestHash};
use proptest::prelude::*;
use scs_ledger::{
    BlockDelta, NoteCommitment, Nullifier, Root, Spend, PROVISIONAL_COINBASE_MATURITY_BLOCKS,
};
use scs_node::header::tx_root_v2;
use scs_node::rpc::HeaderHasher;
use scs_node::{BlockBody, BodyError, DevnetState, DevnetStateError, ShieldedTx, BLOCK_SIZE_CAP};

const GENESIS: u64 = 1_700_000_000;

struct ZeroHash;

impl HeaderHasher for ZeroHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0u8; 32])
    }
}

fn open_state() -> DevnetState<TestHash> {
    let mut state = DevnetState::open(
        GENESIS,
        TestHash,
        params(PROVISIONAL_COINBASE_MATURITY_BLOCKS, 8, None),
        8,
    )
    .expect("open");
    state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        })
        .expect("genesis");
    state
}

fn shielded(index: u16, spends: u8, notes: u8, anchor: Root) -> ShieldedTx {
    let mut spend_list = Vec::new();
    for spend in 0..spends {
        let mut raw = [0u8; 32];
        raw[..2].copy_from_slice(&index.to_le_bytes());
        raw[2] = spend;
        spend_list.push(Spend {
            nullifier: Nullifier::from_bytes(raw),
            anchor,
        });
    }
    let mut commitments = Vec::new();
    for note in 0..notes {
        let mut raw = [0u8; 32];
        raw[0] = 0xab;
        raw[1..3].copy_from_slice(&index.to_le_bytes());
        raw[3] = note;
        commitments.push(NoteCommitment::from_bytes(raw));
    }
    ShieldedTx::new(spend_list, commitments).expect("within the caps")
}

fn body_with(spec: &[(u8, u8)]) -> (DevnetState<TestHash>, BlockBody, u64) {
    let state = open_state();
    let anchor = state.ledger().root();
    let now = GENESIS + 30;
    let template = state.chain().template(now).expect("template");
    let coinbase = template.coinbase().clone();
    let txs: Vec<ShieldedTx> = spec
        .iter()
        .enumerate()
        .map(|(index, &(spends, notes))| shielded(index as u16, spends, notes, anchor))
        .collect();
    let mut header = *template.header();
    let provisional = BlockBody::new(header, coinbase.clone(), txs.clone());
    header.tx_root = tx_root_v2(&provisional.tx_ids());
    let body = BlockBody::new(header, coinbase, txs);
    (state, body, now)
}

#[test]
fn a_shielded_txid_is_not_the_coinbase_domain() {
    let tx = ShieldedTx::new(Vec::new(), vec![NoteCommitment::from_bytes([1; 32])]).expect("tx");
    assert_ne!(tx.txid(), scs_node::tx::txid(&tx.encode()));
}

#[test]
fn encode_and_decode_round_trip() {
    let (_state, body, _) = body_with(&[(1, 1), (0, 2), (2, 0)]);
    let bytes = body.encode();
    assert!(bytes.len() <= BLOCK_SIZE_CAP);
    let decoded = BlockBody::decode(&bytes).expect("decode");
    assert_eq!(decoded, body);
    assert_eq!(decoded.encode(), bytes);
}

#[test]
fn trailing_bytes_overlong_lengths_and_the_size_cap_are_rejected() {
    let (_state, body, _) = body_with(&[(1, 0)]);
    let bytes = body.encode();
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(matches!(
        BlockBody::decode(&extra),
        Err(BodyError::TrailingBytes { left: 1 })
    ));

    let mut huge_len = vec![0u8; scs_node::HEADER_LEN];
    huge_len[0] = 1;
    huge_len.extend_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(BlockBody::decode(&huge_len), Err(BodyError::Overlong));

    let mut too_big = vec![0u8; BLOCK_SIZE_CAP + 1];
    too_big[0] = 1;
    assert!(matches!(
        BlockBody::decode(&too_big),
        Err(BodyError::TooLarge { .. })
    ));
}

#[test]
fn a_rejected_spend_does_not_move_the_tip() {
    let (mut state, mut body, now) = body_with(&[(1, 0)]);
    let tip = state.chain().tip_id();
    let digest = state.ledger().state_digest();
    let mut spends = body.txs()[0].spends().to_vec();
    spends[0].anchor = Root::from_bytes([0x11; 32]);
    let tx = ShieldedTx::new(spends, Vec::new()).expect("tx");
    let mut header = *body.header();
    let coinbase = body.coinbase().clone();
    let provisional = BlockBody::new(header, coinbase.clone(), vec![tx.clone()]);
    header.tx_root = tx_root_v2(&provisional.tx_ids());
    body = BlockBody::new(header, coinbase, vec![tx]);
    assert!(state.connect_block(&body, &mut ZeroHash, now).is_err());
    assert_eq!(state.chain().tip_id(), tip);
    assert_eq!(state.ledger().state_digest(), digest);
}

#[test]
fn connect_rejects_an_oversized_body_and_a_repeated_txid() {
    let (mut state, _, now) = body_with(&[(1, 0)]);
    let tip = state.chain().tip_id();
    let digest = state.ledger().state_digest();
    let anchor = state.ledger().root();
    let template = state.chain().template(now).expect("template");
    let coinbase = template.coinbase().clone();
    let txs: Vec<ShieldedTx> = (0..1_100u16)
        .map(|index| shielded(index, 64, 0, anchor))
        .collect();
    let mut header = *template.header();
    let provisional = BlockBody::new(header, coinbase.clone(), txs.clone());
    header.tx_root = tx_root_v2(&provisional.tx_ids());
    let huge = BlockBody::new(header, coinbase, txs);
    assert!(huge.encode().len() > BLOCK_SIZE_CAP);
    assert!(matches!(
        BlockBody::decode(&huge.encode()),
        Err(BodyError::TooLarge { .. })
    ));
    assert!(matches!(
        state.connect_block(&huge, &mut ZeroHash, now),
        Err(DevnetStateError::Body(BodyError::TooLarge { .. }))
    ));
    assert_eq!(state.chain().tip_id(), tip);
    assert_eq!(state.ledger().state_digest(), digest);

    let (mut state, body, now) = body_with(&[(1, 1)]);
    let tx = body.txs()[0].clone();
    let template = state.chain().template(now).expect("template");
    let coinbase = template.coinbase().clone();
    let mut header = *template.header();
    let provisional = BlockBody::new(header, coinbase.clone(), vec![tx.clone(), tx.clone()]);
    header.tx_root = tx_root_v2(&provisional.tx_ids());
    let dup = BlockBody::new(header, coinbase, vec![tx.clone(), tx]);
    assert!(matches!(
        state.connect_block(&dup, &mut ZeroHash, now),
        Err(DevnetStateError::Body(BodyError::DuplicateTxid))
    ));

    let empty = ShieldedTx::new(Vec::new(), Vec::new()).expect("empty");
    let template = state.chain().template(now).expect("template");
    let coinbase = template.coinbase().clone();
    let mut header = *template.header();
    let provisional = BlockBody::new(header, coinbase.clone(), vec![empty.clone()]);
    header.tx_root = tx_root_v2(&provisional.tx_ids());
    let blank = BlockBody::new(header, coinbase, vec![empty]);
    assert!(matches!(
        state.connect_block(&blank, &mut ZeroHash, now),
        Err(DevnetStateError::Body(BodyError::EmptyTx))
    ));
    assert_eq!(state.chain().tip_id(), tip);
}

#[test]
fn a_transaction_count_above_the_cap_does_not_allocate() {
    let (_state, body, _) = body_with(&[(1, 0)]);
    let mut bytes = body.encode();
    let count_at = scs_node::HEADER_LEN + 4 + body.coinbase().encode().len();
    bytes[count_at..count_at + 4].copy_from_slice(&100_000u32.to_le_bytes());
    assert_eq!(BlockBody::decode(&bytes), Err(BodyError::Overlong));
}

#[test]
fn connect_then_disconnect_restores_one_block() {
    let (mut state, body, now) = body_with(&[(1, 1), (1, 0), (0, 1)]);
    let before = snapshot(&state);
    let id = state
        .connect_block(&body, &mut ZeroHash, now)
        .expect("connect");
    assert_ne!(state.chain().tip_id(), before.tip);
    assert_eq!(state.chain().tip_id(), id);
    assert!(state.ledger().nullifier_count() > before.nullifiers.len() as u64);
    state.disconnect(1).expect("disconnect");
    assert_eq!(snapshot(&state), before);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn decode_never_panics_and_only_accepts_canonical_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048)
    ) {
        let body = BlockBody::decode(&bytes);
        let tx = ShieldedTx::decode(&bytes);
        if let Ok(decoded) = body {
            prop_assert_eq!(decoded.encode(), bytes.clone());
        }
        if let Ok(decoded) = tx {
            prop_assert_eq!(decoded.encode(), bytes);
        }
    }

    #[test]
    fn connect_then_disconnect_restores_the_chain_and_the_ledger(
        spec in proptest::collection::vec(
            (0u8..=2, 0u8..=2).prop_filter("needs a spend or a commitment", |(spends, notes)| {
                *spends > 0 || *notes > 0
            }),
            0..=8,
        )
    ) {
        let (mut state, body, now) = body_with(&spec);
        let before = snapshot(&state);
        state.connect_block(&body, &mut ZeroHash, now).expect("connect");
        prop_assert_ne!(state.chain().tip_id(), before.tip);
        state.disconnect(1).expect("disconnect");
        prop_assert_eq!(snapshot(&state), before);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Snapshot {
    tip: [u8; 32],
    height: u64,
    root: [u8; 32],
    digest: [u8; 32],
    nullifiers: Vec<Nullifier>,
    anchors: Vec<Root>,
}

fn snapshot<H: scs_ledger::TreeHasher + Clone>(state: &DevnetState<H>) -> Snapshot {
    Snapshot {
        tip: state.chain().tip_id(),
        height: state.chain().tip_height(),
        root: *state.ledger().root().as_bytes(),
        digest: state.ledger().state_digest(),
        nullifiers: state.ledger().spent_nullifiers(),
        anchors: state.ledger().anchor_roots(),
    }
}
