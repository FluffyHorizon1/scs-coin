//! PQC M2-3 block relay. Private testnet only.
//!
//! Announcements are `Inv(Block, id)`. Compact blocks are out of scope.
//! The known-inventory cap, the rejected-cache cap, and the proof-of-work
//! budget are provisional.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, NoteCommitment, Nullifier, Spend};
use scs_node::pow::{BoxedHasher, HeaderHasher};
use scs_node::{
    BlockBody, ChainParams, DevnetDisk, DevnetState, ProvisionalDevnetTree, ShieldedTx,
};
use scs_p2p::{ChainSync, SyncDrive, POW_BUDGET};

const GENESIS: u64 = 1_700_000_000;
const NOW: u64 = GENESIS + 50_000;

struct CountHash(Arc<AtomicU32>);

impl HeaderHasher for CountHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok([0u8; 32])
    }
}

struct RejectHash {
    calls: Arc<AtomicU32>,
    reject: Arc<AtomicBool>,
}

impl HeaderHasher for RejectHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.reject.load(Ordering::SeqCst) {
            Ok([0xff; 32])
        } else {
            Ok([0u8; 32])
        }
    }
}

fn params(reorg: u64) -> LedgerParams {
    LedgerParams {
        tree_depth: 8,
        anchors: AnchorRule { max_age: None },
        max_reorg_depth: reorg,
        coinbase_maturity: 60,
    }
}

fn chain(counter: Arc<AtomicU32>) -> ChainSync<ProvisionalDevnetTree> {
    let mut state = DevnetState::open(GENESIS, ProvisionalDevnetTree, params(8), 8).expect("state");
    state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        })
        .expect("genesis");
    ChainSync::open(
        state,
        BoxedHasher::new(Box::new(CountHash(counter))),
        NOW,
        Duration::from_millis(200),
    )
    .expect("sync")
}

fn next_block(sync: &ChainSync<ProvisionalDevnetTree>) -> Vec<u8> {
    sync.with_chain(|engine, state, _, now| {
        engine
            .propose(state.chain().tip_id(), now, &[])
            .expect("propose")
            .encode()
    })
}

fn is_getdata(message: &scs_p2p::msg::Message) -> bool {
    matches!(message, scs_p2p::msg::Message::GetData(_))
}

fn is_inv(message: &scs_p2p::msg::Message) -> bool {
    matches!(message, scs_p2p::msg::Message::Inv(_))
}

fn is_block(message: &scs_p2p::msg::Message) -> bool {
    matches!(message, scs_p2p::msg::Message::Block(_))
}

#[test]
fn a_block_reaches_the_end_of_a_line_and_is_hashed_once() {
    let counts = [
        Arc::new(AtomicU32::new(0)),
        Arc::new(AtomicU32::new(0)),
        Arc::new(AtomicU32::new(0)),
    ];
    let nodes = [
        chain(Arc::clone(&counts[0])),
        chain(Arc::clone(&counts[1])),
        chain(Arc::clone(&counts[2])),
    ];
    let zero = [0u8; 32];
    SyncDrive::on_peer_ready(&nodes[0], 1, 0, zero);
    SyncDrive::on_peer_ready(&nodes[1], 1, 0, zero);
    SyncDrive::on_peer_ready(&nodes[1], 2, 0, zero);
    SyncDrive::on_peer_ready(&nodes[2], 1, 0, zero);

    let bytes = next_block(&nodes[0]);
    let id = nodes[0].relay_block(&bytes).expect("mine");
    assert_eq!(counts[0].load(Ordering::SeqCst), 1);

    let from_a = nodes[0].take_relay();
    assert_eq!(from_a.len(), 1);
    assert_eq!(from_a[0].0, 1);
    assert!(is_inv(&from_a[0].1));

    let to_a = SyncDrive::on_message(&nodes[1], 1, from_a[0].1.clone());
    assert_eq!(to_a.iter().filter(|message| is_getdata(message)).count(), 1);
    let to_b = SyncDrive::on_message(&nodes[0], 1, to_a[0].clone());
    assert_eq!(to_b.iter().filter(|message| is_block(message)).count(), 1);
    let _ = SyncDrive::on_message(&nodes[1], 1, to_b[0].clone());
    assert_eq!(counts[1].load(Ordering::SeqCst), 1);
    assert_eq!(nodes[1].tip_id(), id);
    let again = SyncDrive::on_message(&nodes[1], 1, from_a[0].1.clone());
    assert!(again.iter().all(|message| !is_getdata(message)));

    let from_b = nodes[1].take_relay();
    assert_eq!(from_b.len(), 1);
    assert_eq!(from_b[0].0, 2);
    let to_b = SyncDrive::on_message(&nodes[2], 1, from_b[0].1.clone());
    assert_eq!(to_b.iter().filter(|message| is_getdata(message)).count(), 1);
    let to_c = SyncDrive::on_message(&nodes[1], 2, to_b[0].clone());
    let _ = SyncDrive::on_message(&nodes[2], 1, to_c[0].clone());
    assert_eq!(counts[2].load(Ordering::SeqCst), 1);
    assert_eq!(nodes[2].tip_id(), id);
    assert!(nodes[2].take_relay().is_empty());
}

#[test]
fn invalid_pow_is_not_relayed_and_a_second_copy_is_not_hashed() {
    let calls = Arc::new(AtomicU32::new(0));
    let reject = Arc::new(AtomicBool::new(true));
    let mut state = DevnetState::open_with_target(
        GENESIS,
        ProvisionalDevnetTree,
        params(8),
        8,
        scs_node::U256::from(1u64),
    )
    .expect("state");
    state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        })
        .expect("genesis");
    let victim = ChainSync::open(
        state,
        BoxedHasher::new(Box::new(RejectHash {
            calls: Arc::clone(&calls),
            reject: Arc::clone(&reject),
        })),
        NOW,
        Duration::from_millis(200),
    )
    .expect("sync");
    let bytes = next_block(&victim);
    let _ = SyncDrive::on_message(
        &victim,
        1,
        scs_p2p::msg::Message::Block(Arc::new(bytes.clone())),
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(victim.height(), 0);
    assert!(victim.take_relay().is_empty());
    let _ = SyncDrive::on_message(&victim, 2, scs_p2p::msg::Message::Block(Arc::new(bytes)));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(victim.height(), 0);
}

#[test]
fn a_ring_does_not_relay_without_bound() {
    let nodes: Vec<_> = (0..4).map(|_| chain(Arc::new(AtomicU32::new(0)))).collect();
    let zero = [0u8; 32];
    // A-B, B-C, C-D, D-A. Local peer ids are 1 and 2.
    // Each direction: (node, local peer id, neighbour, neighbour's id for us).
    let links = [
        (0, 1, 1, 1),
        (1, 1, 0, 1),
        (1, 2, 2, 1),
        (2, 1, 1, 2),
        (2, 2, 3, 1),
        (3, 1, 2, 2),
        (3, 2, 0, 2),
        (0, 2, 3, 2),
    ];
    for (node, peer, _other, _remote) in links {
        SyncDrive::on_peer_ready(&nodes[node], peer, 0, zero);
    }
    let bytes = next_block(&nodes[0]);
    nodes[0].relay_block(&bytes).expect("mine");
    let mut invs = 0usize;
    let mut asks = 0usize;
    let mut blocks = 0usize;
    let mut queued: Vec<(usize, u64, scs_p2p::msg::Message)> = nodes[0]
        .take_relay()
        .into_iter()
        .map(|(peer, message)| (0, peer, message))
        .collect();
    for _ in 0..24 {
        if queued.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for (from_node, from_peer, message) in queued.drain(..) {
            match &message {
                scs_p2p::msg::Message::Inv(_) => invs += 1,
                scs_p2p::msg::Message::GetData(_) => asks += 1,
                scs_p2p::msg::Message::Block(_) => blocks += 1,
                _ => {}
            }
            let Some((_, _, to_node, to_peer)) = links
                .iter()
                .find(|(node, peer, _, _)| *node == from_node && *peer == from_peer)
            else {
                continue;
            };
            for reply in SyncDrive::on_message(&nodes[*to_node], *to_peer, message) {
                next.push((*to_node, *to_peer, reply));
            }
            for (peer, message) in nodes[*to_node].take_relay() {
                next.push((*to_node, peer, message));
            }
        }
        queued = next;
        assert!(
            invs < 32 && asks < 16 && blocks < 16,
            "relay loop {invs} {asks} {blocks}"
        );
    }
    assert!(queued.is_empty(), "relay did not settle");
    assert!(nodes.iter().all(|node| node.tip_id() == nodes[0].tip_id()));
}

#[test]
fn a_header_flood_stops_at_the_pow_budget() {
    let builder = chain(Arc::new(AtomicU32::new(0)));
    let headers = builder.with_chain(|engine, state, hasher, now| {
        let mut parent = state.chain().tip_id();
        let mut headers = Vec::new();
        for _ in 0..10_000 {
            let body = engine.propose(parent, now, &[]).expect("header");
            let bytes = body.header().encode();
            engine.accept_header(&bytes, hasher, now).expect("accept");
            parent = body.header().id();
            headers.push(bytes);
        }
        headers
    });
    let calls = Arc::new(AtomicU32::new(0));
    let victim = chain(Arc::clone(&calls));
    victim.set_pow_budget(POW_BUDGET);
    victim.pin_pow_clock();
    let work = [0xff; 32];
    for (index, chunk) in headers.chunks(2_000).enumerate() {
        SyncDrive::on_peer_ready(&victim, 7, 10_000, work);
        let _ = SyncDrive::on_message(&victim, 7, scs_p2p::msg::Message::Headers(chunk.to_vec()));
        assert!(
            calls.load(Ordering::SeqCst) <= POW_BUDGET,
            "batch {index} hashed {}",
            calls.load(Ordering::SeqCst)
        );
    }
    assert!(calls.load(Ordering::SeqCst) <= POW_BUDGET);
    assert!(calls.load(Ordering::SeqCst) < 10_000);
    assert!(victim.penalty(7) > 0);
    assert!(SyncDrive::take_fault(&victim, 7));
}

#[test]
fn a_mismatched_body_does_not_poison_the_rejected_cache() {
    let calls = Arc::new(AtomicU32::new(0));
    let node = chain(Arc::clone(&calls));
    let honest = node.with_chain(|engine, state, _, now| {
        engine
            .propose(state.chain().tip_id(), now, &[])
            .expect("honest")
    });
    let evil_tx = ShieldedTx::new(
        vec![Spend {
            nullifier: Nullifier::from_bytes([1; 32]),
            anchor: node.with_chain(|_, state, _, _| state.ledger().root()),
        }],
        vec![NoteCommitment::from_bytes([2; 32])],
    )
    .expect("tx");
    let evil = BlockBody::new(*honest.header(), honest.coinbase().clone(), vec![evil_tx]);
    let _ = SyncDrive::on_message(
        &node,
        1,
        scs_p2p::msg::Message::Block(Arc::new(evil.encode())),
    );
    assert_eq!(node.height(), 0);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(SyncDrive::take_fault(&node, 1));
    let id = node.relay_block(&honest.encode()).expect("honest block");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(node.tip_id(), id);
    let announced = SyncDrive::on_peer_ready(&node, 2, 0, [0; 32]);
    assert!(announced.iter().any(is_inv));
}

#[test]
fn a_submitted_block_is_still_there_after_the_store_reopens() {
    let dir = std::env::temp_dir().join(format!(
        "scs-relay-disk-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir(&dir).expect("dir");
    let calls = Arc::new(AtomicU32::new(0));
    let mut opener = CountHash(Arc::clone(&calls));
    let disk = DevnetDisk::open(
        &dir,
        ProvisionalDevnetTree,
        params(8),
        ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
        BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        },
        &mut opener,
    )
    .expect("disk");
    let sync = ChainSync::open_disk(
        disk,
        BoxedHasher::new(Box::new(CountHash(Arc::clone(&calls)))),
        NOW,
        Duration::from_millis(200),
    )
    .expect("sync");
    let body = {
        // propose needs the in-memory seam. Build the next header from the
        // public tip through a memory chain with the same genesis, then submit
        // that header into the disk sync.
        let memory = chain(Arc::new(AtomicU32::new(0)));
        next_block(&memory)
    };
    let header = BlockBody::decode(&body).expect("body").header().encode();
    let id = sync.submit_header(&header).expect("submit");
    assert_eq!(sync.tip_id(), id);
    drop(sync);
    let mut again = CountHash(Arc::new(AtomicU32::new(0)));
    let disk = DevnetDisk::open(
        &dir,
        ProvisionalDevnetTree,
        params(8),
        ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
        BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        },
        &mut again,
    )
    .expect("reopen");
    assert_eq!(disk.chain().expect("open").tip_id(), id);
    assert_eq!(disk.chain().expect("open").tip_height(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
