//! PQC M2-2 headers-first download. Private testnet only.
//!
//! Node B starts at genesis and syncs from node A. The hasher is a fixed
//! zero hash, so RandomX is not built. Fork choice is provisional B-N18.
//! The reorg limit is provisional B-N6.

use std::net::TcpStream;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, NoteCommitment, Nullifier, Spend};
use scs_node::pow::{BoxedHasher, HeaderHasher};
use scs_node::rpc::DevnetServer;
use scs_node::{DevnetState, ProvisionalDevnetTree, ShieldedTx};
use scs_p2p::{ChainSync, Node, P2pConfig, SyncDrive};

const GENESIS: u64 = 1_700_000_000;
const NOW: u64 = GENESIS + 50_000;

struct ZeroHash;

impl HeaderHasher for ZeroHash {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0u8; 32])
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

fn chain(reorg: u64) -> ChainSync<ProvisionalDevnetTree> {
    let mut state =
        DevnetState::open(GENESIS, ProvisionalDevnetTree, params(reorg), reorg).expect("state");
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
        BoxedHasher::new(Box::new(ZeroHash)),
        NOW,
        Duration::from_millis(200),
    )
    .expect("sync")
}

fn config(sync: &ChainSync<ProvisionalDevnetTree>, nonce: u64) -> P2pConfig {
    let genesis_id = sync.with_chain(|_engine, state, _, _| state.chain().genesis_id());
    let mut config = P2pConfig::devnet(0, genesis_id).expect("config");
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.best_height = sync.height();
    config.best_work = sync.best_work();
    config.nonce = nonce;
    config.workers = 2;
    config.handshake_timeout = Duration::from_secs(2);
    config.write_timeout = Duration::from_secs(2);
    config.read_idle = Duration::from_secs(3);
    config.ping_interval = Duration::from_millis(200);
    config.reconnect_base = Duration::from_millis(50);
    config
}

fn wait_for(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn node_b_syncs_five_hundred_blocks_from_node_a() {
    let source = Arc::new(chain(8));
    let anchor = source.root();
    let tx = ShieldedTx::new(
        vec![Spend {
            nullifier: Nullifier::from_bytes([4; 32]),
            anchor: scs_ledger::Root::from_bytes(anchor),
        }],
        vec![NoteCommitment::from_bytes([5; 32])],
    )
    .expect("tx");
    source.extend_txs(&[tx]).expect("shielded");
    for _ in 1..500 {
        source.extend_empty().expect("block");
    }
    assert_eq!(source.height(), 500);

    let source_config = config(&source, 1);
    let follower = Arc::new(chain(8));
    let mut follower_config = config(&follower, 2);
    let source_node = Node::start_with_drive(
        source_config,
        Some(Arc::clone(&source) as Arc<dyn SyncDrive>),
    )
    .expect("source node");
    follower_config.peers = vec![source_node.local_addr()];
    let _follower_node = Node::start_with_drive(
        follower_config,
        Some(Arc::clone(&follower) as Arc<dyn SyncDrive>),
    )
    .expect("follower node");

    assert!(
        wait_for(
            || follower.tip_id() == source.tip_id() && follower.status_line().phase == "Synced"
        ),
        "follower height {} phase {} source {}",
        follower.height(),
        follower.status_line().phase,
        source.height()
    );
    assert_eq!(follower.root(), source.root());
    assert_eq!(follower.nullifiers(), source.nullifiers());
    assert!(!follower.nullifiers().is_empty());
    assert!(!follower.status_line().reorg_refused);

    let server = DevnetServer::start_with_status(
        "127.0.0.1:0".parse().unwrap(),
        DevnetState::open(GENESIS, ProvisionalDevnetTree, params(8), 8).expect("rpc state"),
        || Ok(ZeroHash),
        Arc::new(scs_node::rpc::NoPeers),
        Arc::clone(&follower),
    )
    .expect("status");
    // The RPC state was not given genesis. The overlay is the synced chain.
    let body = http_get(server.addr(), "status");
    assert!(body.contains("phase=Synced\n"), "{body}");
    assert!(body.contains("height=500\n"), "{body}");
    assert!(body.contains("reorg_refused=0\n"), "{body}");
    assert!(
        body.contains(&format!("id={}\n", hex(&follower.tip_id()))),
        "{body}"
    );
}

#[test]
fn a_stalled_peers_block_requests_move_to_the_peer_that_has_them() {
    let source = chain(8);
    for _ in 0..24 {
        source.extend_empty().expect("block");
    }
    let follower = chain(8);
    let start = Instant::now();
    let _ = SyncDrive::poll(&follower, start);
    let headers_from_stall = SyncDrive::on_peer_ready(&follower, 1, 24, source.best_work());
    let headers_from_source = SyncDrive::on_peer_ready(&follower, 2, 24, source.best_work());
    assert!(headers_from_stall
        .iter()
        .any(|message| matches!(message, scs_p2p::msg::Message::GetHeaders { .. })));
    let scs_p2p::msg::Message::GetHeaders { locators, stop } = &headers_from_source[0] else {
        panic!("expected GetHeaders");
    };
    let replies = SyncDrive::on_message(
        &source,
        9,
        scs_p2p::msg::Message::GetHeaders {
            locators: locators.clone(),
            stop: *stop,
        },
    );
    let scs_p2p::msg::Message::Headers(headers) = &replies[0] else {
        panic!("expected headers");
    };
    assert!(headers.len() >= 24);
    SyncDrive::on_message(
        &follower,
        2,
        scs_p2p::msg::Message::Headers(headers.clone()),
    );
    let first = SyncDrive::poll(&follower, start);
    let stalled: Vec<[u8; 32]> = first
        .iter()
        .filter(|(peer, _)| *peer == 1)
        .filter_map(|(_, message)| match message {
            scs_p2p::msg::Message::GetData(items) => items.first().map(|item| item.hash),
            _ => None,
        })
        .collect();
    assert!(
        !stalled.is_empty(),
        "peer 1 was not given a block request: {first:?}"
    );
    for (peer, message) in &first {
        if *peer == 2 {
            answer(&source, &follower, 2, message);
        }
    }
    let later = SyncDrive::poll(&follower, start + Duration::from_millis(250));
    let moved: Vec<[u8; 32]> = later
        .iter()
        .filter(|(peer, _)| *peer == 2)
        .filter_map(|(_, message)| match message {
            scs_p2p::msg::Message::GetData(items) => items.first().map(|item| item.hash),
            _ => None,
        })
        .collect();
    assert!(
        stalled.iter().any(|id| moved.contains(id)),
        "stalled {stalled:?} were not reassigned in {moved:?}"
    );
    for (peer, message) in later {
        if peer == 2 {
            answer(&source, &follower, 2, &message);
        }
    }
    let mut clock = start + Duration::from_millis(500);
    for _ in 0..40 {
        let batch = SyncDrive::poll(&follower, clock);
        for (peer, message) in batch {
            if peer == 2 {
                answer(&source, &follower, 2, &message);
            }
        }
        if follower.tip_id() == source.tip_id() {
            break;
        }
        clock += Duration::from_millis(250);
    }
    assert_eq!(follower.tip_id(), source.tip_id());
    assert_eq!(follower.status_line().phase, "Synced");
}

fn answer(
    source: &ChainSync<ProvisionalDevnetTree>,
    follower: &ChainSync<ProvisionalDevnetTree>,
    peer: u64,
    message: &scs_p2p::msg::Message,
) {
    let scs_p2p::msg::Message::GetData(items) = message else {
        return;
    };
    for item in items {
        let replies = SyncDrive::on_message(source, 9, scs_p2p::msg::Message::GetData(vec![*item]));
        for reply in replies {
            SyncDrive::on_message(follower, peer, reply);
        }
    }
}

#[test]
fn a_fork_past_the_reorg_limit_is_flagged_on_get_status() {
    let node = chain(4);
    for _ in 0..6 {
        node.extend_empty().expect("main");
    }
    let main = node.tip_id();
    node.with_chain(|engine, state, hasher, now| {
        let fork = engine.ancestor(state.chain().tip_id(), 5).expect("fork");
        let mut parent = fork;
        for _ in 0..6 {
            let proposed = engine.propose(parent, now, &[]).expect("side");
            let mut header = *proposed.header();
            header.nonce = 7;
            let body = scs_node::BlockBody::new(header, proposed.coinbase().clone(), Vec::new());
            engine
                .accept_header(&body.header().encode(), hasher, now)
                .expect("header");
            engine.insert_body(body.clone()).expect("body");
            parent = body.header().id();
        }
        engine.drive(state, hasher, now).expect("drive");
    });
    assert_eq!(node.tip_id(), main);
    let line = node.status_line();
    assert!(line.reorg_refused);
    assert_eq!(line.phase, "Synced");

    let server = DevnetServer::start_with_status(
        "127.0.0.1:0".parse().unwrap(),
        DevnetState::open(GENESIS, ProvisionalDevnetTree, params(4), 4).expect("rpc"),
        || Ok(ZeroHash),
        Arc::new(scs_node::rpc::NoPeers),
        Arc::new(node),
    )
    .expect("status");
    let body = http_get(server.addr(), "status");
    assert!(body.contains("reorg_refused=1\n"), "{body}");
    assert!(body.contains("phase=Synced\n"), "{body}");
    assert!(body.contains(&format!("id={}\n", hex(&main))), "{body}");
}

#[test]
fn duplicate_getdata_ids_return_one_shared_body() {
    let source = chain(8);
    let txs: Vec<ShieldedTx> = (0..280u16)
        .map(|n| {
            let spends = (0..64u8)
                .map(|i| {
                    let mut id = [0u8; 32];
                    id[0] = (n >> 8) as u8;
                    id[1] = n as u8;
                    id[2] = i;
                    Spend {
                        nullifier: Nullifier::from_bytes(id),
                        anchor: scs_ledger::Root::from_bytes([2; 32]),
                    }
                })
                .collect();
            ShieldedTx::new(spends, Vec::new()).expect("tx")
        })
        .collect();
    let id = source.with_chain(|engine, state, hasher, now| {
        let body = engine
            .propose(state.chain().tip_id(), now, &txs)
            .expect("propose");
        engine
            .accept_header(&body.header().encode(), hasher, now)
            .expect("header");
        let id = body.header().id();
        engine.insert_body(body).expect("body");
        id
    });
    let items = vec![
        scs_p2p::msg::Inv {
            kind: scs_p2p::sync::INV_BLOCK,
            hash: id
        };
        100
    ];
    let replies = SyncDrive::on_message(&source, 1, scs_p2p::msg::Message::GetData(items));
    let blocks: Vec<_> = replies
        .iter()
        .filter_map(|message| match message {
            scs_p2p::msg::Message::Block(bytes) => Some(bytes),
            _ => None,
        })
        .collect();
    assert_eq!(blocks.len(), 1, "duplicate ids must not be copied");
    assert!(blocks[0].len() > 1024 * 1024, "len {}", blocks[0].len());
    assert!(
        Arc::strong_count(blocks[0]) >= 2,
        "the reply shares the stored buffer"
    );
}

#[test]
fn a_slow_header_batch_does_not_stall_an_honest_ping() {
    struct SlowHash;
    impl HeaderHasher for SlowHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            thread::sleep(Duration::from_millis(50));
            Ok([0u8; 32])
        }
    }

    let source = Arc::new(chain(8));
    for _ in 0..24 {
        source.extend_empty().expect("block");
    }
    let mut slow_state =
        DevnetState::open(GENESIS, ProvisionalDevnetTree, params(8), 8).expect("state");
    slow_state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        })
        .expect("genesis");
    let follower = Arc::new(
        ChainSync::open(
            slow_state,
            BoxedHasher::new(Box::new(SlowHash)),
            NOW,
            Duration::from_secs(5),
        )
        .expect("sync"),
    );
    let mut follower_config = config(&follower, 2);
    follower_config.workers = 2;
    follower_config.read_idle = Duration::from_secs(5);
    follower_config.ping_interval = Duration::from_millis(50);
    let follower_node = Node::start_with_drive(
        follower_config,
        Some(Arc::clone(&follower) as Arc<dyn SyncDrive>),
    )
    .expect("follower");

    let mut source_config = config(&source, 1);
    source_config.peers = vec![follower_node.local_addr()];
    source_config.ping_interval = Duration::from_millis(50);
    source_config.read_idle = Duration::from_secs(3);
    let _source_node = Node::start_with_drive(
        source_config,
        Some(Arc::clone(&source) as Arc<dyn SyncDrive>),
    )
    .expect("source");

    let quiet = Arc::new(chain(8));
    let mut quiet_config = config(&quiet, 3);
    quiet_config.peers = vec![follower_node.local_addr()];
    quiet_config.ping_interval = Duration::from_millis(50);
    quiet_config.read_idle = Duration::from_millis(400);
    let quiet_node =
        Node::start_with_drive(quiet_config, Some(quiet as Arc<dyn SyncDrive>)).expect("quiet");

    let stayed = wait_for(|| follower.height() == 24 && quiet_node.peers().len() == 1);
    let quiet_idle = quiet_node
        .disconnects()
        .iter()
        .any(|item| item.reason == "idle read");
    assert!(
        stayed && !quiet_idle,
        "quiet peers {} idle {quiet_idle} height {}",
        quiet_node.peers().len(),
        follower.height()
    );
}

fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let request = format!("GET /{path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    std::io::Write::write_all(&mut stream, request.as_bytes()).unwrap();
    let mut buf = String::new();
    std::io::Read::read_to_string(&mut stream, &mut buf).unwrap();
    buf.split("\r\n\r\n").nth(1).unwrap_or(&buf).to_string()
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0xf) as usize] as char);
    }
    out
}
