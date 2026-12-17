//! PQC M2-7: adversarial multi-node loopback harness.
//!
//! **Private testnet and local development only. Test-only. QA (SCS Coin QA).**
//!
//! Every test starts two to four real [`Node`]s on `127.0.0.1:0`, each with
//! its own [`ChainSync`] and its own tokio runtime, and drives them over real
//! TCP. Adversaries are either real nodes or a scripted raw socket that
//! speaks the devnet framing (`SCTN | type | u32 length | payload`) with the
//! crate's own [`Message`] encoder.
//!
//! These are the acceptance tests for the #55, #56, #59, and #60 review
//! findings. A test that fails on the current head is `#[ignore]`d with the
//! PR number in the reason, so it can be switched on when the fix lands.
//!
//! The header hasher is a fixed zero hash, so RandomX is not built. Fork
//! choice (B-N18), the reorg limit (B-N6), and every timeout here are
//! **PROVISIONAL**. Each wait has a hard deadline, so a stuck sync fails with
//! a message instead of hanging the runner.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use scs_emission::network::{TESTNET_MAGIC, TESTNET_NETWORK_ID};
use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, NoteCommitment, Nullifier, Spend};
use scs_node::pow::{BoxedHasher, HeaderHasher};
use scs_node::{
    devnet_params_digest, BlockBody, ChainParams, CoinbaseFeeRule, DevnetDisk, DevnetParamsId,
    DevnetState, ProvisionalDevnetTree, ShieldedTx, BLOCK_SIZE_CAP,
};
use scs_p2p::msg::{Message, Version, PROTOCOL_VERSION};
use scs_p2p::{ChainSync, Node, P2pConfig, SyncDrive};

const GENESIS: u64 = 1_700_000_000;
const NOW: u64 = GENESIS + 50_000;
const REORG: u64 = 8;
/// Hard ceiling on any single wait. A stuck node fails the test, it does not hang it.
const DEADLINE: Duration = Duration::from_secs(15);

type Sync = ChainSync<ProvisionalDevnetTree>;

/// Each test owns several runtimes and sockets. Running them one at a time
/// keeps the timing assumptions honest on a two-core CI runner.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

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

fn genesis_delta() -> BlockDelta {
    BlockDelta {
        height: 0,
        spends: Vec::new(),
        commitments: Vec::new(),
        coinbase: Vec::new(),
    }
}

fn chain(reorg: u64) -> Arc<Sync> {
    let mut state =
        DevnetState::open(GENESIS, ProvisionalDevnetTree, params(reorg), reorg).expect("state");
    state.apply_genesis(genesis_delta()).expect("genesis");
    Arc::new(
        ChainSync::open(
            state,
            BoxedHasher::new(Box::new(ZeroHash)),
            NOW,
            Duration::from_millis(200),
        )
        .expect("sync"),
    )
}

fn genesis_id(sync: &Sync) -> [u8; 32] {
    sync.with_chain(|_, state, _, _| state.chain().genesis_id())
}

fn digest(sync: &Sync) -> [u8; 32] {
    sync.with_chain(|_, state, _, _| state.ledger().state_digest())
}

fn params_digest(genesis: [u8; 32], reorg: u64) -> [u8; 32] {
    devnet_params_digest(&DevnetParamsId {
        genesis_id: genesis,
        reorg_depth: reorg,
        tree_depth: 8,
        coinbase_maturity: 60,
        anchor_max_age: None,
        fee_rule: CoinbaseFeeRule::SubsidyPlusFees,
        pow_key_id: b"scs-testnet-v1",
    })
}

/// Loopback config with short timeouts. `best_height` and `best_work` are
/// taken from `sync` now, because `Version` advertises the config values.
fn config(sync: &Sync, nonce: u64) -> P2pConfig {
    let genesis = genesis_id(sync);
    let mut config = P2pConfig::devnet(0, genesis).expect("config");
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
    config.params_digest = params_digest(genesis, REORG);
    config
}

fn start(sync: &Arc<Sync>, config: P2pConfig) -> Node {
    Node::start_with_drive(config, Some(Arc::clone(sync) as Arc<dyn SyncDrive>)).expect("node")
}

fn wait_for(mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + DEADLINE;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

fn synced_to(follower: &Sync, source: &Sync) -> bool {
    follower.tip_id() == source.tip_id() && follower.status_line().phase == "Synced"
}

fn reasons(node: &Node) -> Vec<String> {
    node.disconnects().into_iter().map(|d| d.reason).collect()
}

fn body_of(sync: &Sync, id: [u8; 32]) -> Vec<u8> {
    sync.with_chain(|engine, _, _, _| engine.body_bytes(&id))
        .expect("stored body")
}

/// Push one block to every ready peer of `node`. The devnet has no `Inv`
/// relay yet, so this is how a miner announces a block it just found.
fn relay(node: &Node, bytes: &[u8]) {
    for peer in node.peers() {
        if peer.state == "ready" {
            node.send_block_to(&peer.address, bytes.to_vec());
        }
    }
}

/// Mine one block on the connected tip with a chosen header nonce, so two
/// miners on the same parent produce competing blocks.
fn mine_variant(sync: &Sync, nonce: u32) -> [u8; 32] {
    sync.with_chain(|engine, state, hasher, now| {
        let proposed = engine
            .propose(state.chain().tip_id(), now, &[])
            .expect("propose");
        let mut header = *proposed.header();
        header.nonce = nonce;
        let body = BlockBody::new(header, proposed.coinbase().clone(), Vec::new());
        engine
            .accept_header(&body.header().encode(), hasher, now)
            .expect("header");
        engine.insert_body(body.clone()).expect("body");
        engine.drive(state, hasher, now).expect("drive");
        body.header().id()
    })
}

/// Blocks 1..=tip on the connected chain, in height order.
fn active_bodies(sync: &Sync) -> Vec<BlockBody> {
    sync.with_chain(|engine, state, _, _| {
        let tip = state.chain().tip_id();
        let height = state.chain().tip_height();
        (0..height)
            .rev()
            .map(|back| {
                let id = engine.ancestor(tip, back).expect("ancestor");
                BlockBody::decode(&engine.body_bytes(&id).expect("body")).expect("decode")
            })
            .collect()
    })
}

fn spends_tx(anchor: [u8; 32], index: u16, spends: u8, tag: u8) -> ShieldedTx {
    let spends = (0..spends)
        .map(|s| {
            let mut raw = [0u8; 32];
            raw[..2].copy_from_slice(&index.to_le_bytes());
            raw[2] = s;
            raw[3] = tag;
            Spend {
                nullifier: Nullifier::from_bytes(raw),
                anchor: scs_ledger::Root::from_bytes(anchor),
            }
        })
        .collect();
    ShieldedTx::new(spends, Vec::new()).expect("tx")
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp(tag: &str) -> Temp {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("qa-m2-7-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&path).unwrap();
    Temp(path)
}

fn disk(path: &Path) -> DevnetDisk<ProvisionalDevnetTree> {
    DevnetDisk::open(
        path,
        ProvisionalDevnetTree,
        params(REORG),
        ChainParams::devnet_only(GENESIS).with_reorg_depth(REORG),
        genesis_delta(),
        &mut ZeroHash,
    )
    .expect("disk")
}

/// Replay a node's connected chain into a fresh on-disk store, reopen it, and
/// return the reopened tip id, height, and ledger digest.
fn replay_and_reopen(sync: &Sync, tag: &str) -> ([u8; 32], u64, [u8; 32]) {
    let dir = temp(tag);
    {
        let mut store = disk(&dir.0);
        for body in active_bodies(sync) {
            store
                .connect_block(&body, &mut ZeroHash, NOW)
                .expect("replay");
        }
    }
    let store = disk(&dir.0);
    (
        store.chain().tip_id(),
        store.chain().tip_height(),
        store.ledger().state_digest(),
    )
}

fn version(
    genesis: [u8; 32],
    height: u64,
    work: [u8; 32],
    nonce: u64,
    digest: [u8; 32],
) -> Message {
    Message::Version(Version {
        magic: TESTNET_MAGIC,
        network_id: TESTNET_NETWORK_ID.to_string(),
        protocol_version: PROTOCOL_VERSION,
        genesis_id: genesis,
        best_height: height,
        best_work: work,
        nonce,
        params_digest: digest,
    })
}

fn frame(message: &Message) -> Vec<u8> {
    let payload = message.encode();
    let mut out = TESTNET_MAGIC.to_vec();
    out.push(message.kind());
    out.extend_from_slice(&u32::try_from(payload.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

type Script = Box<dyn FnMut(Message) -> Vec<Message> + Send>;

/// A scripted peer on a raw socket. It sends `Version` and `Verack` and then
/// either stays silent (no reader at all) or answers pings and runs `script`
/// on every other decoded message.
struct RawPeer {
    stream: TcpStream,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}

impl RawPeer {
    fn connect(addr: SocketAddr, hello: &Message, script: Option<Script>) -> Self {
        let mut stream = TcpStream::connect(addr).expect("raw connect");
        stream.set_nodelay(true).ok();
        stream.write_all(&frame(hello)).expect("version");
        stream.write_all(&frame(&Message::Verack)).expect("verack");
        let stop = Arc::new(AtomicBool::new(false));
        let reader = script.map(|mut script| {
            let mut read = stream.try_clone().expect("clone");
            let mut write = stream.try_clone().expect("clone");
            let stop = Arc::clone(&stop);
            read.set_read_timeout(Some(Duration::from_millis(50))).ok();
            thread::spawn(move || {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = vec![0u8; 64 * 1024];
                while !stop.load(Ordering::Relaxed) {
                    match read.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(err)
                            if matches!(
                                err.kind(),
                                ErrorKind::WouldBlock | ErrorKind::TimedOut
                            ) =>
                        {
                            continue
                        }
                        Err(_) => break,
                    }
                    while buf.len() >= 9 {
                        let len = u32::from_le_bytes([buf[5], buf[6], buf[7], buf[8]]) as usize;
                        if buf.len() < 9 + len {
                            break;
                        }
                        let kind = buf[4];
                        let payload: Vec<u8> = buf[9..9 + len].to_vec();
                        buf.drain(..9 + len);
                        let Ok(message) = Message::decode(kind, &payload) else {
                            continue;
                        };
                        let replies = match message {
                            Message::Ping(nonce) => vec![Message::Pong(nonce)],
                            other => script(other),
                        };
                        for reply in replies {
                            if write.write_all(&frame(&reply)).is_err() {
                                return;
                            }
                        }
                    }
                }
            })
        });
        Self {
            stream,
            stop,
            reader,
        }
    }

    fn local(&self) -> String {
        self.stream.local_addr().unwrap().to_string()
    }

    fn send_raw(&self, bytes: &[u8]) {
        let mut stream = self.stream.try_clone().expect("clone");
        let _ = stream.write_all(bytes);
    }
}

impl Drop for RawPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.stream.shutdown(Shutdown::Both);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn disconnected(node: &Node, address: &str, reason: &str) -> bool {
    node.disconnects()
        .iter()
        .any(|d| d.address == address && d.reason == reason)
}

fn ready_peer(node: &Node, address: &str) -> bool {
    node.peers()
        .iter()
        .any(|p| p.address == address && p.state == "ready")
}

// ---------------------------------------------------------------------------
// 1. Body poisoning on an honest header (#60 blocker).
// ---------------------------------------------------------------------------

/// A raw adversary serves the honest headers and then a body for honest
/// header H1 with its transaction stripped (tx_root no longer matches). The
/// victim must fault and drop the adversary without marking H1 invalid, then
/// fetch the genuine H1 from the honest node. A second adversary pushes the
/// poisoned body again after the honest one is connected: the victim keeps
/// its chain and still follows the honest miner.
#[test]
fn qa_m2_7_poisoned_body_does_not_invalidate_honest_header() {
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(REORG);
    let commitment = NoteCommitment::from_bytes([0x51; 32]);
    let tx = ShieldedTx::new(Vec::new(), vec![commitment]).expect("tx");
    let h1 = honest.extend_txs(&[tx]).expect("h1");
    honest.extend_empty().expect("h2");
    honest.extend_empty().expect("h3");
    let genesis = genesis_id(&honest);
    let headers = honest.with_chain(|engine, _, _, _| engine.headers_from(&[genesis], [0u8; 32]));
    assert_eq!(headers.len(), 3);
    let real = BlockBody::decode(&body_of(&honest, h1)).expect("decode");
    let poisoned = BlockBody::new(*real.header(), real.coinbase().clone(), Vec::new());
    assert_eq!(poisoned.header().id(), h1, "same header id");
    assert_ne!(poisoned.encode(), real.encode());
    let poisoned_bytes = poisoned.encode();

    let victim = chain(REORG);
    let victim_node = start(&victim, config(&victim, 3));
    let honest_node = start(&honest, config(&honest, 1));

    // Phase 1: poison arrives before the honest body.
    let served = headers.clone();
    let bad = poisoned_bytes.clone();
    let adversary = RawPeer::connect(
        victim_node.local_addr(),
        &version(
            genesis,
            3,
            honest.best_work(),
            0xBAD1,
            params_digest(genesis, REORG),
        ),
        Some(Box::new(move |message| match message {
            Message::GetHeaders { .. } => vec![Message::Headers(served.clone())],
            Message::GetData(items) if items.iter().any(|item| item.hash == h1) => {
                vec![Message::Block(bad.clone())]
            }
            _ => Vec::new(),
        })),
    );
    let adversary_addr = adversary.local();
    assert!(
        wait_for(|| disconnected(&victim_node, &adversary_addr, "headers")),
        "victim never faulted the poisoning peer: {:?}",
        reasons(&victim_node)
    );
    assert!(victim.height() < 3, "nothing honest was connected yet");
    victim_node
        .dial(honest_node.local_addr())
        .expect("dial honest");
    assert!(
        wait_for(|| synced_to(&victim, &honest)),
        "honest H1 never connected after poisoning: victim height {} phase {} want {}",
        victim.height(),
        victim.status_line().phase,
        honest.height()
    );
    assert_eq!(victim.root(), honest.root());
    assert_eq!(digest(&victim), digest(&honest));

    // Phase 2: poison pushed again after the honest body is connected.
    let late = RawPeer::connect(
        victim_node.local_addr(),
        &version(
            genesis,
            3,
            honest.best_work(),
            0xBAD2,
            params_digest(genesis, REORG),
        ),
        Some(Box::new(|_| Vec::new())),
    );
    let late_addr = late.local();
    assert!(wait_for(|| ready_peer(&victim_node, &late_addr)));
    late.send_raw(&frame(&Message::Block(poisoned_bytes)));
    assert!(
        wait_for(|| disconnected(&victim_node, &late_addr, "headers")),
        "late poison not faulted: {:?}",
        reasons(&victim_node)
    );
    let h4 = honest.extend_empty().expect("h4");
    relay(&honest_node, &body_of(&honest, h4));
    assert!(
        wait_for(|| victim.tip_id() == h4),
        "victim stopped following the honest chain after a late poison: height {}",
        victim.height()
    );
    eprintln!("qa_m2_7 poison: {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 2. Deep-fork refusal must not leave best_header stuck (#60 M1).
// ---------------------------------------------------------------------------

/// Victim B follows honest A, then meets adversary C whose heavier branch
/// forks at genesis, deeper than the reorg limit. B must refuse it and still
/// connect the blocks A mines afterwards.
#[test]
fn qa_m2_7_refused_deep_fork_does_not_freeze_honest_progress() {
    const LIMIT: u64 = 2;
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(LIMIT);
    for _ in 0..LIMIT + 2 {
        honest.extend_empty().expect("honest");
    }
    let attacker = chain(LIMIT);
    for nonce in 0..LIMIT + 6 {
        mine_variant(&attacker, 1_000 + u32::try_from(nonce).unwrap());
    }
    assert!(attacker.height() > honest.height());
    assert_ne!(attacker.tip_id(), honest.tip_id());
    let digest_for_limit = params_digest(genesis_id(&honest), LIMIT);

    let mut honest_config = config(&honest, 1);
    honest_config.params_digest = digest_for_limit;
    let mut attacker_config = config(&attacker, 2);
    attacker_config.params_digest = digest_for_limit;
    let honest_node = start(&honest, honest_config);
    let attacker_node = start(&attacker, attacker_config);

    let victim = chain(LIMIT);
    let mut victim_config = config(&victim, 3);
    victim_config.params_digest = digest_for_limit;
    victim_config.peers = vec![honest_node.local_addr()];
    let victim_node = start(&victim, victim_config);
    assert!(
        wait_for(|| synced_to(&victim, &honest)),
        "initial sync: victim {} honest {}",
        victim.height(),
        honest.height()
    );

    victim_node
        .dial(attacker_node.local_addr())
        .expect("dial attacker");
    assert!(
        wait_for(|| victim.status_line().reorg_refused),
        "deep fork never refused"
    );
    assert_eq!(
        victim.tip_id(),
        honest.tip_id(),
        "deep fork must not connect"
    );

    for _ in 0..2 {
        let id = honest.extend_empty().expect("honest after refusal");
        relay(&honest_node, &body_of(&honest, id));
    }
    assert!(
        wait_for(|| victim.tip_id() == honest.tip_id()),
        "best_header stuck after a refused deep fork: victim height {} honest {} phase {}",
        victim.height(),
        honest.height(),
        victim.status_line().phase
    );
    assert!(victim.status_line().reorg_refused);
    eprintln!("qa_m2_7 deep fork: {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 3. Silent peers must not hold inbound slots (#59 M1).
// ---------------------------------------------------------------------------

/// Two raw peers finish the handshake and then never send a byte, filling a
/// two-slot inbound table. The victim pings; they never answer. After the
/// idle limit they must be evicted so an honest node can connect and sync.
#[test]
fn qa_m2_7_silent_peers_are_evicted_so_honest_peer_can_sync() {
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(REORG);
    for _ in 0..3 {
        honest.extend_empty().expect("honest");
    }
    let genesis = genesis_id(&honest);
    let victim = chain(REORG);
    let mut victim_config = config(&victim, 3);
    victim_config.inbound_cap = 2;
    victim_config.read_idle = Duration::from_millis(600);
    victim_config.ping_interval = Duration::from_millis(150);
    let victim_node = start(&victim, victim_config);

    let hello_a = version(genesis, 0, [0u8; 32], 0x5111, params_digest(genesis, REORG));
    let silent_a = RawPeer::connect(victim_node.local_addr(), &hello_a, None);
    let hello_b = version(genesis, 0, [0u8; 32], 0x5112, params_digest(genesis, REORG));
    let silent_b = RawPeer::connect(victim_node.local_addr(), &hello_b, None);
    assert!(
        wait_for(|| victim_node.peers().len() == 2),
        "silent peers did not take the slots: {:?}",
        victim_node.peers()
    );

    let mut honest_config = config(&honest, 1);
    honest_config.peers = vec![victim_node.local_addr()];
    let _honest_node = start(&honest, honest_config);
    assert!(
        wait_for(|| synced_to(&victim, &honest)),
        "honest peer never got a slot: victim height {} peers {:?} reasons {:?}",
        victim.height(),
        victim_node.peers(),
        reasons(&victim_node)
            .iter()
            .rev()
            .take(8)
            .collect::<Vec<_>>()
    );
    for silent in [&silent_a, &silent_b] {
        assert!(
            disconnected(&victim_node, &silent.local(), "idle read"),
            "silent peer {} not evicted as idle: {:?}",
            silent.local(),
            reasons(&victim_node)
                .iter()
                .rev()
                .take(8)
                .collect::<Vec<_>>()
        );
    }
    eprintln!("qa_m2_7 silent peers: {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 4. Block size: oversized refused (#55 M1), large but valid relayed (#59 M2).
// ---------------------------------------------------------------------------

/// A raw adversary sends a correctly built block over the 4 MiB cap that
/// extends the victim's tip. The frame is refused and the peer dropped, the
/// same body cannot be committed to an on-disk store, the store reopens at
/// the old tip, and the victim keeps following the honest miner.
#[test]
fn qa_m2_7_oversized_block_is_refused_before_store_commit() {
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(REORG);
    for _ in 0..2 {
        honest.extend_empty().expect("honest");
    }
    let genesis = genesis_id(&honest);
    let honest_node = start(&honest, config(&honest, 1));
    let victim = chain(REORG);
    let mut victim_config = config(&victim, 3);
    victim_config.peers = vec![honest_node.local_addr()];
    let victim_node = start(&victim, victim_config);
    assert!(wait_for(|| synced_to(&victim, &honest)), "initial sync");

    let anchor = honest.root();
    let txs: Vec<ShieldedTx> = (0u16..1_100)
        .map(|i| spends_tx(anchor, i, 64, 0x0f))
        .collect();
    let oversized = honest.with_chain(|engine, state, _, now| {
        engine
            .propose(state.chain().tip_id(), now, &txs)
            .expect("propose")
    });
    let bytes = oversized.encode();
    assert!(bytes.len() > BLOCK_SIZE_CAP, "{} bytes", bytes.len());

    let adversary = RawPeer::connect(
        victim_node.local_addr(),
        &version(
            genesis,
            2,
            honest.best_work(),
            0x0B16,
            params_digest(genesis, REORG),
        ),
        Some(Box::new(|_| Vec::new())),
    );
    let adversary_addr = adversary.local();
    assert!(wait_for(|| ready_peer(&victim_node, &adversary_addr)));
    let before = victim.tip_id();
    adversary.send_raw(&frame(&Message::Block(bytes)));
    assert!(
        wait_for(|| victim_node
            .disconnects()
            .iter()
            .any(|d| d.address == adversary_addr)),
        "oversized sender not dropped: {:?}",
        reasons(&victim_node)
    );
    assert_eq!(victim.tip_id(), before);

    // The same body must not become an on-disk record no peer can decode.
    let dir = temp("oversized");
    {
        let mut store = disk(&dir.0);
        for body in active_bodies(&honest) {
            store
                .connect_block(&body, &mut ZeroHash, NOW)
                .expect("replay");
        }
        let refused = store.connect_block(&oversized, &mut ZeroHash, NOW);
        assert!(refused.is_err(), "oversized body committed to the store");
        assert_eq!(store.chain().tip_id(), honest.tip_id());
    }
    let reopened = disk(&dir.0);
    assert_eq!(
        reopened.chain().tip_id(),
        honest.tip_id(),
        "store reopens at the old tip"
    );

    let next = honest.extend_empty().expect("next");
    relay(&honest_node, &body_of(&honest, next));
    assert!(
        wait_for(|| victim.tip_id() == next),
        "victim stopped following after an oversized frame"
    );
    eprintln!("qa_m2_7 oversized: {:?}", started.elapsed());
}

/// Honest A mines a valid block of about 1.35 MiB (well under the 4 MiB
/// cap). Victim B must fetch it over loopback without its per-peer rate
/// limiter dropping A.
#[test]
fn qa_m2_7_valid_multi_mib_block_propagates_within_cap() {
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(REORG);
    honest.extend_empty().expect("h1");
    let anchor = honest.root();
    let txs: Vec<ShieldedTx> = (0u16..330)
        .map(|i| spends_tx(anchor, i, 64, 0x4b))
        .collect();
    let big = honest.extend_txs(&txs).expect("big block");
    let size = body_of(&honest, big).len();
    assert!(size > 1_300_000 && size < BLOCK_SIZE_CAP, "{size} bytes");

    let honest_node = start(&honest, config(&honest, 1));
    let victim = chain(REORG);
    let mut victim_config = config(&victim, 3);
    victim_config.peers = vec![honest_node.local_addr()];
    let victim_node = start(&victim, victim_config);
    assert!(
        wait_for(|| synced_to(&victim, &honest)),
        "{size}-byte block never arrived: victim height {} victim reasons {:?} honest reasons {:?}",
        victim.height(),
        reasons(&victim_node),
        reasons(&honest_node)
    );
    assert_eq!(victim.nullifiers(), honest.nullifiers());
    assert!(!reasons(&victim_node).iter().any(|r| r == "rate"));
    assert!(!reasons(&honest_node).iter().any(|r| r == "rate"));
    eprintln!("qa_m2_7 big block ({size} bytes): {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 5. u64::MAX height claim (#60 M3).
// ---------------------------------------------------------------------------

/// A raw liar claims height u64::MAX and all-ones work, answers pings so it
/// is never idle, and never answers `GetHeaders`. The victim must still sync
/// the honest chain and reach `Synced`.
#[test]
fn qa_m2_7_u64_max_height_claim_does_not_pin_header_sync() {
    let _serial = serial();
    let started = Instant::now();
    let honest = chain(REORG);
    for _ in 0..5 {
        honest.extend_empty().expect("honest");
    }
    let genesis = genesis_id(&honest);
    let victim = chain(REORG);
    let victim_node = start(&victim, config(&victim, 3));
    let liar = RawPeer::connect(
        victim_node.local_addr(),
        &version(
            genesis,
            u64::MAX,
            [0xff; 32],
            0xFFFF,
            params_digest(genesis, REORG),
        ),
        Some(Box::new(|_| Vec::new())),
    );
    let liar_addr = liar.local();
    assert!(wait_for(|| ready_peer(&victim_node, &liar_addr)));
    thread::sleep(Duration::from_millis(300));
    let honest_node = start(&honest, config(&honest, 1));
    victim_node.dial(honest_node.local_addr()).expect("dial");
    assert!(
        wait_for(|| synced_to(&victim, &honest)),
        "u64::MAX claim pinned sync: victim height {} phase {} honest {}",
        victim.height(),
        victim.status_line().phase,
        honest.height()
    );
    eprintln!("qa_m2_7 u64::MAX: {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 6. A different consensus parameter must not peer (#56 M1).
// ---------------------------------------------------------------------------

/// Two nodes share genesis and network id but not the reorg limit. On this
/// head the genesis id is the genesis block id and the consensus parameters
/// are bound into `params_digest`, which the handshake checks. They must
/// refuse each other and never sync. A control pair with equal parameters
/// does sync.
#[test]
fn qa_m2_7_mismatched_consensus_params_refuse_to_peer() {
    let _serial = serial();
    let started = Instant::now();
    let left = chain(REORG);
    for _ in 0..3 {
        left.extend_empty().expect("left");
    }
    let right = chain(4);
    let genesis = genesis_id(&left);
    assert_eq!(genesis, genesis_id(&right), "same genesis block");
    let left_digest = params_digest(genesis, REORG);
    let right_digest = params_digest(genesis, 4);
    assert_ne!(
        left_digest, right_digest,
        "reorg limit must change the digest"
    );

    let left_node = start(&left, config(&left, 1));
    let mut right_config = config(&right, 2);
    right_config.params_digest = right_digest;
    right_config.peers = vec![left_node.local_addr()];
    let right_node = start(&right, right_config);
    assert!(
        wait_for(|| reasons(&left_node).iter().any(|r| r == "params")
            && reasons(&right_node).iter().any(|r| r == "params")),
        "mismatched params not refused: left {:?} right {:?}",
        reasons(&left_node),
        reasons(&right_node)
    );
    thread::sleep(Duration::from_millis(500));
    assert!(left_node.peers().iter().all(|p| p.state != "ready"));
    assert!(right_node.peers().iter().all(|p| p.state != "ready"));
    assert_eq!(right.height(), 0, "mismatched node must not sync");

    let control = chain(REORG);
    let mut control_config = config(&control, 4);
    control_config.peers = vec![left_node.local_addr()];
    let _control_node = start(&control, control_config);
    assert!(
        wait_for(|| synced_to(&control, &left)),
        "control pair did not sync"
    );
    eprintln!("qa_m2_7 params mismatch: {:?}", started.elapsed());
}

// ---------------------------------------------------------------------------
// 7. Two miners racing.
// ---------------------------------------------------------------------------

/// Miners A and B share a prefix, then race while partitioned (A: a4, a5;
/// B: b4). Observer C joins both. Everyone converges on A's heavier branch.
/// Then both miners find a block at the same height live and relay it; the
/// tie is broken by A's next block. All three end on one tip with one ledger
/// digest, and each chain replays into an on-disk store that reopens there.
#[test]
fn qa_m2_7_two_racing_miners_converge_on_heaviest_tip() {
    let _serial = serial();
    let started = Instant::now();
    let miner_a = chain(REORG);
    let miner_b = chain(REORG);
    for _ in 0..3 {
        let a = miner_a.extend_empty().expect("prefix a");
        let b = miner_b.extend_empty().expect("prefix b");
        assert_eq!(a, b, "deterministic shared prefix");
    }
    let a4 = miner_a.extend_empty().expect("a4");
    let b4 = mine_variant(&miner_b, 7);
    assert_ne!(a4, b4, "competing blocks at height 4");
    miner_a.extend_empty().expect("a5");

    let node_a = start(&miner_a, config(&miner_a, 1));
    let mut config_b = config(&miner_b, 2);
    config_b.peers = vec![node_a.local_addr()];
    let node_b = start(&miner_b, config_b);
    let observer = chain(REORG);
    let mut config_c = config(&observer, 3);
    config_c.peers = vec![node_a.local_addr(), node_b.local_addr()];
    let node_c = start(&observer, config_c);
    assert!(
        wait_for(|| miner_b.tip_id() == miner_a.tip_id() && observer.tip_id() == miner_a.tip_id()),
        "partition heal: a {} b {} c {}",
        miner_a.height(),
        miner_b.height(),
        observer.height()
    );

    // Live race at height 6.
    let a6 = miner_a.extend_empty().expect("a6");
    let b6 = mine_variant(&miner_b, 9);
    assert_ne!(a6, b6);
    relay(&node_a, &body_of(&miner_a, a6));
    relay(&node_b, &body_of(&miner_b, b6));
    assert!(
        wait_for(|| [miner_a.height(), miner_b.height(), observer.height()] == [6, 6, 6]),
        "race heights a {} b {} c {}",
        miner_a.height(),
        miner_b.height(),
        observer.height()
    );
    // A breaks the tie.
    let a7 = miner_a.extend_empty().expect("a7");
    relay(&node_a, &body_of(&miner_a, a7));
    assert!(
        wait_for(|| miner_b.tip_id() == a7 && observer.tip_id() == a7),
        "no convergence after the tie break: a {} b {} c {} (b on a7 {}, c on a7 {})",
        miner_a.height(),
        miner_b.height(),
        observer.height(),
        miner_b.tip_id() == a7,
        observer.tip_id() == a7
    );

    let want = (miner_a.tip_id(), miner_a.height(), digest(&miner_a));
    for (name, sync) in [("a", &miner_a), ("b", &miner_b), ("c", &observer)] {
        assert_eq!(
            (sync.tip_id(), sync.height(), digest(sync)),
            want,
            "node {name}"
        );
        assert_eq!(sync.status_line().phase, "Synced", "node {name}");
        assert_eq!(
            replay_and_reopen(sync, name),
            want,
            "node {name} store reopen"
        );
    }
    for (name, node) in [("a", &node_a), ("b", &node_b), ("c", &node_c)] {
        assert!(
            !reasons(node).iter().any(|r| r == "headers" || r == "rate"),
            "honest node {name} dropped a peer: {:?}",
            reasons(node)
        );
    }
    eprintln!("qa_m2_7 race: {:?}", started.elapsed());
}
