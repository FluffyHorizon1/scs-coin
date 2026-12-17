//! Peer table and the tokio runtime.
//!
//! One reader task per peer, so a peer that stops reading cannot stall
//! another peer's ping or the devnet RPC. **PROVISIONAL B-N14, PQC M2.**
//! Private testnet only. There is no `Addr` relay (**B-N17**).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use scs_emission::network::{TESTNET_MAGIC, TESTNET_NETWORK_ID};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};
use tokio_util::codec::{Decoder, Encoder};

use crate::config::{check_addr, P2pConfig, P2pError};
use crate::frame::{Frame, FrameCodec, MAX_FRAME};
use crate::msg::{Message, Version, PROTOCOL_VERSION};
use crate::sync::SyncDrive;
use crate::transport::{Plaintext, Transport};

const QUEUE_MESSAGES: usize = 256;
const QUEUE_BYTES: usize = 16 * 1024 * 1024;
/// One full frame fits in the bucket. A smaller cap disconnects a normal block.
const RATE_BYTES: usize = MAX_FRAME;
const DISCONNECT_LOG: usize = 256;
const HANDSHAKE_PAYLOAD: usize = 256;
const RATE_MESSAGES: u32 = 64;

/// A peer the RPC may show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerView {
    /// Remote socket.
    pub address: String,
    /// `inbound` or `outbound`.
    pub direction: &'static str,
    /// `handshake` or `ready`.
    pub state: &'static str,
    /// Height from that peer's `Version`.
    pub best_height: u64,
    /// Score hook for a later policy. **PROVISIONAL.** Starts at 0.
    pub score: i32,
}

/// A logged disconnect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disconnect {
    /// Remote address, when one was known.
    pub address: String,
    /// Short reason. Logged and kept for tests.
    pub reason: String,
}

struct PeerSlot {
    address: String,
    direction: &'static str,
    state: &'static str,
    best_height: u64,
    score: i32,
    sender: mpsc::Sender<Message>,
    queued_bytes: Arc<AtomicUsize>,
}

struct Table {
    peers: HashMap<u64, PeerSlot>,
    inbound: usize,
    outbound: usize,
    disconnects: VecDeque<Disconnect>,
    next_id: u64,
}

impl Table {
    fn snapshot(&self) -> Vec<PeerView> {
        let mut views: Vec<_> = self
            .peers
            .values()
            .map(|peer| PeerView {
                address: peer.address.clone(),
                direction: peer.direction,
                state: peer.state,
                best_height: peer.best_height,
                score: peer.score,
            })
            .collect();
        views.sort_by(|left, right| left.address.cmp(&right.address));
        views
    }
}

/// A running devnet peer node.
pub struct Node {
    local: std::net::SocketAddr,
    table: Arc<Mutex<Table>>,
    shared: Shared,
    shutdown: watch::Sender<bool>,
    runtime: Option<tokio::runtime::Runtime>,
    nonce: u64,
}

impl Node {
    /// Bind `config.listen` and start the runtime.
    ///
    /// # Errors
    ///
    /// The configuration names a refused address, the port cannot be bound,
    /// or the runtime cannot start.
    pub fn start(config: P2pConfig) -> Result<Self, P2pError> {
        Self::start_with_drive(config, None)
    }

    /// [`Self::start`] plus a headers-first sync driver.
    ///
    /// `drive` sees each peer's `Version`, each message after the handshake,
    /// and a poll from the runtime. **PQC M2-2.**
    ///
    /// # Errors
    ///
    /// The same failures as [`Self::start`].
    pub fn start_with_drive(
        config: P2pConfig,
        drive: Option<Arc<dyn SyncDrive>>,
    ) -> Result<Self, P2pError> {
        config.check()?;
        let workers = config.workers.max(1);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .thread_name("scs-p2p")
            .build()
            .map_err(|err| P2pError::Runtime(err.to_string()))?;
        let listener = runtime
            .block_on(TcpListener::bind(config.listen))
            .map_err(|err| P2pError::Bind(err.to_string()))?;
        let local = listener
            .local_addr()
            .map_err(|err| P2pError::Bind(err.to_string()))?;
        check_addr(local, config.allow_private_lan)?;
        let nonce = if config.nonce == 0 {
            fresh_nonce()
        } else {
            config.nonce
        };
        let table = Arc::new(Mutex::new(Table {
            peers: HashMap::new(),
            inbound: 0,
            outbound: 0,
            disconnects: VecDeque::new(),
            next_id: 1,
        }));
        let (shutdown, shutdown_rx) = watch::channel(false);
        let shared = Shared {
            table: Arc::clone(&table),
            shutdown: shutdown_rx,
            config: config.clone(),
            nonce,
            transport: Arc::new(Plaintext),
            drive: drive.clone(),
        };
        runtime.spawn(accept_loop(listener, shared.clone()));
        runtime.spawn(dial_loop(shared.clone()));
        if drive.is_some() {
            runtime.spawn(sync_loop(shared.clone()));
        }
        Ok(Self {
            local,
            table,
            shared,
            shutdown,
            runtime: Some(runtime),
            nonce,
        })
    }

    /// Dial `addr` if the devnet policy allows it.
    ///
    /// The check runs before a socket is opened. **PROVISIONAL B-N16.**
    ///
    /// # Errors
    ///
    /// [`P2pError::Address`] when `addr` is public, or private LAN without
    /// the flag. [`P2pError::Runtime`] when the node has shut down.
    pub fn dial(&self, addr: std::net::SocketAddr) -> Result<(), P2pError> {
        check_addr(addr, self.shared.config.allow_private_lan)?;
        let Some(runtime) = self.runtime.as_ref() else {
            return Err(P2pError::Runtime("stopped".to_string()));
        };
        let shared = self.shared.clone();
        runtime.spawn(async move {
            let connected =
                timeout(shared.config.handshake_timeout, TcpStream::connect(addr)).await;
            let Ok(Ok(stream)) = connected else {
                note(&shared.table, addr.to_string(), "connect");
                return;
            };
            {
                let mut table = shared.table.lock().expect("peer table");
                if table.outbound >= shared.config.outbound_slots {
                    drop(table);
                    note(&shared.table, addr.to_string(), "outbound slots");
                    return;
                }
                table.outbound += 1;
            }
            run_peer(stream, addr, false, shared).await;
        });
        Ok(())
    }

    /// The bound address.
    #[must_use]
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local
    }

    /// Nonce this process puts in `Version`.
    #[must_use]
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Connected peers. The lock is not held across the RPC write.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerView> {
        self.table.lock().expect("peer table").snapshot()
    }

    /// Queue a block for the peer at `address`. A full queue disconnects it.
    ///
    /// A payload over the frame cap is not queued. The disconnect reason is
    /// `frame`, not a write timeout.
    pub fn send_block_to(&self, address: &str, bytes: Vec<u8>) {
        if bytes.len() > Frame::max_payload() {
            note(&self.table, address.to_string(), "frame");
            return;
        }
        let message = Message::Block(Arc::new(bytes));
        let table = self.table.lock().expect("peer table");
        if let Some(peer) = table.peers.values().find(|peer| peer.address == address) {
            let _ = enqueue(&peer.sender, &peer.queued_bytes, &message);
        }
    }

    /// Disconnects recorded since start, oldest first. At most 256 are kept.
    #[must_use]
    pub fn disconnects(&self) -> Vec<Disconnect> {
        self.table
            .lock()
            .expect("peer table")
            .disconnects
            .iter()
            .cloned()
            .collect()
    }
}

impl scs_node::rpc::PeerSource for Node {
    fn peers(&self) -> Vec<scs_node::rpc::PeerLine> {
        Node::peers(self)
            .into_iter()
            .map(|peer| scs_node::rpc::PeerLine {
                address: peer.address,
                direction: peer.direction.to_string(),
                state: peer.state.to_string(),
                best_height: peer.best_height,
            })
            .collect()
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_millis(200));
        }
    }
}

#[derive(Clone)]
struct Shared {
    table: Arc<Mutex<Table>>,
    shutdown: watch::Receiver<bool>,
    config: P2pConfig,
    nonce: u64,
    transport: Arc<Plaintext>,
    drive: Option<Arc<dyn SyncDrive>>,
}

fn fresh_nonce() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        let nonce = u64::from_le_bytes(bytes) | 1;
        if nonce != 0 {
            return nonce;
        }
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1)
        | 1
}

fn note(table: &Arc<Mutex<Table>>, address: String, reason: &str) {
    // The disconnect list stays complete. The log line is at most one a second.
    static LAST_LOG_MS: AtomicU64 = AtomicU64::new(0);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let previous = LAST_LOG_MS.load(Ordering::Relaxed);
    if now_ms.saturating_sub(previous) >= 1_000
        && LAST_LOG_MS
            .compare_exchange(previous, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        eprintln!("p2p disconnect {address}: {reason}");
    }
    let mut table = table.lock().expect("peer table");
    if table.disconnects.len() == DISCONNECT_LOG {
        table.disconnects.pop_front();
    }
    table.disconnects.push_back(Disconnect {
        address,
        reason: reason.to_string(),
    });
}

async fn accept_loop(listener: TcpListener, shared: Shared) {
    loop {
        if *shared.shutdown.borrow() {
            break;
        }
        let accepted = timeout(Duration::from_millis(200), listener.accept()).await;
        let Ok(accepted) = accepted else {
            continue;
        };
        let Ok((stream, remote)) = accepted else {
            continue;
        };
        if !scs_node::devnet_p2p_may_use(remote.ip(), shared.config.allow_private_lan) {
            note(&shared.table, remote.to_string(), "public address");
            continue;
        }
        let reserved = {
            let mut table = shared.table.lock().expect("peer table");
            if table.inbound >= shared.config.inbound_cap {
                false
            } else {
                table.inbound += 1;
                true
            }
        };
        if !reserved {
            note(&shared.table, remote.to_string(), "inbound cap");
            continue;
        }
        let shared = shared.clone();
        tokio::spawn(async move {
            run_peer(stream, remote, true, shared).await;
        });
    }
}

async fn dial_loop(shared: Shared) {
    let mut delay = shared.config.reconnect_base;
    loop {
        if *shared.shutdown.borrow() {
            break;
        }
        let peers = shared.config.peers.clone();
        for peer in peers {
            if *shared.shutdown.borrow() {
                return;
            }
            if !scs_node::devnet_p2p_may_use(peer.ip(), shared.config.allow_private_lan) {
                note(&shared.table, peer.to_string(), "public address");
                continue;
            }
            let room = {
                let table = shared.table.lock().expect("peer table");
                let already = table
                    .peers
                    .values()
                    .any(|slot| slot.address == peer.to_string());
                !already && table.outbound < shared.config.outbound_slots
            };
            if !room {
                continue;
            }
            let connected =
                timeout(shared.config.handshake_timeout, TcpStream::connect(peer)).await;
            let stream = match connected {
                Ok(Ok(stream)) => stream,
                _ => continue,
            };
            {
                let mut table = shared.table.lock().expect("peer table");
                table.outbound += 1;
            }
            delay = shared.config.reconnect_base;
            let shared = shared.clone();
            tokio::spawn(async move {
                run_peer(stream, peer, false, shared).await;
            });
        }
        sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(60));
    }
}

async fn run_peer(
    stream: TcpStream,
    remote: std::net::SocketAddr,
    inbound: bool,
    mut shared: Shared,
) {
    let direction = if inbound { "inbound" } else { "outbound" };
    let mut inbound_held = inbound;
    let mut outbound_held = !inbound;
    let release = |inbound_held: &mut bool, outbound_held: &mut bool| {
        let mut table = shared.table.lock().expect("peer table");
        if *inbound_held {
            table.inbound = table.inbound.saturating_sub(1);
            *inbound_held = false;
        }
        if *outbound_held {
            table.outbound = table.outbound.saturating_sub(1);
            *outbound_held = false;
        }
    };
    let stream = match shared.transport.adapt(stream).await {
        Ok(stream) => stream,
        Err(err) => {
            note(&shared.table, remote.to_string(), &err.to_string());
            release(&mut inbound_held, &mut outbound_held);
            return;
        }
    };
    let (mut read, mut write) = stream.into_split();
    let mut codec = FrameCodec::with_max_payload(HANDSHAKE_PAYLOAD);
    let mut buf = bytes::BytesMut::new();
    let version = Message::Version(Version {
        magic: TESTNET_MAGIC,
        network_id: TESTNET_NETWORK_ID.to_string(),
        protocol_version: PROTOCOL_VERSION,
        genesis_id: shared.config.genesis_id,
        best_height: shared.config.best_height,
        best_work: shared.config.best_work,
        nonce: shared.nonce,
        params_digest: shared.config.params_digest,
    });
    if send_message(&mut write, &version, shared.config.write_timeout)
        .await
        .is_err()
    {
        note(&shared.table, remote.to_string(), "write timeout");
        release(&mut inbound_held, &mut outbound_held);
        return;
    }
    let their = match read_message(
        &mut read,
        &mut buf,
        &mut codec,
        shared.config.handshake_timeout,
    )
    .await
    {
        Ok(message) => message,
        Err(reason) => {
            let reason = if reason == "idle read" {
                "handshake deadline"
            } else {
                reason
            };
            note(&shared.table, remote.to_string(), reason);
            release(&mut inbound_held, &mut outbound_held);
            return;
        }
    };
    let Message::Version(their) = their else {
        note(&shared.table, remote.to_string(), "expected version");
        release(&mut inbound_held, &mut outbound_held);
        return;
    };
    if let Some(reason) = version_reason(&their, &shared) {
        note(&shared.table, remote.to_string(), reason);
        release(&mut inbound_held, &mut outbound_held);
        return;
    }
    if send_message(&mut write, &Message::Verack, shared.config.write_timeout)
        .await
        .is_err()
    {
        note(&shared.table, remote.to_string(), "write timeout");
        release(&mut inbound_held, &mut outbound_held);
        return;
    }
    let verack = match read_message(
        &mut read,
        &mut buf,
        &mut codec,
        shared.config.handshake_timeout,
    )
    .await
    {
        Ok(message) => message,
        Err(reason) => {
            let reason = if reason == "idle read" {
                "handshake deadline"
            } else {
                reason
            };
            note(&shared.table, remote.to_string(), reason);
            release(&mut inbound_held, &mut outbound_held);
            return;
        }
    };
    if verack != Message::Verack {
        note(&shared.table, remote.to_string(), "expected verack");
        release(&mut inbound_held, &mut outbound_held);
        return;
    }
    codec = FrameCodec::new();
    let (tx, mut rx) = mpsc::channel::<Message>(QUEUE_MESSAGES);
    let queued = Arc::new(AtomicUsize::new(0));
    let id = {
        let mut table = shared.table.lock().expect("peer table");
        let id = table.next_id;
        table.next_id += 1;
        table.peers.insert(
            id,
            PeerSlot {
                address: remote.to_string(),
                direction,
                state: "ready",
                best_height: their.best_height,
                score: 0,
                sender: tx.clone(),
                queued_bytes: Arc::clone(&queued),
            },
        );
        id
    };
    if let Some(drive) = &shared.drive {
        let drive = Arc::clone(drive);
        let tx_ready = tx.clone();
        let queued_ready = Arc::clone(&queued);
        let table = Arc::clone(&shared.table);
        let remote_label = remote.to_string();
        let height = their.best_height;
        let work = their.best_work;
        // The read loop starts without waiting. A slow sync must not hold
        // this task, or an honest ping sits unanswered for the whole hash.
        tokio::spawn(async move {
            let replies =
                match tokio::task::spawn_blocking(move || drive.on_peer_ready(id, height, work))
                    .await
                {
                    Ok(replies) => replies,
                    Err(_) => {
                        note(&table, remote_label, "sync task");
                        return;
                    }
                };
            for reply in replies {
                if enqueue(&tx_ready, &queued_ready, &reply).is_err() {
                    note(&table, remote_label, "outbound queue");
                    return;
                }
            }
        });
    }
    let mut last_rx = Instant::now();
    let mut since_ping = Instant::now();
    let mut frame_at: Option<Instant> = None;
    let mut awaiting_pong = false;
    let mut bucket = Bucket::new();
    loop {
        if *shared.shutdown.borrow() {
            break;
        }
        if buf.is_empty() {
            frame_at = None;
        } else {
            let started = *frame_at.get_or_insert_with(Instant::now);
            if started.elapsed() >= shared.config.read_idle {
                note(&shared.table, remote.to_string(), "frame");
                break;
            }
        }
        if awaiting_pong && since_ping.elapsed() >= shared.config.read_idle {
            note(&shared.table, remote.to_string(), "idle read");
            break;
        }
        let idle_left = shared.config.read_idle.saturating_sub(last_rx.elapsed());
        if idle_left.is_zero() {
            note(&shared.table, remote.to_string(), "idle read");
            break;
        }
        let until_ping = shared
            .config
            .ping_interval
            .saturating_sub(since_ping.elapsed());
        tokio::select! {
            changed = shared.shutdown.changed() => {
                if changed.is_err() || *shared.shutdown.borrow() {
                    break;
                }
            }
            _ = sleep(until_ping) => {
                since_ping = Instant::now();
                awaiting_pong = true;
                if enqueue(&tx, &queued, &Message::Ping(shared.nonce)).is_err() {
                    note(&shared.table, remote.to_string(), "outbound queue");
                    break;
                }
            }
            incoming = read_message(&mut read, &mut buf, &mut codec, idle_left) => {
                match incoming {
                    Ok(message) => {
                        last_rx = Instant::now();
                        if !bucket.allow(message_len(&message)) {
                            note(&shared.table, remote.to_string(), "rate");
                            break;
                        }
                        match message {
                            Message::Ping(nonce) => {
                                if enqueue(&tx, &queued, &Message::Pong(nonce)).is_err() {
                                    note(&shared.table, remote.to_string(), "outbound queue");
                                    break;
                                }
                            }
                            Message::Pong(_) => awaiting_pong = false,
                            other => {
                                if let Some(drive) = &shared.drive {
                                    let drive = Arc::clone(drive);
                                    let replies = match tokio::task::spawn_blocking(move || {
                                        drive.on_message(id, other)
                                    })
                                    .await
                                    {
                                        Ok(replies) => replies,
                                        Err(_) => {
                                            note(
                                                &shared.table,
                                                remote.to_string(),
                                                "sync task",
                                            );
                                            break;
                                        }
                                    };
                                    let drive = shared.drive.as_ref().expect("drive");
                                    if drive.take_fault(id) {
                                        if let Some(slot) = shared
                                            .table
                                            .lock()
                                            .expect("peer table")
                                            .peers
                                            .get_mut(&id)
                                        {
                                            slot.score = slot.score.saturating_sub(1);
                                        }
                                        note(&shared.table, remote.to_string(), "headers");
                                        break;
                                    }
                                    let drive = Arc::clone(drive);
                                    let relayed = match tokio::task::spawn_blocking(move || {
                                        drive.take_relay()
                                    })
                                    .await
                                    {
                                        Ok(relayed) => relayed,
                                        Err(_) => {
                                            note(&shared.table, remote.to_string(), "sync task");
                                            break;
                                        }
                                    };
                                    send_relay(&shared, relayed);
                                    let mut queued_full = false;
                                    for reply in replies {
                                        if enqueue(&tx, &queued, &reply).is_err() {
                                            queued_full = true;
                                            break;
                                        }
                                    }
                                    if queued_full {
                                        note(&shared.table, remote.to_string(), "outbound queue");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    Err("idle read") => {
                        note(&shared.table, remote.to_string(), "idle read");
                        break;
                    }
                    Err(reason) => {
                        note(&shared.table, remote.to_string(), reason);
                        break;
                    }
                }
            }
            outgoing = rx.recv() => {
                let Some(message) = outgoing else { break };
                let weight = message_len(&message).saturating_add(9);
                queued.fetch_sub(weight, Ordering::Relaxed);
                if let Err(reason) =
                    send_message(&mut write, &message, shared.config.write_timeout).await
                {
                    note(&shared.table, remote.to_string(), reason);
                    break;
                }
            }
        }
    }
    shared.table.lock().expect("peer table").peers.remove(&id);
    if let Some(drive) = &shared.drive {
        let drive = Arc::clone(drive);
        if tokio::task::spawn_blocking(move || drive.on_peer_gone(id))
            .await
            .is_err()
        {
            note(&shared.table, remote.to_string(), "sync task");
        }
    }
    release(&mut inbound_held, &mut outbound_held);
}

async fn sync_loop(shared: Shared) {
    loop {
        if *shared.shutdown.borrow() {
            break;
        }
        sleep(Duration::from_millis(50)).await;
        if *shared.shutdown.borrow() {
            break;
        }
        let Some(drive) = &shared.drive else {
            break;
        };
        let drive = Arc::clone(drive);
        let batch = match tokio::task::spawn_blocking(move || drive.poll(Instant::now())).await {
            Ok(batch) => batch,
            Err(_) => {
                note(&shared.table, "sync".to_string(), "sync task");
                continue;
            }
        };
        send_relay(&shared, batch);
    }
}

fn send_relay(shared: &Shared, batch: Vec<(u64, Message)>) {
    for (id, message) in batch {
        let table = shared.table.lock().expect("peer table");
        if let Some(peer) = table.peers.get(&id) {
            let _ = enqueue(&peer.sender, &peer.queued_bytes, &message);
        }
    }
}

fn version_reason(their: &Version, shared: &Shared) -> Option<&'static str> {
    if their.magic != TESTNET_MAGIC {
        return Some("magic");
    }
    if their.network_id != TESTNET_NETWORK_ID {
        return Some("network_id");
    }
    // `genesis_id` identifies the chain. `params_digest` is a second check:
    // it binds the provisional devnet parameters. It does not replace
    // `genesis_id`. A peer must match both.
    if their.genesis_id != shared.config.genesis_id {
        return Some("genesis_id");
    }
    if their.protocol_version != PROTOCOL_VERSION {
        return Some("version");
    }
    if their.nonce == shared.nonce {
        return Some("self");
    }
    if their.params_digest != shared.config.params_digest {
        return Some("params");
    }
    None
}

fn message_len(message: &Message) -> usize {
    message.wire_len()
}

fn enqueue(tx: &mpsc::Sender<Message>, queued: &AtomicUsize, message: &Message) -> Result<(), ()> {
    let weight = message_len(message).saturating_add(9);
    let now = queued.fetch_add(weight, Ordering::Relaxed);
    if now.saturating_add(weight) > QUEUE_BYTES {
        queued.fetch_sub(weight, Ordering::Relaxed);
        return Err(());
    }
    if tx.try_send(message.clone()).is_err() {
        queued.fetch_sub(weight, Ordering::Relaxed);
        return Err(());
    }
    Ok(())
}

async fn send_message<W>(
    write: &mut W,
    message: &Message,
    limit: Duration,
) -> Result<(), &'static str>
where
    W: AsyncWriteExt + Unpin,
{
    let frame = Frame {
        kind: message.kind(),
        payload: bytes::Bytes::from(message.encode()),
    };
    let mut codec = FrameCodec::new();
    let mut bytes = bytes::BytesMut::new();
    Encoder::encode(&mut codec, frame, &mut bytes).map_err(|_| "frame")?;
    timeout(limit, write.write_all(&bytes))
        .await
        .map_err(|_| "write timeout")?
        .map_err(|_| "write timeout")?;
    timeout(limit, write.flush())
        .await
        .map_err(|_| "write timeout")?
        .map_err(|_| "write timeout")
}

async fn read_message<R>(
    read: &mut R,
    buf: &mut bytes::BytesMut,
    codec: &mut FrameCodec,
    limit: Duration,
) -> Result<Message, &'static str>
where
    R: AsyncReadExt + Unpin,
{
    let deadline = Instant::now() + limit;
    loop {
        match codec.decode(buf) {
            Ok(Some(frame)) => {
                return Message::decode(frame.kind, &frame.payload).map_err(|_| "frame");
            }
            Ok(None) => {}
            Err(_) => return Err("frame"),
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("idle read");
        }
        let mut tmp = [0u8; 4096];
        match timeout(left, read.read(&mut tmp)).await {
            Ok(Ok(0)) => return Err("eof"),
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => return Err("read"),
            Err(_) => return Err("idle read"),
        }
    }
}

struct Bucket {
    bytes: usize,
    messages: u32,
    at: Instant,
    /// Milliseconds not yet turned into a message token.
    msg_spare_ms: u128,
}

impl Bucket {
    fn new() -> Self {
        Self {
            bytes: RATE_BYTES,
            messages: RATE_MESSAGES,
            at: Instant::now(),
            msg_spare_ms: 0,
        }
    }

    fn allow(&mut self, payload: usize) -> bool {
        let elapsed = u128::try_from(self.at.elapsed().as_millis()).unwrap_or(u128::MAX);
        if elapsed > 0 {
            let elapsed_us = usize::try_from(elapsed).unwrap_or(usize::MAX);
            self.bytes = self
                .bytes
                .saturating_add(RATE_BYTES.saturating_mul(elapsed_us) / 1000)
                .min(RATE_BYTES);
            // Keep the milliseconds that were not enough for a whole message
            // token. `at` still moves by the whole elapsed millisecond count,
            // so the sub-millisecond part of `Instant` is kept too.
            self.msg_spare_ms = self.msg_spare_ms.saturating_add(elapsed);
            let added =
                u32::try_from(self.msg_spare_ms.saturating_mul(u128::from(RATE_MESSAGES)) / 1000)
                    .unwrap_or(RATE_MESSAGES);
            let credited = u128::from(added).saturating_mul(1000) / u128::from(RATE_MESSAGES);
            self.msg_spare_ms = self.msg_spare_ms.saturating_sub(credited);
            self.messages = self.messages.saturating_add(added).min(RATE_MESSAGES);
            self.at += Duration::from_millis(u64::try_from(elapsed).unwrap_or(u64::MAX));
        }
        if self.messages == 0 || self.bytes < payload {
            return false;
        }
        self.messages -= 1;
        self.bytes -= payload;
        true
    }

    #[cfg(test)]
    fn rewind(&mut self, ms: u64) {
        self.at = Instant::now() - Duration::from_millis(ms);
    }
}

#[cfg(test)]
mod tests {
    use super::Bucket;

    #[test]
    fn uneven_message_gaps_keep_the_fractional_tokens() {
        let mut bucket = Bucket::new();
        // Spend the opening burst so only the refill is under test.
        let mut spent = 0;
        while bucket.allow(1) {
            spent += 1;
        }
        assert!(spent > 0);
        // 50 messages a second, alternating 10ms and 30ms. Flooring each
        // gap on its own credits one token per 40ms (25 in a second).
        // Keeping the spare milliseconds credits both.
        let mut accepted = 0;
        for step in 0..50 {
            let gap = if step % 2 == 0 { 10 } else { 30 };
            bucket.rewind(gap);
            if bucket.allow(1) {
                accepted += 1;
            }
        }
        assert!(
            accepted > 40,
            "accepted {accepted} of 50; fractional tokens were dropped"
        );
    }
}
