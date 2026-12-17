//! Headers-first download scheduling.
//!
//! **Private testnet only. PQC M2-2.** Header checks, fork choice, and reorgs
//! stay in `scs-node`. This module turns those into `GetHeaders` / `Headers`
//! and `GetData` / `Block`, and it keeps a moving download window.
//!
//! The window defaults are **PROVISIONAL**: [`DOWNLOAD_WINDOW`] blocks in
//! flight, [`DOWNLOAD_PER_PEER`] of them to one peer. A request that is still
//! outstanding when its timeout passes is handed to another peer.

use std::collections::{HashMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use scs_emission::network::TESTNET_NETWORK_ID;
use scs_node::body::{BlockBody, BLOCK_SIZE_CAP};
use scs_node::pow::{BoxedHasher, HeaderHasher};
use scs_node::rpc::{DevnetChain, StatusLine, StatusSource};
use scs_node::{
    devnet_coinbase, tx_root_v2, BlockHeader, ChainError, ChainStoreError, DevnetDisk, DevnetState,
    DevnetStateError, HeaderAdmit, SyncEngine, SyncError, TreeHasher, HASH_ORDER, NONCE_OFFSET,
    U256,
};

use crate::msg::{Inv, Message};
use crate::relay::{RelayBook, POW_BUDGET};

/// Block inventory type in a `GetData` message.
pub const INV_BLOCK: u8 = 1;

/// Blocks requested and not yet answered.
///
/// **PROVISIONAL, PQC M2-2.** Not a consensus parameter.
pub const DOWNLOAD_WINDOW: usize = 16;

/// In-flight block requests one peer may hold.
///
/// **PROVISIONAL, PQC M2-2.**
pub const DOWNLOAD_PER_PEER: usize = 4;

/// Block bytes one `GetData` may answer. Under the 16 MiB outbound queue.
const GETDATA_REPLY_CAP: usize = 8 * 1024 * 1024;

/// What the peer runtime calls when a frame arrives.
pub trait SyncDrive: Send + Sync {
    /// `Version` named this peer's height and work. Returns messages for it.
    fn on_peer_ready(&self, peer: u64, height: u64, work: [u8; 32]) -> Vec<Message>;

    /// The peer's reader stopped.
    fn on_peer_gone(&self, peer: u64);

    /// One message from `peer`. Returns replies for that same peer.
    fn on_message(&self, peer: u64, message: Message) -> Vec<Message>;

    /// The peer sent a bad or unsolicited batch. The runtime disconnects it.
    fn take_fault(&self, peer: u64) -> bool;

    /// `Inv` announcements for peers other than the one that just spoke.
    fn take_relay(&self) -> Vec<(u64, Message)>;

    /// Requests to send now. `now` is the scheduler clock, so a test can
    /// move a stalled request past its timeout without sleeping.
    fn poll(&self, now: Instant) -> Vec<(u64, Message)>;
}

struct PeerTip {
    height: u64,
    work: U256,
}

struct Inflight {
    peer: u64,
    at: Instant,
}

/// In-memory chains keep unit tests fast. A data directory uses the chain
/// file and the ledger journal, and reorgs go through
/// `rollback_together_with_store`.
enum Synced<T> {
    Memory(Box<DevnetState<T>>),
    Disk(Box<DevnetDisk<T>>),
}

enum ConnectKind {
    Mismatch,
    Pow,
    Consensus,
}

impl<T: TreeHasher + Clone> Synced<T> {
    fn chain(&self) -> &scs_node::Chain {
        match self {
            Self::Memory(state) => state.chain(),
            Self::Disk(disk) => disk.chain().expect("chain store is open"),
        }
    }

    fn tip_id(&self) -> [u8; 32] {
        self.chain().tip_id()
    }

    fn tip_height(&self) -> u64 {
        self.chain().tip_height()
    }

    fn ledger_next(&self) -> u64 {
        match self {
            Self::Memory(state) => state.ledger().next_height(),
            Self::Disk(disk) => disk.ledger().expect("chain store is open").next_height(),
        }
    }

    fn spend(&self, body: &[u8]) -> Result<String, String> {
        match self {
            Self::Memory(state) => scs_node::spend_reply(state.ledger(), body),
            Self::Disk(disk) => {
                scs_node::spend_reply(disk.ledger().expect("chain store is open"), body)
            }
        }
    }

    fn ledger_root(&self) -> [u8; 32] {
        match self {
            Self::Memory(state) => *state.ledger().root().as_bytes(),
            Self::Disk(disk) => *disk
                .ledger()
                .expect("chain store is open")
                .root()
                .as_bytes(),
        }
    }

    fn nullifiers(&self) -> Vec<scs_node::Nullifier> {
        match self {
            Self::Memory(state) => state.ledger().spent_nullifiers(),
            Self::Disk(disk) => disk
                .ledger()
                .expect("chain store is open")
                .spent_nullifiers(),
        }
    }

    fn connect_prehashed(
        &mut self,
        body: &BlockBody,
        pow: [u8; 32],
        now: u64,
    ) -> Result<[u8; 32], ConnectKind> {
        match self {
            Self::Memory(state) => state
                .connect_prehashed(body, pow, now)
                .map_err(classify_state),
            Self::Disk(disk) => disk
                .connect_prehashed(body, pow, now)
                .map_err(classify_store),
        }
    }
}

fn classify_state(err: DevnetStateError) -> ConnectKind {
    match err {
        DevnetStateError::Body(_)
        | DevnetStateError::Chain(ChainError::TxRootMismatch | ChainError::CoinbaseMismatch) => {
            ConnectKind::Mismatch
        }
        DevnetStateError::Chain(ChainError::PowMiss) => ConnectKind::Pow,
        _ => ConnectKind::Consensus,
    }
}

fn classify_store(err: ChainStoreError) -> ConnectKind {
    match err {
        ChainStoreError::Body(_)
        | ChainStoreError::Chain(ChainError::TxRootMismatch | ChainError::CoinbaseMismatch) => {
            ConnectKind::Mismatch
        }
        ChainStoreError::Chain(ChainError::PowMiss) => ConnectKind::Pow,
        _ => ConnectKind::Consensus,
    }
}

struct Inner<T> {
    engine: SyncEngine,
    state: Synced<T>,
    hasher: BoxedHasher,
    now: u64,
    timeout: Duration,
    clock: Instant,
    peers: HashMap<u64, PeerTip>,
    inflight: HashMap<[u8; 32], Inflight>,
    failed: HashMap<[u8; 32], HashSet<u64>>,
    header_wait: HashMap<u64, Instant>,
    /// Peers that sent a bad or unsolicited header batch, or a body that
    /// does not match its header. The runtime disconnects them.
    faults: HashSet<u64>,
    relay: RelayBook,
    /// Connected tip already announced. Side branches are not announced.
    announced_tip: [u8; 32],
    /// When set, the proof-of-work budget does not refill with wall time.
    pow_clock: Option<Instant>,
}

/// One devnet node's header and block download.
///
/// **PQC M2-2.** The phase is [`SyncPhase`]: `Idle`, then `HeadersSync`,
/// then `BlocksSync`, then `Synced`.
pub struct ChainSync<T> {
    /// Exclusion while `slot` is empty. Not held by a tokio worker: the
    /// peer runtime calls in via `spawn_blocking`.
    busy: Mutex<()>,
    /// `None` only while `busy` is held and the owner is hashing or
    /// connecting a block. Those steps do not run under this mutex.
    slot: Mutex<Option<Inner<T>>>,
    /// Faults the runtime must see without waiting on [`Self::busy`].
    fault_set: Mutex<HashSet<u64>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Held<'a, T> {
    _busy: MutexGuard<'a, ()>,
    slot: &'a Mutex<Option<Inner<T>>>,
    inner: Option<Inner<T>>,
}

impl<T> Deref for Held<'_, T> {
    type Target = Inner<T>;

    fn deref(&self) -> &Inner<T> {
        self.inner.as_ref().expect("sync")
    }
}

impl<T> DerefMut for Held<'_, T> {
    fn deref_mut(&mut self) -> &mut Inner<T> {
        self.inner.as_mut().expect("sync")
    }
}

impl<T> Drop for Held<'_, T> {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            *lock(self.slot) = Some(inner);
        }
    }
}

impl<T: TreeHasher + Clone + Send> ChainSync<T> {
    /// Download on top of `state`, which already has genesis applied.
    ///
    /// `timeout` is how long one header or block request may sit unanswered
    /// before it is assigned again. **PROVISIONAL.**
    ///
    /// # Errors
    ///
    /// The header tree cannot be opened from `state`'s chain.
    pub fn open(
        state: DevnetState<T>,
        hasher: BoxedHasher,
        now: u64,
        timeout: Duration,
    ) -> Result<Self, SyncError> {
        Self::from_synced(Synced::Memory(Box::new(state)), hasher, now, timeout)
    }

    /// Download on top of an on-disk chain and ledger.
    ///
    /// Reorgs use `rollback_together_with_store`. Connected blocks are written
    /// to the chain file and the journal together.
    ///
    /// # Errors
    ///
    /// The header tree cannot be opened from the stored chain.
    pub fn open_disk(
        disk: DevnetDisk<T>,
        hasher: BoxedHasher,
        now: u64,
        timeout: Duration,
    ) -> Result<Self, SyncError> {
        Self::from_synced(Synced::Disk(Box::new(disk)), hasher, now, timeout)
    }

    fn from_synced(
        state: Synced<T>,
        hasher: BoxedHasher,
        now: u64,
        timeout: Duration,
    ) -> Result<Self, SyncError> {
        let engine = SyncEngine::open(state.chain())?;
        let announced_tip = state.tip_id();
        Ok(Self {
            busy: Mutex::new(()),
            fault_set: Mutex::new(HashSet::new()),
            slot: Mutex::new(Some(Inner {
                engine,
                state,
                hasher,
                now,
                timeout,
                clock: Instant::now(),
                peers: HashMap::new(),
                inflight: HashMap::new(),
                failed: HashMap::new(),
                header_wait: HashMap::new(),
                faults: HashSet::new(),
                relay: RelayBook::new(POW_BUDGET),
                announced_tip,
                pow_clock: None,
            })),
        })
    }

    /// Burst of proof-of-work hashes one peer may cause. **PROVISIONAL.**
    pub fn set_pow_budget(&self, capacity: u32) {
        self.hold().relay.set_capacity(capacity);
    }

    /// Spend the proof-of-work budget against one frozen instant.
    ///
    /// Tests use this so a slow flood does not refill tokens mid-batch.
    pub fn pin_pow_clock(&self) {
        self.hold().pow_clock = Some(Instant::now());
    }

    /// How many times `peer` exhausted the proof-of-work budget.
    #[must_use]
    pub fn penalty(&self, peer: u64) -> u32 {
        self.hold().relay.penalty(peer)
    }

    fn hold(&self) -> Held<'_, T> {
        let busy = lock(&self.busy);
        let inner = lock(&self.slot).take().expect("sync");
        Held {
            _busy: busy,
            slot: &self.slot,
            inner: Some(inner),
        }
    }

    /// Append one empty block on the connected tip.
    ///
    /// # Errors
    ///
    /// The header or the chain refuses the block.
    pub fn extend_empty(&self) -> Result<[u8; 32], SyncError> {
        self.extend_txs(&[])
    }

    /// Append a block that carries `txs`.
    ///
    /// # Errors
    ///
    /// The header, the transactions, or the chain refuses the block.
    pub fn extend_txs(&self, txs: &[scs_node::ShieldedTx]) -> Result<[u8; 32], SyncError> {
        let mut inner = self.hold();
        let now = inner.now;
        let id = {
            let Inner {
                engine,
                state,
                hasher,
                ..
            } = &mut *inner;
            match state {
                Synced::Memory(state) => engine.extend(state.as_mut(), hasher, now, txs)?,
                Synced::Disk(disk) => engine.extend(disk.as_mut(), hasher, now, txs)?,
            }
        };
        inner.announce_tip_if_new(None);
        Ok(id)
    }

    /// Validate `bytes` once, connect it if it extends the tip, and announce it.
    ///
    /// A local miner uses this. The proof-of-work budget is not charged.
    /// Hashing happens while the download mutex is not held.
    ///
    /// # Errors
    ///
    /// The block does not match its header, or the chain refuses it.
    pub fn relay_block(&self, bytes: &[u8]) -> Result<[u8; 32], String> {
        let mut inner = self.hold();
        inner
            .accept_block(None, bytes)
            .map_err(|_| "block rejected".to_string())
    }

    /// `POST /submit` entry. `header` is one version-1 header.
    ///
    /// The devnet coinbase for that height is attached, then [`Self::relay_block`]
    /// runs. Peers hear `Inv(Block, id)` only after the block is the tip.
    ///
    /// # Errors
    ///
    /// The header or the chain refuses the block.
    pub fn submit_header(&self, header: &[u8]) -> Result<[u8; 32], String> {
        let decoded = BlockHeader::decode(header).map_err(|err| err.to_string())?;
        let coinbase = devnet_coinbase(decoded.height).map_err(|err| err.to_string())?;
        let body = BlockBody::new(decoded, coinbase, Vec::new());
        self.relay_block(&body.encode())
    }

    /// Announcements waiting for other peers.
    #[must_use]
    pub fn take_relay(&self) -> Vec<(u64, Message)> {
        self.hold().take_announcements()
    }

    fn touch_clock(&self) {
        let mut inner = self.hold();
        if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            inner.now = now.as_secs();
        }
    }

    /// Connected tip id.
    #[must_use]
    pub fn tip_id(&self) -> [u8; 32] {
        self.hold().state.tip_id()
    }

    /// Connected height.
    #[must_use]
    pub fn height(&self) -> u64 {
        self.hold().state.tip_height()
    }

    /// Ledger tree root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        self.hold().state.ledger_root()
    }

    /// Spent nullifiers, in byte order.
    #[must_use]
    pub fn nullifiers(&self) -> Vec<scs_node::Nullifier> {
        self.hold().state.nullifiers()
    }

    /// Run `f` against the header tree and the connected chain.
    ///
    /// Tests use this to build a side chain the scheduler did not download.
    pub fn with_chain<R>(
        &self,
        f: impl FnOnce(&mut SyncEngine, &mut DevnetState<T>, &mut dyn HeaderHasher, u64) -> R,
    ) -> R {
        let mut inner = self.hold();
        let now = inner.now;
        let Inner {
            engine,
            state,
            hasher,
            ..
        } = &mut *inner;
        let Synced::Memory(state) = state else {
            panic!("with_chain is the in-memory test seam");
        };
        f(engine, state.as_mut(), hasher, now)
    }

    /// Cumulative work of the best header, for `Version`.
    ///
    /// **PROVISIONAL B-N18.**
    #[must_use]
    pub fn best_work(&self) -> [u8; 32] {
        self.hold().engine.best_work_bytes()
    }

    /// `GET /status` for this node.
    #[must_use]
    pub fn status_line(&self) -> StatusLine {
        let inner = self.hold();
        let tip = inner.state.tip_id();
        StatusLine {
            phase: inner.engine.phase().as_str(),
            height: inner.state.tip_height(),
            tip_id: tip,
            reorg_refused: inner.engine.reorg_refused(),
            cumulative_work: inner
                .engine
                .work_of(&tip)
                .unwrap_or(U256::ZERO)
                .to_be_bytes(),
        }
    }
}

impl<T: TreeHasher + Clone + Send> StatusSource for ChainSync<T> {
    fn overlay(&self) -> Option<StatusLine> {
        Some(self.status_line())
    }
}

impl<T: TreeHasher + Clone + Send> DevnetChain for ChainSync<T> {
    fn template(&self) -> Result<String, String> {
        let inner = self.hold();
        let built = inner
            .state
            .chain()
            .template(inner.now)
            .map_err(|err| err.to_string())?;
        Ok(format!(
            "version = 1\n\
             network = \"{TESTNET_NETWORK_ID}\"\n\
             blob = \"{}\"\n\
             nonce_offset = {NONCE_OFFSET}\n\
             target = \"{}\"\n\
             target_rule = \"{HASH_ORDER}\"\n\
             start_nonce = 0\n",
            hex_encode(&built.header_bytes()),
            hex_encode(&built.header().target),
        ))
    }

    fn submit(&self, body: &[u8]) -> Result<String, String> {
        self.touch_clock();
        let header = scs_node::parse_solved_submission(body)?;
        let id = self.submit_header(&header)?;
        let height = self.height();
        let ledger_next = self.hold().state.ledger_next();
        Ok(format!(
            "accepted\nheight={height}\nid={}\nledger_next={ledger_next}\n",
            hex_encode(&id),
        ))
    }

    fn spend(&self, body: &[u8]) -> Result<String, String> {
        self.hold().state.spend(body)
    }

    fn tip(&self) -> String {
        let height = self.height();
        let id = self.tip_id();
        let ledger_next = self.hold().state.ledger_next();
        format!(
            "height={height}\nid={}\nhash_compare={HASH_ORDER}\nledger_next={ledger_next}\n",
            hex_encode(&id)
        )
    }

    fn status(&self) -> String {
        let line = self.status_line();
        format!(
            "phase={}\nheight={}\nid={}\nreorg_refused={}\nwork={}\n",
            line.phase,
            line.height,
            hex_encode(&line.tip_id),
            u8::from(line.reorg_refused),
            hex_encode(&line.cumulative_work),
        )
    }
}

impl<T: TreeHasher + Clone + Send> SyncDrive for ChainSync<T> {
    fn on_peer_ready(&self, peer: u64, height: u64, work: [u8; 32]) -> Vec<Message> {
        let mut inner = self.hold();
        let credible = inner
            .engine
            .credible_height(height)
            .unwrap_or_else(|| inner.engine.best_height());
        let work = U256::from_be_bytes(work);
        inner.peers.insert(
            peer,
            PeerTip {
                height: credible,
                work,
            },
        );
        inner.engine.note_peer_height(credible);
        let heights: Vec<u64> = inner.peers.values().map(|tip| tip.height).collect();
        inner.engine.set_live_heights(&heights);
        let mut out = Vec::new();
        let tip = inner.state.tip_id();
        if inner.state.tip_height() > 0 && !inner.relay.knows(peer, &tip) {
            inner.relay.note(peer, tip);
            out.push(Message::Inv(vec![Inv {
                kind: INV_BLOCK,
                hash: tip,
            }]));
        }
        if inner.peer_ahead(credible, work) {
            out.push(inner.get_headers());
            let clock = inner.clock;
            inner.header_wait.insert(peer, clock);
        }
        out
    }

    fn on_peer_gone(&self, peer: u64) {
        let mut inner = self.hold();
        inner.peers.remove(&peer);
        inner.header_wait.remove(&peer);
        inner.relay.forget_peer(peer);
        let stale: Vec<[u8; 32]> = inner
            .inflight
            .iter()
            .filter(|(_, flight)| flight.peer == peer)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            inner.inflight.remove(&id);
            inner.failed.entry(id).or_default().insert(peer);
        }
        let heights: Vec<u64> = inner.peers.values().map(|tip| tip.height).collect();
        inner.engine.set_live_heights(&heights);
    }

    fn on_message(&self, peer: u64, message: Message) -> Vec<Message> {
        let (replies, fault) = {
            let mut inner = self.hold();
            let replies = inner.on_message(peer, message);
            let fault = inner.faults.remove(&peer);
            (replies, fault)
        };
        if fault {
            lock(&self.fault_set).insert(peer);
        }
        replies
    }

    fn poll(&self, now: Instant) -> Vec<(u64, Message)> {
        let mut inner = self.hold();
        inner.poll(now)
    }

    fn take_fault(&self, peer: u64) -> bool {
        lock(&self.fault_set).remove(&peer)
    }

    fn take_relay(&self) -> Vec<(u64, Message)> {
        ChainSync::take_relay(self)
    }
}

impl<T: TreeHasher + Clone> Inner<T> {
    fn peer_ahead(&self, height: u64, work: U256) -> bool {
        let ours = self
            .engine
            .work_of(&self.engine.best_id())
            .unwrap_or(U256::ZERO);
        height > self.engine.best_height() || work > ours
    }

    fn get_headers(&self) -> Message {
        Message::GetHeaders {
            locators: self.engine.locator(),
            stop: [0u8; 32],
        }
    }

    fn on_message(&mut self, peer: u64, message: Message) -> Vec<Message> {
        let mut out = Vec::new();
        match message {
            Message::GetHeaders { locators, stop } => {
                out.push(Message::Headers(self.engine.headers_from(&locators, stop)));
            }
            Message::Headers(headers) => {
                let solicited = self.header_wait.contains_key(&peer);
                self.header_wait.remove(&peer);
                if !solicited && !headers.is_empty() {
                    self.faults.insert(peer);
                    return out;
                }
                if !self.ingest_headers(peer, &headers) {
                    return out;
                }
                self.engine.adopt_orphans();
                let now = self.now;
                self.drive_at(now);
            }
            Message::Inv(items) => {
                let mut ask = Vec::new();
                for item in items {
                    if item.kind != INV_BLOCK {
                        continue;
                    }
                    self.relay.note(peer, item.hash);
                    if self.relay.is_rejected(&item.hash)
                        || self.engine.body_bytes(&item.hash).is_some()
                        || self.state.tip_id() == item.hash
                        || self.inflight.contains_key(&item.hash)
                    {
                        continue;
                    }
                    if self.inflight.len() >= DOWNLOAD_WINDOW {
                        break;
                    }
                    ask.push(Inv {
                        kind: INV_BLOCK,
                        hash: item.hash,
                    });
                    self.inflight.insert(
                        item.hash,
                        Inflight {
                            peer,
                            at: self.clock,
                        },
                    );
                }
                if !ask.is_empty() {
                    out.push(Message::GetData(ask));
                }
            }
            Message::GetData(items) => {
                let mut missing = Vec::new();
                let mut seen = HashSet::new();
                let mut used = 0usize;
                for item in items {
                    if item.kind != INV_BLOCK {
                        continue;
                    }
                    if !seen.insert(item.hash) {
                        continue;
                    }
                    if let Some(bytes) = self.engine.body_bytes(&item.hash) {
                        if used.saturating_add(bytes.len()) > GETDATA_REPLY_CAP {
                            break;
                        }
                        used = used.saturating_add(bytes.len());
                        self.relay.note(peer, item.hash);
                        out.push(Message::Block(Arc::clone(&bytes)));
                    } else {
                        missing.push(item);
                    }
                }
                if !missing.is_empty() {
                    out.push(Message::NotFound(missing));
                }
            }
            Message::Block(bytes) => match self.accept_block(Some(peer), &bytes) {
                Ok(_) => {}
                Err(BlockFault::Orphan) => {
                    out.push(self.get_headers());
                    self.header_wait.insert(peer, self.clock);
                }
                Err(BlockFault::Peer) => {
                    self.faults.insert(peer);
                }
                Err(BlockFault::Quiet) => {}
            },
            Message::NotFound(items) => {
                for item in items {
                    if self.inflight.remove(&item.hash).is_some() {
                        self.failed.entry(item.hash).or_default().insert(peer);
                    }
                }
            }
            Message::Version(_)
            | Message::Verack
            | Message::Ping(_)
            | Message::Pong(_)
            | Message::Tx(_) => {}
        }
        out
    }

    fn poll(&mut self, now: Instant) -> Vec<(u64, Message)> {
        self.clock = now;
        let mut out = self.take_announcements();
        let heights: Vec<u64> = self.peers.values().map(|tip| tip.height).collect();
        self.engine.set_live_heights(&heights);
        self.expire(now);
        let unix = self.now;
        self.drive_at(unix);
        self.announce_tip_if_new(None);
        let peers: Vec<(u64, u64, U256)> = self
            .peers
            .iter()
            .map(|(id, tip)| (*id, tip.height, tip.work))
            .collect();
        for (peer, height, work) in peers {
            if self.peer_ahead(height, work) && !self.header_wait.contains_key(&peer) {
                out.push((peer, self.get_headers()));
                self.header_wait.insert(peer, now);
            }
        }
        let active = self.state.tip_id();
        let missing = self.engine.missing_bodies(&active);
        for id in missing {
            if self.inflight.contains_key(&id) || self.inflight.len() >= DOWNLOAD_WINDOW {
                continue;
            }
            let Some(peer) = self.pick_peer(id) else {
                continue;
            };
            out.push((
                peer,
                Message::GetData(vec![Inv {
                    kind: INV_BLOCK,
                    hash: id,
                }]),
            ));
            self.inflight.insert(id, Inflight { peer, at: now });
        }
        out
    }

    fn expire(&mut self, now: Instant) {
        let timeout = self.timeout;
        let stale: Vec<[u8; 32]> = self
            .inflight
            .iter()
            .filter(|(_, flight)| now.saturating_duration_since(flight.at) >= timeout)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            if let Some(flight) = self.inflight.remove(&id) {
                self.failed.entry(id).or_default().insert(flight.peer);
            }
        }
        let stale_headers: Vec<u64> = self
            .header_wait
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) >= timeout)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in stale_headers {
            self.header_wait.remove(&peer);
        }
    }

    fn pick_peer(&self, id: [u8; 32]) -> Option<u64> {
        let height = self.engine.height_of(&id).unwrap_or(0);
        let failed = self.failed.get(&id);
        let mut choice: Option<(bool, usize, u64)> = None;
        for (peer, tip) in &self.peers {
            if tip.height < height {
                continue;
            }
            let load = self
                .inflight
                .values()
                .filter(|flight| flight.peer == *peer)
                .count();
            if load >= DOWNLOAD_PER_PEER {
                continue;
            }
            let avoided = failed.is_some_and(|set| set.contains(peer));
            let rank = (avoided, load, *peer);
            match choice {
                None => choice = Some(rank),
                Some(current) if rank < current => choice = Some(rank),
                Some(_) => {}
            }
        }
        choice.map(|(_, _, peer)| peer)
    }

    fn announce_tip_if_new(&mut self, except: Option<u64>) {
        let tip = self.state.tip_id();
        if tip == self.announced_tip {
            return;
        }
        self.announced_tip = tip;
        self.announce(tip, except);
    }

    fn announce(&mut self, id: [u8; 32], except: Option<u64>) {
        let peers: Vec<u64> = self.peers.keys().copied().collect();
        self.relay.announce(peers, id, except);
    }

    fn take_announcements(&mut self) -> Vec<(u64, Message)> {
        self.relay
            .drain()
            .into_iter()
            .map(|(peer, id)| {
                (
                    peer,
                    Message::Inv(vec![Inv {
                        kind: INV_BLOCK,
                        hash: id,
                    }]),
                )
            })
            .collect()
    }

    /// `false` means the peer is at fault and the batch stopped.
    fn ingest_headers(&mut self, peer: u64, headers: &[Vec<u8>]) -> bool {
        for header in headers {
            if let Some(id) = header_id(header) {
                if self.relay.is_rejected(&id) {
                    continue;
                }
            }
            match self.engine.screened(header, self.now) {
                Ok(false) => {}
                Ok(true) => {
                    let Some(pow) = self.hash_for(Some(peer), header) else {
                        return false;
                    };
                    match self.engine.commit_header(header, pow, self.now) {
                        Ok(HeaderAdmit::New | HeaderAdmit::Duplicate) => {}
                        Err(SyncError::ParentUnknown) => break,
                        Err(err) => {
                            self.note_header_failure(header, &err);
                            self.faults.insert(peer);
                            return false;
                        }
                    }
                }
                Err(SyncError::ParentUnknown) => break,
                Err(err) => {
                    self.note_header_failure(header, &err);
                    self.faults.insert(peer);
                    return false;
                }
            }
        }
        true
    }

    fn hash_for(&mut self, peer: Option<u64>, header: &[u8]) -> Option<[u8; 32]> {
        if let Some(peer) = peer {
            let now = self.pow_clock.unwrap_or_else(Instant::now);
            if !self.relay.allow_pow(peer, now) {
                self.faults.insert(peer);
                return None;
            }
        }
        self.hasher.hash_header(header).ok()
    }

    fn note_header_failure(&mut self, header: &[u8], err: &SyncError) {
        if header_committed(err) {
            if let Some(id) = header_id(header) {
                self.relay.reject(id);
            }
        }
    }

    fn accept_block(&mut self, from: Option<u64>, bytes: &[u8]) -> Result<[u8; 32], BlockFault> {
        let body = BlockBody::decode(bytes).map_err(|_| BlockFault::peer(from))?;
        let id = body.header().id();
        if let Some(peer) = from {
            self.relay.note(peer, id);
            self.inflight.remove(&id);
        }
        if !commitments_match(&body) {
            return Err(BlockFault::peer(from));
        }
        if self.relay.is_rejected(&id) {
            return Err(BlockFault::Quiet);
        }
        let header = body.header().encode();
        let pow = match self.engine.screened(&header, self.now) {
            Ok(false) => None,
            Ok(true) => {
                let Some(pow) = self.hash_for(from, &header) else {
                    return Err(BlockFault::Quiet);
                };
                match self.engine.commit_header(&header, pow, self.now) {
                    Ok(_) => Some(pow),
                    Err(SyncError::ParentUnknown) => {
                        let peer = from.unwrap_or(0);
                        let _ = self.engine.ingest_body(peer, bytes);
                        return Err(BlockFault::Orphan);
                    }
                    Err(err) => {
                        self.note_header_failure(&header, &err);
                        return Err(BlockFault::peer(from));
                    }
                }
            }
            Err(SyncError::ParentUnknown) => {
                let peer = from.unwrap_or(0);
                let _ = self.engine.ingest_body(peer, bytes);
                return Err(BlockFault::Orphan);
            }
            Err(err) => {
                self.note_header_failure(&header, &err);
                return Err(BlockFault::peer(from));
            }
        };
        if self.engine.insert_body(body.clone()).is_err() {
            return Err(BlockFault::peer(from));
        }
        self.connect_new_tip(from, &body, pow, id)
    }

    fn connect_new_tip(
        &mut self,
        from: Option<u64>,
        body: &BlockBody,
        pow: Option<[u8; 32]>,
        id: [u8; 32],
    ) -> Result<[u8; 32], BlockFault> {
        if body.header().prev_id != self.state.tip_id() {
            return Ok(id);
        }
        let Some(pow) = pow else {
            let now = self.now;
            self.drive_at(now);
            if self.state.tip_id() == id {
                self.announce_tip_if_new(from);
            }
            return Ok(id);
        };
        match self.state.connect_prehashed(body, pow, self.now) {
            Ok(tip) => {
                self.engine.note_connected_tip(tip);
                if tip == id {
                    self.announce_tip_if_new(from);
                }
                Ok(id)
            }
            Err(ConnectKind::Mismatch) => Err(BlockFault::peer(from)),
            Err(ConnectKind::Pow) => {
                self.relay.reject(id);
                Err(BlockFault::peer(from))
            }
            Err(ConnectKind::Consensus) => {
                self.relay.reject(id);
                self.engine.condemn(id);
                Err(BlockFault::peer(from))
            }
        }
    }

    fn drive_at(&mut self, now: u64) {
        let Inner {
            engine,
            state,
            hasher,
            ..
        } = self;
        match state {
            Synced::Memory(state) => {
                let _ = engine.drive(state.as_mut(), hasher, now);
            }
            Synced::Disk(disk) => {
                let _ = engine.drive(disk.as_mut(), hasher, now);
            }
        }
    }
}

enum BlockFault {
    Peer,
    Orphan,
    Quiet,
}

impl BlockFault {
    fn peer(from: Option<u64>) -> Self {
        if from.is_some() {
            Self::Peer
        } else {
            Self::Quiet
        }
    }
}

fn header_id(bytes: &[u8]) -> Option<[u8; 32]> {
    BlockHeader::decode(bytes).ok().map(|header| header.id())
}

fn header_committed(err: &SyncError) -> bool {
    matches!(
        err,
        SyncError::Pow
            | SyncError::Target
            | SyncError::Height
            | SyncError::NonCanonical
            | SyncError::Version(_)
            | SyncError::Timestamp(_)
            | SyncError::Size(_)
            | SyncError::Header(_)
    )
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn commitments_match(body: &BlockBody) -> bool {
    if body.encode().len() > BLOCK_SIZE_CAP || body.check_for_connect().is_err() {
        return false;
    }
    body.coinbase().height() == body.header().height
        && tx_root_v2(&body.tx_ids()) == body.header().tx_root
}
