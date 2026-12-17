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

use scs_node::body::BlockBody;
use scs_node::pow::{BoxedHasher, HeaderHasher};
use scs_node::rpc::{StatusLine, StatusSource};
use scs_node::{DevnetState, HeaderAdmit, Ingest, SyncEngine, SyncError, TreeHasher, U256};

use crate::msg::{Inv, Message};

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

struct Inner<T> {
    engine: SyncEngine,
    state: DevnetState<T>,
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
        let engine = SyncEngine::open(state.chain())?;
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
            })),
        })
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
        let Inner {
            engine,
            state,
            hasher,
            ..
        } = &mut *inner;
        engine.extend(state, hasher, now, txs)
    }

    /// Connected tip id.
    #[must_use]
    pub fn tip_id(&self) -> [u8; 32] {
        self.hold().state.chain().tip_id()
    }

    /// Connected height.
    #[must_use]
    pub fn height(&self) -> u64 {
        self.hold().state.chain().tip_height()
    }

    /// Ledger tree root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        *self.hold().state.ledger().root().as_bytes()
    }

    /// Spent nullifiers, in byte order.
    #[must_use]
    pub fn nullifiers(&self) -> Vec<scs_node::Nullifier> {
        self.hold().state.ledger().spent_nullifiers()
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
        f(engine, state, hasher, now)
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
        let tip = inner.state.chain().tip_id();
        StatusLine {
            phase: inner.engine.phase().as_str(),
            height: inner.state.chain().tip_height(),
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
                let now = self.now;
                for header in &headers {
                    match self.engine.accept_header(header, &mut self.hasher, now) {
                        Ok(HeaderAdmit::New | HeaderAdmit::Duplicate) => {}
                        Err(SyncError::ParentUnknown) => break,
                        Err(_) => {
                            self.faults.insert(peer);
                            break;
                        }
                    }
                }
                self.engine.adopt_orphans();
                let _ = self.engine.drive(&mut self.state, &mut self.hasher, now);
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
                        out.push(Message::Block(Arc::clone(&bytes)));
                    } else {
                        missing.push(item);
                    }
                }
                if !missing.is_empty() {
                    out.push(Message::NotFound(missing));
                }
            }
            Message::Block(bytes) => {
                if let Ok(body) = BlockBody::decode(&bytes) {
                    self.inflight.remove(&body.header().id());
                }
                match self.engine.ingest_body(peer, &bytes) {
                    Ingest::Orphan => {
                        out.push(self.get_headers());
                        self.header_wait.insert(peer, self.clock);
                    }
                    Ingest::Stored => {
                        let now = self.now;
                        let _ = self.engine.drive(&mut self.state, &mut self.hasher, now);
                    }
                    Ingest::Rejected => {}
                    Ingest::Fault => {
                        self.faults.insert(peer);
                    }
                }
            }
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
            | Message::Tx(_)
            | Message::Inv(_) => {}
        }
        out
    }

    fn poll(&mut self, now: Instant) -> Vec<(u64, Message)> {
        self.clock = now;
        let heights: Vec<u64> = self.peers.values().map(|tip| tip.height).collect();
        self.engine.set_live_heights(&heights);
        self.expire(now);
        let unix = self.now;
        let _ = self.engine.drive(&mut self.state, &mut self.hasher, unix);
        let mut out = Vec::new();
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
        let active = self.state.chain().tip_id();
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
}
