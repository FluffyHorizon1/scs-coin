//! Headers-first sync for the private devnet (PQC M2-2).
//!
//! The header tree, fork choice, block locator, orphan pool, and reorg
//! planner live here. They do not open a socket and they do not link
//! RandomX or tokio. `scs-p2p` schedules `GetHeaders` / `Headers` and
//! `GetData` / `Block` on top of this module.
//!
//! A header is checked in this order, and [`crate::pow::HeaderHasher`] runs
//! only after the last cheap check:
//!
//! 1. decode and size
//! 2. version
//! 3. parent known
//! 4. height is the parent's plus one
//! 5. timestamp is past median time and inside the future limit
//! 6. target equals the ASERT target of that parent
//! 7. proof of work under [`crate::meets_target`] (**PROVISIONAL B-N5**,
//!    `le-at-most`)
//!
//! Fork choice keeps the header with the most cumulative work. The work of
//! one block is `floor(2^256 / (target + 1))`. A tie keeps the first header
//! that reached that work. **PROVISIONAL B-N18.**
//!
//! A reorg rolls the connected chain back through
//! [`crate::rollback_together`] or [`crate::rollback_together_with_store`]
//! and then connects the new branch in height order. A block that fails
//! restores the previous tip the same way. A fork deeper than the configured
//! reorg depth is refused. **That depth is PROVISIONAL B-N6.**
//!
//! Private testnet and local development only.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

use scs_ledger::TreeHasher;

use crate::body::{BlockBody, BLOCK_SIZE_CAP};
use crate::chain::{devnet_coinbase, Chain, ChainError};
use crate::context::{BlockTime, ChainContext, ContextError};
use crate::header::{
    block_id, tx_root_v2, BlockHeader, HeaderError, DEVNET_HEADER_VERSION, HEADER_LEN,
};
use crate::pow::{meets_target, HeaderHasher};
use crate::shielded::{DevnetState, DevnetStateError};
use crate::store::{ChainStoreError, DevnetDisk};
use crate::timestamp::TimestampError;
use crate::uint256::U256;
use crate::ShieldedTx;

/// Most headers one locator reply returns.
///
/// **PROVISIONAL, PQC M2-2.** This is the same cap as the v1 `Headers`
/// message in `scs-p2p` (`MAX_HEADERS`).
pub const HEADER_BATCH: usize = 2_000;

/// Most orphan bodies retained. **PROVISIONAL, PQC M2-2.**
pub const ORPHAN_MAX_BLOCKS: usize = 32;

/// Most bytes of orphan bodies retained. **PROVISIONAL, PQC M2-2.**
pub const ORPHAN_MAX_BYTES: usize = 16 * 1024 * 1024;

/// Most orphan bodies kept for one peer. **PROVISIONAL, PQC M2-2.**
pub const ORPHAN_MAX_PER_PEER: usize = 4;

/// Side-branch headers kept besides the active chain. **PROVISIONAL.**
const SIDE_HEADER_CAP: usize = 1_024;

/// A peer height more than this far above our best header is ignored.
///
/// Stops a claimed `u64::MAX` from pinning [`SyncPhase::HeadersSync`].
const HEIGHT_HORIZON: u64 = 100_000;

/// Locator entries. The first ten steps are one block, then the step doubles.
const LOCATOR_CAP: usize = 64;

/// Where headers-first download is.
///
/// `Idle → HeadersSync → BlocksSync → Synced`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPhase {
    /// No peer has advertised a chain, and this node is still at genesis.
    Idle,
    /// Headers are still missing.
    HeadersSync,
    /// Headers are in, and block bodies are still missing.
    BlocksSync,
    /// The connected tip is the best header this node is willing to follow.
    Synced,
}

impl SyncPhase {
    /// The token `GET /status` prints.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::HeadersSync => "HeadersSync",
            Self::BlocksSync => "BlocksSync",
            Self::Synced => "Synced",
        }
    }
}

/// What happened to a header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAdmit {
    /// The header is new and now in the tree.
    New,
    /// The header was already in the tree. The hasher was not called.
    Duplicate,
}

/// What happened to a block body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ingest {
    /// The header was known and the body was stored.
    Stored,
    /// The header is not known. The body is in the orphan pool, which is
    /// the signal to send `GetHeaders` to that peer.
    Orphan,
    /// The bytes are not a body this node will keep.
    Rejected,
    /// The body does not match the header it claims. The header stays valid.
    Fault,
}

/// Why a sync step did not finish.
#[derive(Debug)]
pub enum SyncError {
    /// The bytes are not a version-1 header.
    Header(HeaderError),
    /// The connected chain refused the block.
    Chain(ChainError),
    /// The in-memory chain and ledger refused the step.
    State(DevnetStateError),
    /// The chain store refused the step.
    Store(ChainStoreError),
    /// Median time or the difficulty context refused the header.
    Context(ContextError),
    /// The timestamp is not after median time, or it is too far ahead.
    Timestamp(TimestampError),
    /// The byte string is not one version-1 header.
    Size(usize),
    /// The header bytes are not the canonical encoding.
    NonCanonical,
    /// The version is not [`DEVNET_HEADER_VERSION`].
    Version(u16),
    /// The parent is not in the tree.
    ParentUnknown,
    /// The height is not the parent's height plus one.
    Height,
    /// The target is not the ASERT target for that parent.
    Target,
    /// The proof-of-work hash does not meet the target.
    ///
    /// **PROVISIONAL B-N5.** The compare is [`crate::meets_target`].
    Pow,
    /// The hasher failed. The tree was not changed.
    Hash(String),
    /// Cumulative work did not fit in 256 bits.
    Work,
    /// This header is on a branch a body already failed, or its parent is.
    InvalidBranch,
    /// The connected tip is not in the header tree.
    UnknownTip,
    /// A reorg needs a body this node has not stored.
    MissingBody,
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header(err) => write!(f, "{err}"),
            Self::Chain(err) => write!(f, "{err}"),
            Self::State(err) => write!(f, "{err}"),
            Self::Store(err) => write!(f, "{err}"),
            Self::Context(err) => write!(f, "{err}"),
            Self::Timestamp(err) => write!(f, "{err}"),
            Self::Size(n) => write!(f, "header is {n} bytes; version 1 is {HEADER_LEN}"),
            Self::NonCanonical => f.write_str("header is not canonical"),
            Self::Version(v) => write!(f, "header version {v} is not the devnet version"),
            Self::ParentUnknown => f.write_str("parent header is not known"),
            Self::Height => f.write_str("header height is not the parent height plus one"),
            Self::Target => f.write_str("header target is not the target this parent requires"),
            Self::Pow => f.write_str("proof-of-work hash does not meet the target"),
            Self::Hash(err) => write!(f, "header hash failed: {err}"),
            Self::Work => f.write_str("cumulative work does not fit"),
            Self::InvalidBranch => f.write_str("header is on a branch that already failed"),
            Self::UnknownTip => f.write_str("connected tip is not in the header tree"),
            Self::MissingBody => f.write_str("reorg is missing a block body"),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<HeaderError> for SyncError {
    fn from(err: HeaderError) -> Self {
        Self::Header(err)
    }
}

impl From<ChainError> for SyncError {
    fn from(err: ChainError) -> Self {
        Self::Chain(err)
    }
}

impl From<ContextError> for SyncError {
    fn from(err: ContextError) -> Self {
        Self::Context(err)
    }
}

impl From<TimestampError> for SyncError {
    fn from(err: TimestampError) -> Self {
        Self::Timestamp(err)
    }
}

impl From<DevnetStateError> for SyncError {
    fn from(err: DevnetStateError) -> Self {
        Self::State(err)
    }
}

impl From<ChainStoreError> for SyncError {
    fn from(err: ChainStoreError) -> Self {
        Self::Store(err)
    }
}

/// Work of one block.
///
/// `floor(2^256 / (target + 1))`. A target of `2^256 - 1` has work 1.
/// **PROVISIONAL B-N18, PQC M2-2.** A tie in cumulative work is not broken
/// here; the header tree keeps the first-seen tip.
///
/// # Errors
///
/// [`SyncError::Work`] when `target + 1` is 1, so the quotient would be
/// `2^256` and does not fit. A zero target is not an ASERT target.
pub fn block_work(target: U256) -> Result<U256, SyncError> {
    match target.checked_add(U256::ONE) {
        None => Ok(U256::ONE),
        Some(denom) => denom.floor_div_pow2_256().ok_or(SyncError::Work),
    }
}

/// The connected chain a reorg moves.
///
/// [`TipChain::rollback_depth`] is the only disconnect. Implementations call
/// [`crate::rollback_together`] or [`crate::rollback_together_with_store`].
pub trait TipChain {
    /// Block id of the connected tip.
    fn tip_id(&self) -> [u8; 32];

    /// Height of the connected tip.
    fn tip_height(&self) -> u64;

    /// Roll back `depth` blocks, or leave the chain where it was.
    ///
    /// # Errors
    ///
    /// The shared reorg limit refuses `depth`, or there is nothing that far
    /// back. **PROVISIONAL B-N6.**
    fn rollback_depth(&mut self, depth: u64) -> Result<(), SyncError>;

    /// Connect `body` on the current tip.
    ///
    /// # Errors
    ///
    /// The header, coinbase, proof of work, or ledger refuses the block.
    /// The tip does not move in that case.
    fn connect_body(
        &mut self,
        body: &BlockBody,
        hasher: &mut dyn HeaderHasher,
        now: u64,
    ) -> Result<[u8; 32], SyncError>;
}

/// Adapts a trait object to [`HeaderHasher`].
struct HasherRef<'a>(&'a mut dyn HeaderHasher);

impl HeaderHasher for HasherRef<'_> {
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String> {
        self.0.hash_header(header)
    }
}

impl<H: TreeHasher + Clone> TipChain for DevnetState<H> {
    fn tip_id(&self) -> [u8; 32] {
        self.chain().tip_id()
    }

    fn tip_height(&self) -> u64 {
        self.chain().tip_height()
    }

    fn rollback_depth(&mut self, depth: u64) -> Result<(), SyncError> {
        // [`DevnetState::disconnect`] calls [`crate::rollback_together`].
        self.disconnect(depth).map_err(SyncError::from)
    }

    fn connect_body(
        &mut self,
        body: &BlockBody,
        hasher: &mut dyn HeaderHasher,
        now: u64,
    ) -> Result<[u8; 32], SyncError> {
        self.connect_block(body, &mut HasherRef(hasher), now)
            .map_err(SyncError::from)
    }
}

impl<H: TreeHasher + Clone> TipChain for DevnetDisk<H> {
    fn tip_id(&self) -> [u8; 32] {
        self.chain().expect("chain store is open").tip_id()
    }

    fn tip_height(&self) -> u64 {
        self.chain().expect("chain store is open").tip_height()
    }

    fn rollback_depth(&mut self, depth: u64) -> Result<(), SyncError> {
        // [`DevnetDisk::disconnect`] calls [`crate::rollback_together_with_store`].
        self.disconnect(depth).map_err(SyncError::from)
    }

    fn connect_body(
        &mut self,
        body: &BlockBody,
        hasher: &mut dyn HeaderHasher,
        now: u64,
    ) -> Result<[u8; 32], SyncError> {
        self.connect_block(body, &mut HasherRef(hasher), now)
            .map_err(SyncError::from)
    }
}

struct HeaderNode {
    header: BlockHeader,
    bytes: Vec<u8>,
    context: ChainContext,
    /// Cumulative work through this header. **PROVISIONAL B-N18.**
    work: U256,
    /// Arrival order. A work tie keeps the smaller value.
    seen: u64,
}

struct HeaderTree {
    nodes: HashMap<[u8; 32], HeaderNode>,
    /// Parent id to the headers that name it. `mark_invalid` walks this
    /// instead of scanning every header.
    children: HashMap<[u8; 32], Vec<[u8; 32]>>,
    best: [u8; 32],
    invalid: HashSet<[u8; 32]>,
    next_seen: u64,
}

enum Plan {
    Keep,
    TooDeep { depth: u64, max: u64 },
    Switch { blocks: Vec<[u8; 32]> },
}

impl HeaderTree {
    fn contains(&self, id: &[u8; 32]) -> bool {
        self.nodes.contains_key(id)
    }

    fn bytes(&self, id: &[u8; 32]) -> Option<&[u8]> {
        self.nodes.get(id).map(|node| node.bytes.as_slice())
    }

    fn work_of(&self, id: &[u8; 32]) -> Option<U256> {
        self.nodes.get(id).map(|node| node.work)
    }

    fn height_of(&self, id: &[u8; 32]) -> Option<u64> {
        self.nodes.get(id).map(|node| node.header.height)
    }

    fn best_chain(&self) -> Vec<[u8; 32]> {
        let mut ids = Vec::new();
        let mut cursor = self.best;
        while let Some(node) = self.nodes.get(&cursor) {
            let height = node.header.height;
            let prev = node.header.prev_id;
            ids.push(cursor);
            if height == 0 {
                break;
            }
            cursor = prev;
        }
        ids.reverse();
        ids
    }

    fn locator(&self) -> Vec<[u8; 32]> {
        let chain = self.best_chain();
        if chain.is_empty() {
            return Vec::new();
        }
        let mut locators = Vec::new();
        let mut step = 1usize;
        let mut height = chain.len() - 1;
        loop {
            locators.push(chain[height]);
            if height == 0 || locators.len() >= LOCATOR_CAP {
                break;
            }
            height = height.saturating_sub(step);
            if locators.len() > 10 {
                step = step.saturating_mul(2);
            }
        }
        locators
    }

    fn headers_from(&self, locators: &[[u8; 32]], stop: [u8; 32]) -> Vec<Vec<u8>> {
        let chain = self.best_chain();
        let position: HashMap<[u8; 32], usize> = chain
            .iter()
            .copied()
            .enumerate()
            .map(|(index, id)| (id, index))
            .collect();
        let start = self.locator_start(locators, &position);
        let mut out = Vec::new();
        for id in chain.iter().skip(start) {
            if out.len() >= HEADER_BATCH {
                break;
            }
            if let Some(node) = self.nodes.get(id) {
                out.push(node.bytes.clone());
            }
            if stop != [0u8; 32] && *id == stop {
                break;
            }
        }
        out
    }

    fn locator_start(&self, locators: &[[u8; 32]], position: &HashMap<[u8; 32], usize>) -> usize {
        for locator in locators {
            let mut cursor = *locator;
            while let Some(node) = self.nodes.get(&cursor) {
                if let Some(index) = position.get(&cursor) {
                    return index.saturating_add(1);
                }
                let height = node.header.height;
                let prev = node.header.prev_id;
                if height == 0 {
                    break;
                }
                cursor = prev;
            }
        }
        0
    }

    fn ancestor(&self, mut id: [u8; 32], back: u64) -> Option<[u8; 32]> {
        for _ in 0..back {
            let node = self.nodes.get(&id)?;
            if node.header.height == 0 {
                return None;
            }
            id = node.header.prev_id;
        }
        Some(id)
    }

    fn plan(&self, active: [u8; 32], max_reorg: u64) -> Plan {
        if self.best == active {
            return Plan::Keep;
        }
        let Some(best_work) = self.work_of(&self.best) else {
            return Plan::Keep;
        };
        let Some(active_work) = self.work_of(&active) else {
            return Plan::Keep;
        };
        if best_work <= active_work {
            return Plan::Keep;
        }
        let Some((down, blocks)) = self.fork_blocks(active, self.best) else {
            return Plan::Keep;
        };
        if down > max_reorg {
            return Plan::TooDeep {
                depth: down,
                max: max_reorg,
            };
        }
        Plan::Switch { blocks }
    }

    /// Blocks on `best` after the fork with `active`, and how many blocks of
    /// `active` sit above that fork.
    fn fork_blocks(&self, active: [u8; 32], best: [u8; 32]) -> Option<(u64, Vec<[u8; 32]>)> {
        let active_path = self.path(active)?;
        let best_path = self.path(best)?;
        let mut shared = 0usize;
        while shared < active_path.len()
            && shared < best_path.len()
            && active_path[shared] == best_path[shared]
        {
            shared += 1;
        }
        if shared == 0 {
            return None;
        }
        let down = u64::try_from(active_path.len() - shared).ok()?;
        let blocks = best_path[shared..].to_vec();
        Some((down, blocks))
    }

    fn path(&self, id: [u8; 32]) -> Option<Vec<[u8; 32]>> {
        let mut ids = Vec::new();
        let mut cursor = id;
        loop {
            let node = self.nodes.get(&cursor)?;
            ids.push(cursor);
            if node.header.height == 0 {
                break;
            }
            cursor = node.header.prev_id;
        }
        ids.reverse();
        Some(ids)
    }

    fn mark_invalid(&mut self, id: [u8; 32]) {
        let mut queue = vec![id];
        while let Some(current) = queue.pop() {
            if !self.invalid.insert(current) {
                continue;
            }
            if let Some(children) = self.children.get(&current) {
                queue.extend(children.iter().copied());
            }
        }
        self.retreat_best();
    }

    /// If `best` was just invalidated, walk parents to the first header that
    /// is still usable. This is the height of that branch, not the map size.
    fn retreat_best(&mut self) {
        let mut cursor = self.best;
        while self.invalid.contains(&cursor) {
            let Some(node) = self.nodes.get(&cursor) else {
                break;
            };
            if node.header.height == 0 {
                break;
            }
            cursor = node.header.prev_id;
        }
        self.best = cursor;
    }

    fn link_child(&mut self, parent: [u8; 32], child: [u8; 32]) {
        self.children.entry(parent).or_default().push(child);
    }
}

struct Orphan {
    peer: u64,
    id: [u8; 32],
    bytes: Vec<u8>,
}

/// Bodies whose headers have not been seen yet.
///
/// Caps, all **PROVISIONAL, PQC M2-2**: [`ORPHAN_MAX_BLOCKS`] bodies,
/// [`ORPHAN_MAX_BYTES`] bytes, and [`ORPHAN_MAX_PER_PEER`] from one peer.
/// An insert that would pass a cap evicts the oldest body that frees a slot,
/// and the pool never exceeds a cap when the insert returns.
#[derive(Default)]
pub struct OrphanPool {
    entries: VecDeque<Orphan>,
    bytes: usize,
}

impl OrphanPool {
    /// How many bodies are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the pool is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Bytes currently held.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Bodies held for `peer`.
    #[must_use]
    pub fn peer_len(&self, peer: u64) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.peer == peer)
            .count()
    }

    /// Store `bytes` for `peer`, evicting if a cap would break.
    ///
    /// A body larger than [`ORPHAN_MAX_BYTES`] is refused. A duplicate id is
    /// refused and nothing is evicted. Returns whether the body was stored.
    pub fn insert(&mut self, peer: u64, id: [u8; 32], bytes: Vec<u8>) -> bool {
        if bytes.len() > ORPHAN_MAX_BYTES {
            return false;
        }
        if self.entries.iter().any(|entry| entry.id == id) {
            return false;
        }
        loop {
            let over_peer = self.peer_len(peer) >= ORPHAN_MAX_PER_PEER;
            let over_blocks = self.entries.len() >= ORPHAN_MAX_BLOCKS;
            let over_bytes = self.bytes.saturating_add(bytes.len()) > ORPHAN_MAX_BYTES;
            if !over_peer && !over_blocks && !over_bytes {
                break;
            }
            let evicted = if over_peer {
                self.evict_peer(peer)
            } else {
                self.evict_oldest()
            };
            if !evicted {
                return false;
            }
        }
        self.bytes = self.bytes.saturating_add(bytes.len());
        self.entries.push_back(Orphan { peer, id, bytes });
        debug_assert!(self.within_caps());
        true
    }

    /// Remove bodies whose ids `known` accepts, oldest first.
    pub fn take_known(&mut self, known: impl Fn(&[u8; 32]) -> bool) -> Vec<Vec<u8>> {
        let mut kept = VecDeque::new();
        let mut ready = Vec::new();
        while let Some(entry) = self.entries.pop_front() {
            if known(&entry.id) {
                self.bytes = self.bytes.saturating_sub(entry.bytes.len());
                ready.push(entry.bytes);
            } else {
                kept.push_back(entry);
            }
        }
        self.entries = kept;
        ready
    }

    fn within_caps(&self) -> bool {
        if self.entries.len() > ORPHAN_MAX_BLOCKS || self.bytes > ORPHAN_MAX_BYTES {
            return false;
        }
        let mut peers: HashMap<u64, usize> = HashMap::new();
        for entry in &self.entries {
            *peers.entry(entry.peer).or_insert(0) += 1;
        }
        peers.values().all(|count| *count <= ORPHAN_MAX_PER_PEER)
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(entry) = self.entries.pop_front() else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(entry.bytes.len());
        true
    }

    fn evict_peer(&mut self, peer: u64) -> bool {
        let Some(index) = self.entries.iter().position(|entry| entry.peer == peer) else {
            return false;
        };
        if let Some(entry) = self.entries.remove(index) {
            self.bytes = self.bytes.saturating_sub(entry.bytes.len());
            true
        } else {
            false
        }
    }
}

/// Header tree plus the bodies and orphan pool a devnet node syncs with.
///
/// **Private testnet only. PQC M2-2.** Fork choice is **PROVISIONAL B-N18**.
/// The reorg limit copied from the chain is **PROVISIONAL B-N6**.
pub struct SyncEngine {
    tree: HeaderTree,
    orphans: OrphanPool,
    bodies: HashMap<[u8; 32], BlockBody>,
    /// Encoded bodies. `GetData` clones the `Arc`, not the bytes.
    encoded: HashMap<[u8; 32], Arc<Vec<u8>>>,
    phase: SyncPhase,
    reorg_refused: bool,
    /// **PROVISIONAL B-N6.** Copied from the chain. Not a consensus constant.
    max_reorg: u64,
    /// Connected tip. `best` only moves along a branch that can be adopted
    /// from here without passing [`Self::max_reorg`].
    active: [u8; 32],
    announced: u64,
    saw_peer: bool,
}

impl SyncEngine {
    /// A tree whose only header is this chain's genesis.
    ///
    /// # Errors
    ///
    /// The genesis context or its work cannot be built.
    pub fn open(chain: &Chain) -> Result<Self, SyncError> {
        let header = *chain.genesis_header();
        let context =
            ChainContext::testnet_genesis(header.timestamp, U256::from_be_bytes(header.target))?;
        let work = block_work(U256::from_be_bytes(header.target))?;
        let id = chain.genesis_id();
        let mut nodes = HashMap::new();
        nodes.insert(
            id,
            HeaderNode {
                bytes: header.encode(),
                header,
                context,
                work,
                seen: 0,
            },
        );
        Ok(Self {
            tree: HeaderTree {
                nodes,
                children: HashMap::new(),
                best: id,
                invalid: HashSet::new(),
                next_seen: 1,
            },
            active: id,
            orphans: OrphanPool::default(),
            bodies: HashMap::new(),
            encoded: HashMap::new(),
            phase: SyncPhase::Idle,
            reorg_refused: false,
            max_reorg: chain.reorg_depth(),
            announced: 0,
            saw_peer: false,
        })
    }

    /// Download phase.
    #[must_use]
    pub fn phase(&self) -> SyncPhase {
        self.phase
    }

    /// A fork deeper than the reorg limit was refused, and the old tip kept.
    ///
    /// **PROVISIONAL B-N6.** `GET /status` prints this flag.
    #[must_use]
    pub fn reorg_refused(&self) -> bool {
        self.reorg_refused
    }

    /// The reorg limit this engine was opened with.
    ///
    /// **PROVISIONAL B-N6.**
    #[must_use]
    pub fn max_reorg_depth(&self) -> u64 {
        self.max_reorg
    }

    /// Best header id under **PROVISIONAL B-N18** fork choice.
    #[must_use]
    pub fn best_id(&self) -> [u8; 32] {
        self.tree.best
    }

    /// Height of [`Self::best_id`].
    #[must_use]
    pub fn best_height(&self) -> u64 {
        self.tree.height_of(&self.tree.best).unwrap_or(0)
    }

    /// Height of `id`, when the tree has that header.
    #[must_use]
    pub fn height_of(&self, id: &[u8; 32]) -> Option<u64> {
        self.tree.height_of(id)
    }

    /// Cumulative work of `id`, when the tree has that header.
    ///
    /// **PROVISIONAL B-N18.**
    #[must_use]
    pub fn work_of(&self, id: &[u8; 32]) -> Option<U256> {
        self.tree.work_of(id)
    }

    /// Cumulative work of the best header, 32 big-endian bytes.
    #[must_use]
    pub fn best_work_bytes(&self) -> [u8; 32] {
        self.tree
            .work_of(&self.tree.best)
            .unwrap_or(U256::ZERO)
            .to_be_bytes()
    }

    /// A peer advertised `height`.
    ///
    /// The phase moves to [`SyncPhase::HeadersSync`] when `height` is above
    /// the best header already stored.
    pub fn note_peer_height(&mut self, height: u64) {
        self.saw_peer = true;
        let cap = self.best_height().saturating_add(HEIGHT_HORIZON);
        if height <= cap {
            self.announced = self.announced.max(height);
        }
        self.refresh(false);
    }

    /// Replace the announced height with the highest credible height still
    /// connected. A peer that leaves must not leave `HeadersSync` pinned.
    pub fn set_live_heights(&mut self, heights: &[u64]) {
        let cap = self.best_height().saturating_add(HEIGHT_HORIZON);
        self.announced = heights
            .iter()
            .copied()
            .filter(|height| *height <= cap)
            .max()
            .unwrap_or(self.best_height());
        let missing = self.phase == SyncPhase::BlocksSync;
        self.refresh(missing);
    }

    /// `height` when it is close enough to our best header to affect phase.
    ///
    /// `None` means the claim is absurd (for example `u64::MAX`) and must not
    /// pin [`SyncPhase::HeadersSync`].
    #[must_use]
    pub fn credible_height(&self, height: u64) -> Option<u64> {
        let cap = self.best_height().saturating_add(HEIGHT_HORIZON);
        if height <= cap {
            Some(height)
        } else {
            None
        }
    }

    /// How many headers are stored.
    #[must_use]
    pub fn header_len(&self) -> usize {
        self.tree.nodes.len()
    }

    /// How many downloaded bodies are stored.
    #[must_use]
    pub fn body_len(&self) -> usize {
        self.bodies.len()
    }

    /// Exponentially spaced block ids from the best header back to genesis.
    ///
    /// The first eleven entries step by one. After that the step doubles.
    /// Genesis is always included when the best chain has it.
    #[must_use]
    pub fn locator(&self) -> Vec<[u8; 32]> {
        self.tree.locator()
    }

    /// Up to [`HEADER_BATCH`] best-chain headers after the first known locator.
    ///
    /// `stop` of 32 zero bytes means "as far as the cap". A non-zero `stop`
    /// that sits on the best chain is included and ends the batch.
    #[must_use]
    pub fn headers_from(&self, locators: &[[u8; 32]], stop: [u8; 32]) -> Vec<Vec<u8>> {
        self.tree.headers_from(locators, stop)
    }

    /// Block id `back` steps behind `id`.
    #[must_use]
    pub fn ancestor(&self, id: [u8; 32], back: u64) -> Option<[u8; 32]> {
        self.tree.ancestor(id, back)
    }

    /// Check `bytes` and, when it passes, store the header.
    ///
    /// The hasher is not called unless checks 1 through 6 have passed.
    /// **The proof-of-work compare is PROVISIONAL B-N5.**
    ///
    /// # Errors
    ///
    /// The first check that fails. [`SyncError::ParentUnknown`] means the
    /// bytes were a header and the parent is simply not here yet.
    pub fn accept_header(
        &mut self,
        bytes: &[u8],
        hasher: &mut dyn HeaderHasher,
        now: u64,
    ) -> Result<HeaderAdmit, SyncError> {
        if !self.screened(bytes, now)? {
            return Ok(HeaderAdmit::Duplicate);
        }
        let pow_hash = hasher.hash_header(bytes).map_err(SyncError::Hash)?;
        self.commit_header(bytes, pow_hash, now)
    }

    /// Cheap header checks, before proof of work.
    ///
    /// `Ok(false)` means the header is already stored. `Ok(true)` means the
    /// caller should hash it and pass the hash to [`Self::commit_header`].
    ///
    /// # Errors
    ///
    /// The first check that fails. [`SyncError::ParentUnknown`] means the
    /// parent is simply not here yet.
    pub fn screened(&self, bytes: &[u8], now: u64) -> Result<bool, SyncError> {
        if bytes.len() != HEADER_LEN {
            return Err(SyncError::Size(bytes.len()));
        }
        let header = BlockHeader::decode(bytes)?;
        if header.encode().as_slice() != bytes {
            return Err(SyncError::NonCanonical);
        }
        if header.version != DEVNET_HEADER_VERSION {
            return Err(SyncError::Version(header.version));
        }
        let id = block_id(bytes);
        if self.tree.contains(&id) {
            return Ok(false);
        }
        if self.tree.invalid.contains(&id) || self.tree.invalid.contains(&header.prev_id) {
            return Err(SyncError::InvalidBranch);
        }
        let Some(parent) = self.tree.nodes.get(&header.prev_id) else {
            return Err(SyncError::ParentUnknown);
        };
        let expected = parent
            .header
            .height
            .checked_add(1)
            .ok_or(SyncError::Height)?;
        if header.height != expected {
            return Err(SyncError::Height);
        }
        parent
            .context
            .check_next(
                BlockTime {
                    height: header.height,
                    timestamp: header.timestamp,
                },
                now,
            )
            .map_err(|err| match err {
                ContextError::Timestamp(inner) => SyncError::Timestamp(inner),
                other => SyncError::Context(other),
            })?;
        if header.target != parent.context.required_target().to_be_bytes() {
            return Err(SyncError::Target);
        }
        Ok(true)
    }

    /// Store a header whose proof-of-work hash was computed off the caller's lock.
    ///
    /// # Errors
    ///
    /// The same errors as [`Self::accept_header`].
    pub fn commit_header(
        &mut self,
        bytes: &[u8],
        pow_hash: [u8; 32],
        now: u64,
    ) -> Result<HeaderAdmit, SyncError> {
        if bytes.len() != HEADER_LEN {
            return Err(SyncError::Size(bytes.len()));
        }
        let header = BlockHeader::decode(bytes)?;
        if header.encode().as_slice() != bytes {
            return Err(SyncError::NonCanonical);
        }
        if header.version != DEVNET_HEADER_VERSION {
            return Err(SyncError::Version(header.version));
        }
        let id = block_id(bytes);
        if self.tree.contains(&id) {
            return Ok(HeaderAdmit::Duplicate);
        }
        if self.tree.invalid.contains(&id) || self.tree.invalid.contains(&header.prev_id) {
            return Err(SyncError::InvalidBranch);
        }
        let Some(parent) = self.tree.nodes.get(&header.prev_id) else {
            return Err(SyncError::ParentUnknown);
        };
        let parent_height = parent.header.height;
        let parent_work = parent.work;
        let parent_context = parent.context.clone();
        let expected = parent_height.checked_add(1).ok_or(SyncError::Height)?;
        if header.height != expected {
            return Err(SyncError::Height);
        }
        parent_context
            .check_next(
                BlockTime {
                    height: header.height,
                    timestamp: header.timestamp,
                },
                now,
            )
            .map_err(|err| match err {
                ContextError::Timestamp(inner) => SyncError::Timestamp(inner),
                other => SyncError::Context(other),
            })?;
        let required = parent_context.required_target();
        if header.target != required.to_be_bytes() {
            return Err(SyncError::Target);
        }
        if !meets_target(&pow_hash, required) {
            return Err(SyncError::Pow);
        }
        let added = block_work(required)?;
        let work = parent_work.checked_add(added).ok_or(SyncError::Work)?;
        let mut context = parent_context;
        context.accept(
            BlockTime {
                height: header.height,
                timestamp: header.timestamp,
            },
            now,
        )?;
        let seen = self.tree.next_seen;
        self.tree.next_seen = self.tree.next_seen.saturating_add(1);
        let prev = header.prev_id;
        self.tree.nodes.insert(
            id,
            HeaderNode {
                header,
                bytes: bytes.to_vec(),
                context,
                work,
                seen,
            },
        );
        self.tree.link_child(prev, id);
        self.consider(id);
        Ok(HeaderAdmit::New)
    }

    /// Move `best` only when `id` can be adopted from the connected tip.
    ///
    /// A heavier fork past [`Self::max_reorg`] sets [`Self::reorg_refused`]
    /// and leaves `best` on the adoptable branch.
    fn consider(&mut self, id: [u8; 32]) {
        let Some(work) = self.tree.work_of(&id) else {
            return;
        };
        let Some((down, _)) = self.tree.fork_blocks(self.active, id) else {
            return;
        };
        let active_work = self.tree.work_of(&self.active).unwrap_or(U256::ZERO);
        if down > self.max_reorg {
            if work > active_work {
                self.reorg_refused = true;
            }
            return;
        }
        let best_work = self.tree.work_of(&self.tree.best).unwrap_or(U256::ZERO);
        let best_seen = self
            .tree
            .nodes
            .get(&self.tree.best)
            .map(|node| node.seen)
            .unwrap_or(u64::MAX);
        let seen = self
            .tree
            .nodes
            .get(&id)
            .map(|node| node.seen)
            .unwrap_or(u64::MAX);
        if work > best_work || (work == best_work && seen < best_seen) {
            self.tree.best = id;
        }
    }

    /// A block that extends `parent` at `now`, with those shielded transactions.
    ///
    /// The header carries the ASERT target and [`tx_root_v2`] of the devnet
    /// coinbase plus `txs`. It is not yet in the tree: pass it to
    /// [`Self::accept_header`].
    ///
    /// # Errors
    ///
    /// `parent` is unknown, or the next height or coinbase cannot be built.
    pub fn propose(
        &self,
        parent: [u8; 32],
        now: u64,
        txs: &[ShieldedTx],
    ) -> Result<BlockBody, SyncError> {
        let node = self
            .tree
            .nodes
            .get(&parent)
            .ok_or(SyncError::ParentUnknown)?;
        let height = node.header.height.checked_add(1).ok_or(SyncError::Height)?;
        let coinbase = devnet_coinbase(height)?;
        let median = node.context.median_time_past();
        let timestamp = if now > median {
            now
        } else {
            median.checked_add(1).ok_or(SyncError::Height)?
        };
        let mut ids = Vec::with_capacity(1 + txs.len());
        ids.push(coinbase.txid());
        for tx in txs {
            ids.push(tx.txid());
        }
        let header = BlockHeader {
            version: DEVNET_HEADER_VERSION,
            height,
            prev_id: parent,
            timestamp,
            target: node.context.required_target().to_be_bytes(),
            nonce: 0,
            tx_root: tx_root_v2(&ids),
        };
        Ok(BlockBody::new(header, coinbase, txs.to_vec()))
    }

    /// Accept the next block on `chain`'s tip and connect it.
    ///
    /// # Errors
    ///
    /// The header or the connected chain refuses the block. A refusal leaves
    /// both as they were, except a header that passed is kept in the tree
    /// even when the body later fails. Callers that need the opposite build
    /// the two steps themselves.
    pub fn extend<C: TipChain>(
        &mut self,
        chain: &mut C,
        hasher: &mut dyn HeaderHasher,
        now: u64,
        txs: &[ShieldedTx],
    ) -> Result<[u8; 32], SyncError> {
        let body = self.propose(chain.tip_id(), now, txs)?;
        self.accept_header(&body.header().encode(), hasher, now)?;
        let id = chain.connect_body(&body, hasher, now)?;
        self.store_body(id, body);
        self.active = chain.tip_id();
        self.prune();
        self.refresh(!self.missing_bodies(&chain.tip_id()).is_empty());
        Ok(id)
    }

    /// The body is the one `header` commits to: size, canonical tx root, and
    /// coinbase height. A mismatch is the sender's fault, not the header's.
    fn body_matches(&self, body: &BlockBody) -> bool {
        if body.encode().len() > BLOCK_SIZE_CAP || body.check_for_connect().is_err() {
            return false;
        }
        if tx_root_v2(&body.tx_ids()) != body.header().tx_root {
            return false;
        }
        if body.coinbase().height() != body.header().height {
            return false;
        }
        self.tree.bytes(&body.header().id()) == Some(body.header().encode().as_slice())
    }

    /// Store `body` once. A second different body for the same header is a fault.
    fn remember_body(&mut self, body: BlockBody) -> Ingest {
        if !self.body_matches(&body) {
            return Ingest::Fault;
        }
        let id = body.header().id();
        if let Some(existing) = self.bodies.get(&id) {
            return if existing.encode() == body.encode() {
                Ingest::Stored
            } else {
                Ingest::Fault
            };
        }
        self.store_body(id, body);
        Ingest::Stored
    }

    fn store_body(&mut self, id: [u8; 32], body: BlockBody) {
        let bytes = Arc::new(body.encode());
        self.bodies.insert(id, body);
        self.encoded.insert(id, bytes);
    }

    /// Remember a body whose header is already in the tree.
    ///
    /// # Errors
    ///
    /// The header is not in the tree, or the body does not match it.
    ///
    /// An already-stored body is kept. A different body for that header is
    /// [`SyncError::NonCanonical`] and does not mark the header invalid.
    pub fn insert_body(&mut self, body: BlockBody) -> Result<(), SyncError> {
        let id = body.header().id();
        if self.tree.invalid.contains(&id) {
            return Err(SyncError::InvalidBranch);
        }
        if !self.tree.contains(&id) {
            return Err(SyncError::ParentUnknown);
        }
        match self.remember_body(body) {
            Ingest::Stored => Ok(()),
            Ingest::Fault => Err(SyncError::NonCanonical),
            Ingest::Orphan | Ingest::Rejected => Err(SyncError::NonCanonical),
        }
    }

    /// Store a network body, or hold it as an orphan when the header is new.
    ///
    /// An [`Ingest::Orphan`] result means the caller should send `GetHeaders`
    /// to `peer`. The pool stays inside its caps.
    pub fn ingest_body(&mut self, peer: u64, bytes: &[u8]) -> Ingest {
        if bytes.len() > BLOCK_SIZE_CAP {
            return Ingest::Fault;
        }
        let Ok(body) = BlockBody::decode(bytes) else {
            return Ingest::Fault;
        };
        let id = body.header().id();
        if self.tree.invalid.contains(&id) || self.tree.invalid.contains(&body.header().prev_id) {
            return Ingest::Rejected;
        }
        if !self.tree.contains(&id) {
            if !self.body_matches_unattached(&body) {
                return Ingest::Fault;
            }
            self.orphans.insert(peer, id, bytes.to_vec());
            return Ingest::Orphan;
        }
        self.remember_body(body)
    }

    /// Size, tx root, and coinbase, before the header is in the tree.
    fn body_matches_unattached(&self, body: &BlockBody) -> bool {
        if body.encode().len() > BLOCK_SIZE_CAP || body.check_for_connect().is_err() {
            return false;
        }
        tx_root_v2(&body.tx_ids()) == body.header().tx_root
            && body.coinbase().height() == body.header().height
    }

    /// Move orphans whose headers have arrived into the body map.
    pub fn adopt_orphans(&mut self) {
        let ready = self.orphans.take_known(|id| self.tree.contains(id));
        for bytes in ready {
            let Ok(body) = BlockBody::decode(&bytes) else {
                continue;
            };
            let _ = self.remember_body(body);
        }
    }

    /// Encoded body, when this node has stored it.
    #[must_use]
    pub fn body_bytes(&self, id: &[u8; 32]) -> Option<Arc<Vec<u8>>> {
        self.encoded.get(id).cloned()
    }

    /// Best-chain block ids after `active` that this node still needs, in
    /// height order. A fork deeper than the reorg limit contributes nothing.
    ///
    /// **The depth limit is PROVISIONAL B-N6.**
    #[must_use]
    pub fn missing_bodies(&self, active: &[u8; 32]) -> Vec<[u8; 32]> {
        let Plan::Switch { blocks } = self.tree.plan(*active, self.max_reorg) else {
            return Vec::new();
        };
        blocks
            .into_iter()
            .filter(|id| !self.bodies.contains_key(id))
            .collect()
    }

    /// The connected tip is `tip`. Fork choice will not chase a side branch
    /// past it.
    pub fn note_connected_tip(&mut self, tip: [u8; 32]) {
        if self.tree.contains(&tip) {
            self.active = tip;
            self.prune();
            let missing = !self.missing_bodies(&tip).is_empty();
            self.refresh(missing);
        }
    }

    /// The header's own commitments failed a consensus check.
    ///
    /// Descendants are invalidated with it. A body that does not match
    /// `tx_root` must not call this.
    pub fn condemn(&mut self, id: [u8; 32]) {
        self.tree.mark_invalid(id);
    }

    /// Connect a heavier header chain, or refuse one that forks too deep.
    ///
    /// Bodies connect in height order. When a body on the new branch fails,
    /// the connected tip is restored through the same rollback entry and the
    /// failing block is marked so the branch is not tried again. A fork
    /// deeper than [`Self::max_reorg_depth`] sets [`Self::reorg_refused`] and
    /// leaves the tip. The refusal is logged.
    ///
    /// # Errors
    ///
    /// The connected tip is not in the tree, a rollback the limit should
    /// have allowed failed, or restoring the old tip failed.
    pub fn drive<C: TipChain>(
        &mut self,
        chain: &mut C,
        hasher: &mut dyn HeaderHasher,
        now: u64,
    ) -> Result<(), SyncError> {
        let active = chain.tip_id();
        if !self.tree.contains(&active) {
            return Err(SyncError::UnknownTip);
        }
        self.active = active;
        match self.tree.plan(active, self.max_reorg) {
            Plan::TooDeep { depth, max } => {
                if !self.reorg_refused {
                    eprintln!(
                        "p2p reorg refused: fork of {depth} blocks is past the provisional reorg depth {max} (B-N6)"
                    );
                }
                self.reorg_refused = true;
            }
            Plan::Switch { blocks } if blocks.iter().all(|id| self.bodies.contains_key(id)) => {
                self.apply_switch(chain, hasher, now, active, &blocks)?;
            }
            Plan::Keep | Plan::Switch { .. } => {}
        }
        self.active = chain.tip_id();
        self.prune();
        let missing = !self.missing_bodies(&chain.tip_id()).is_empty();
        self.refresh(missing);
        Ok(())
    }

    /// Drop side branches that can no longer win, and cap what remains.
    fn prune(&mut self) {
        let active_height = self.tree.height_of(&self.active).unwrap_or(0);
        let floor = active_height.saturating_sub(self.max_reorg);
        let mut keep = HashSet::new();
        for start in [self.active, self.tree.best] {
            let mut cursor = start;
            loop {
                if !keep.insert(cursor) {
                    break;
                }
                let Some(node) = self.tree.nodes.get(&cursor) else {
                    break;
                };
                if node.header.height == 0 {
                    break;
                }
                cursor = node.header.prev_id;
            }
        }
        let stale: Vec<[u8; 32]> = self
            .tree
            .nodes
            .keys()
            .copied()
            .filter(|id| {
                if keep.contains(id) {
                    return false;
                }
                self.tree.height_of(id).unwrap_or(0) <= floor
            })
            .collect();
        for id in stale {
            self.drop_header(id);
        }
        let mut side: Vec<[u8; 32]> = self
            .tree
            .nodes
            .keys()
            .copied()
            .filter(|id| !keep.contains(id))
            .collect();
        if side.len() > SIDE_HEADER_CAP {
            side.sort_by_key(|id| self.tree.height_of(id).unwrap_or(0));
            let overflow = side.len() - SIDE_HEADER_CAP;
            for id in side.into_iter().take(overflow) {
                self.drop_header(id);
            }
        }
    }

    fn drop_header(&mut self, id: [u8; 32]) {
        if id == self.active || id == self.tree.best {
            return;
        }
        self.tree.nodes.remove(&id);
        self.tree.children.remove(&id);
        self.tree.invalid.remove(&id);
        self.bodies.remove(&id);
        self.encoded.remove(&id);
        for children in self.tree.children.values_mut() {
            children.retain(|child| *child != id);
        }
    }

    fn apply_switch<C: TipChain>(
        &mut self,
        chain: &mut C,
        hasher: &mut dyn HeaderHasher,
        now: u64,
        active: [u8; 32],
        blocks: &[[u8; 32]],
    ) -> Result<(), SyncError> {
        if blocks.is_empty() {
            return Ok(());
        }
        let fork = self
            .tree
            .nodes
            .get(&blocks[0])
            .map(|node| node.header.prev_id)
            .ok_or(SyncError::UnknownTip)?;
        let old = if fork == active {
            Vec::new()
        } else {
            self.bodies_between(fork, active)?
        };
        let depth = u64::try_from(old.len()).map_err(|_| SyncError::Height)?;
        chain.rollback_depth(depth)?;
        let mut applied = 0u64;
        let mut failed: Option<([u8; 32], SyncError)> = None;
        for id in blocks {
            let body = self.bodies.get(id).cloned().ok_or(SyncError::MissingBody)?;
            match chain.connect_body(&body, hasher, now) {
                Ok(_) => applied += 1,
                Err(err) => {
                    failed = Some((*id, err));
                    break;
                }
            }
        }
        if let Some((bad, err)) = failed {
            if applied > 0 {
                chain.rollback_depth(applied)?;
            }
            for body in &old {
                chain.connect_body(body, hasher, now)?;
            }
            // A hasher or disk failure is not a consensus refusal. The header
            // stays usable so a later attempt can connect it.
            if !transient_connect(&err) {
                self.tree.mark_invalid(bad);
            }
            return Ok(());
        }
        Ok(())
    }

    fn bodies_between(&self, fork: [u8; 32], tip: [u8; 32]) -> Result<Vec<BlockBody>, SyncError> {
        let mut ids = Vec::new();
        let mut cursor = tip;
        while cursor != fork {
            ids.push(cursor);
            let node = self.tree.nodes.get(&cursor).ok_or(SyncError::UnknownTip)?;
            if node.header.height == 0 {
                return Err(SyncError::UnknownTip);
            }
            cursor = node.header.prev_id;
        }
        ids.reverse();
        let mut bodies = Vec::with_capacity(ids.len());
        for id in ids {
            bodies.push(
                self.bodies
                    .get(&id)
                    .cloned()
                    .ok_or(SyncError::MissingBody)?,
            );
        }
        Ok(bodies)
    }

    fn refresh(&mut self, missing_bodies: bool) {
        self.phase = if self.announced > self.best_height() {
            SyncPhase::HeadersSync
        } else if missing_bodies {
            SyncPhase::BlocksSync
        } else if self.saw_peer || self.best_height() > 0 {
            SyncPhase::Synced
        } else {
            SyncPhase::Idle
        };
    }
}

/// A hasher or disk failure can be retried. A consensus refusal cannot.
fn transient_connect(err: &SyncError) -> bool {
    match err {
        SyncError::Hash(_)
        | SyncError::Chain(ChainError::Hash(_))
        | SyncError::State(DevnetStateError::Chain(ChainError::Hash(_)))
        | SyncError::Store(ChainStoreError::Io(_) | ChainStoreError::Closed)
        | SyncError::Store(ChainStoreError::Chain(ChainError::Hash(_))) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;
    use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, NoteCommitment, Nullifier, Spend};

    use super::*;
    use crate::shielded::ProvisionalDevnetTree;
    use crate::ChainParams;

    const GENESIS: u64 = 1_700_000_000;
    const NOW: u64 = GENESIS + 50_000;

    struct ZeroHash;

    impl HeaderHasher for ZeroHash {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            Ok([0u8; 32])
        }
    }

    struct Counting {
        calls: u32,
    }

    impl HeaderHasher for Counting {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            self.calls += 1;
            Ok([0u8; 32])
        }
    }

    fn ledger_params(reorg: u64) -> LedgerParams {
        LedgerParams {
            tree_depth: 8,
            anchors: AnchorRule { max_age: None },
            max_reorg_depth: reorg,
            coinbase_maturity: 60,
        }
    }

    fn open_state(reorg: u64) -> (SyncEngine, DevnetState<ProvisionalDevnetTree>) {
        let mut state =
            DevnetState::open(GENESIS, ProvisionalDevnetTree, ledger_params(reorg), reorg)
                .expect("state");
        state
            .apply_genesis(BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            })
            .expect("genesis");
        let engine = SyncEngine::open(state.chain()).expect("engine");
        (engine, state)
    }

    fn diverge(body: BlockBody) -> BlockBody {
        let mut header = *body.header();
        header.nonce = 7;
        BlockBody::new(header, body.coinbase().clone(), body.txs().to_vec())
    }

    fn pull(
        src: &SyncEngine,
        dst: &mut SyncEngine,
        chain: &mut DevnetState<ProvisionalDevnetTree>,
        hasher: &mut ZeroHash,
    ) {
        for _ in 0..4 {
            let headers = src.headers_from(&dst.locator(), [0u8; 32]);
            let mut fresh = false;
            for header in &headers {
                match dst.accept_header(header, hasher, NOW) {
                    Ok(HeaderAdmit::New) => fresh = true,
                    Ok(HeaderAdmit::Duplicate) => {}
                    Err(SyncError::InvalidBranch) => {}
                    Err(err) => panic!("header: {err}"),
                }
            }
            if !fresh {
                break;
            }
        }
        dst.adopt_orphans();
        for _ in 0..8 {
            let missing = dst.missing_bodies(&chain.tip_id());
            if missing.is_empty() {
                break;
            }
            for id in missing {
                let bytes = src.body_bytes(&id).expect("source body");
                assert_eq!(dst.ingest_body(1, &bytes), Ingest::Stored);
            }
            dst.drive(chain, hasher, NOW).expect("drive");
        }
        dst.drive(chain, hasher, NOW).expect("drive");
    }

    #[test]
    fn a_bad_target_or_timestamp_does_not_hash() {
        let (mut engine, _state) = open_state(4);
        let body = engine.propose(engine.best_id(), NOW, &[]).expect("propose");
        let mut counter = Counting { calls: 0 };
        let mut bad_target = *body.header();
        bad_target.target = U256::from_u64(2).to_be_bytes();
        let err = engine
            .accept_header(&bad_target.encode(), &mut counter, NOW)
            .expect_err("target");
        assert!(matches!(err, SyncError::Target));
        assert_eq!(counter.calls, 0);

        let mut bad_time = *body.header();
        bad_time.timestamp = GENESIS;
        let err = engine
            .accept_header(&bad_time.encode(), &mut counter, NOW)
            .expect_err("time");
        assert!(matches!(err, SyncError::Timestamp(_)));
        assert_eq!(counter.calls, 0);

        engine
            .accept_header(&body.header().encode(), &mut counter, NOW)
            .expect("good header");
        assert_eq!(counter.calls, 1);
    }

    #[test]
    fn equal_work_keeps_the_first_seen_tip() {
        let (mut engine, _state) = open_state(4);
        let body = engine.propose(engine.best_id(), NOW, &[]).expect("propose");
        let mut hasher = ZeroHash;
        engine
            .accept_header(&body.header().encode(), &mut hasher, NOW)
            .expect("first");
        let first = body.header().id();
        let mut second = *body.header();
        second.nonce = 1;
        engine
            .accept_header(&second.encode(), &mut hasher, NOW)
            .expect("second");
        assert_eq!(engine.best_id(), first);
        assert_eq!(engine.work_of(&first), engine.work_of(&second.id()));
    }

    #[test]
    fn locator_steps_back_to_genesis() {
        let (mut engine, mut state) = open_state(4);
        let mut hasher = ZeroHash;
        for _ in 0..20 {
            engine
                .extend(&mut state, &mut hasher, NOW, &[])
                .expect("extend");
        }
        let locator = engine.locator();
        assert_eq!(locator[0], engine.best_id());
        assert_eq!(
            *locator.last().expect("genesis"),
            state.chain().genesis_id()
        );
        assert!(locator.len() > 11);
        let parent = engine.ancestor(engine.best_id(), 1).expect("parent");
        assert_eq!(locator[1], parent);
    }

    #[test]
    fn forks_of_one_five_and_the_reorg_limit_converge_and_one_past_it_is_refused() {
        for (depth, max, switches) in [
            (1u64, 8u64, true),
            (5, 8, true),
            (8, 8, true),
            (9, 8, false),
        ] {
            let (mut left_engine, mut left) = open_state(max);
            let (mut right_engine, mut right) = open_state(max);
            let mut hasher = ZeroHash;
            for _ in 0..3 {
                left_engine
                    .extend(&mut left, &mut hasher, NOW, &[])
                    .expect("stem");
            }
            pull(&left_engine, &mut right_engine, &mut right, &mut hasher);
            for _ in 0..depth {
                left_engine
                    .extend(&mut left, &mut hasher, NOW, &[])
                    .expect("main");
            }
            pull(&left_engine, &mut right_engine, &mut right, &mut hasher);
            let main_tip = left.chain().tip_id();
            assert_eq!(right.chain().tip_id(), main_tip);
            let fork = left_engine.ancestor(main_tip, depth).expect("fork");
            let mut parent = fork;
            for _ in 0..(depth + 1) {
                let body = diverge(left_engine.propose(parent, NOW, &[]).expect("side"));
                left_engine
                    .accept_header(&body.header().encode(), &mut hasher, NOW)
                    .expect("side header");
                left_engine.insert_body(body.clone()).expect("side body");
                right_engine
                    .accept_header(&body.header().encode(), &mut hasher, NOW)
                    .expect("side header on the peer");
                right_engine
                    .insert_body(body.clone())
                    .expect("side body on the peer");
                parent = body.header().id();
            }
            left_engine
                .drive(&mut left, &mut hasher, NOW)
                .expect("left drive");
            pull(&left_engine, &mut right_engine, &mut right, &mut hasher);
            if switches {
                assert_eq!(left.chain().tip_id(), parent);
                assert_eq!(right.chain().tip_id(), parent);
                assert!(!left_engine.reorg_refused());
                assert!(!right_engine.reorg_refused());
                assert_eq!(left.ledger().root(), right.ledger().root());
                assert_eq!(
                    left.ledger().spent_nullifiers(),
                    right.ledger().spent_nullifiers()
                );
            } else {
                assert_eq!(left.chain().tip_id(), main_tip);
                assert_eq!(right.chain().tip_id(), main_tip);
                assert!(left_engine.reorg_refused());
                assert!(right_engine.reorg_refused());
                assert_eq!(left_engine.phase(), SyncPhase::Synced);
            }
        }
    }

    #[test]
    fn an_invalid_side_block_restores_the_chain_ledger_and_store() {
        let dir = Temp::new("bad-side");
        let mut hasher = ZeroHash;
        let mut disk = DevnetDisk::open(
            &dir.path,
            ProvisionalDevnetTree,
            ledger_params(8),
            ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
            BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            },
            &mut hasher,
        )
        .expect("disk");
        let mut engine = SyncEngine::open(disk.chain().expect("open")).expect("engine");
        let anchor = disk.ledger().expect("open").root();
        let tx = ShieldedTx::new(
            vec![Spend {
                nullifier: Nullifier::from_bytes([9; 32]),
                anchor,
            }],
            vec![NoteCommitment::from_bytes([8; 32])],
        )
        .expect("tx");
        engine
            .extend(&mut disk, &mut hasher, NOW, &[tx])
            .expect("shielded");
        for _ in 0..3 {
            engine
                .extend(&mut disk, &mut hasher, NOW, &[])
                .expect("main");
        }
        let before = snapshot(&disk);
        let fork = engine.ancestor(before.id, 2).expect("fork");
        let mut parent = fork;
        for index in 0..3 {
            let txs;
            let distinct = if index == 1 {
                let again = ShieldedTx::new(
                    vec![Spend {
                        nullifier: Nullifier::from_bytes([9; 32]),
                        anchor,
                    }],
                    vec![NoteCommitment::from_bytes([4; 32])],
                )
                .expect("spent again");
                txs = vec![again];
                diverge(engine.propose(parent, NOW, &txs).expect("side"))
            } else {
                diverge(engine.propose(parent, NOW, &[]).expect("side"))
            };
            engine
                .accept_header(&distinct.header().encode(), &mut hasher, NOW)
                .expect("side header");
            engine.insert_body(distinct.clone()).expect("store side");
            parent = distinct.header().id();
        }
        engine.drive(&mut disk, &mut hasher, NOW).expect("drive");
        assert_eq!(snapshot(&disk), before);
        assert!(!engine.reorg_refused());
        engine.drive(&mut disk, &mut hasher, NOW).expect("again");
        assert_eq!(snapshot(&disk), before);
        drop(disk);
        let disk = DevnetDisk::open(
            &dir.path,
            ProvisionalDevnetTree,
            ledger_params(8),
            ChainParams::devnet_only(GENESIS).with_reorg_depth(8),
            BlockDelta {
                height: 0,
                spends: Vec::new(),
                commitments: Vec::new(),
                coinbase: Vec::new(),
            },
            &mut hasher,
        )
        .expect("reopen");
        assert_eq!(snapshot(&disk), before);
    }

    #[test]
    fn a_mismatched_body_does_not_poison_the_honest_header() {
        let (mut engine, mut chain) = open_state(8);
        let mut hasher = ZeroHash;
        let honest = engine
            .propose(chain.chain().tip_id(), NOW, &[])
            .expect("honest");
        engine
            .accept_header(&honest.header().encode(), &mut hasher, NOW)
            .expect("header");
        let evil_tx = ShieldedTx::new(
            vec![Spend {
                nullifier: Nullifier::from_bytes([1; 32]),
                anchor: chain.ledger().root(),
            }],
            vec![NoteCommitment::from_bytes([2; 32])],
        )
        .expect("tx");
        let evil = BlockBody::new(*honest.header(), honest.coinbase().clone(), vec![evil_tx]);
        assert_eq!(engine.ingest_body(9, &evil.encode()), Ingest::Fault);
        engine.insert_body(honest.clone()).expect("honest body");
        engine.drive(&mut chain, &mut hasher, NOW).expect("drive");
        assert_eq!(chain.chain().tip_id(), honest.header().id());
    }

    #[test]
    fn a_refused_deep_fork_does_not_stall_the_active_chain() {
        let (mut engine, mut chain) = open_state(4);
        let mut hasher = ZeroHash;
        for _ in 0..6 {
            engine
                .extend(&mut chain, &mut hasher, NOW, &[])
                .expect("stem");
        }
        let fork = engine.ancestor(chain.chain().tip_id(), 6).expect("fork");
        let mut parent = fork;
        for _ in 0..8 {
            let body = diverge(engine.propose(parent, NOW, &[]).expect("side"));
            engine
                .accept_header(&body.header().encode(), &mut hasher, NOW)
                .expect("side header");
            engine.insert_body(body.clone()).expect("side body");
            parent = body.header().id();
        }
        engine.drive(&mut chain, &mut hasher, NOW).expect("refuse");
        assert!(engine.reorg_refused());
        let tip = chain.chain().tip_height();
        engine
            .extend(&mut chain, &mut hasher, NOW, &[])
            .expect("honest extension");
        assert_eq!(chain.chain().tip_height(), tip + 1);
        assert_eq!(engine.phase(), SyncPhase::Synced);
    }

    #[test]
    fn side_headers_behind_the_reorg_window_are_pruned() {
        let (mut engine, mut chain) = open_state(4);
        let mut hasher = ZeroHash;
        for _ in 0..12 {
            engine
                .extend(&mut chain, &mut hasher, NOW, &[])
                .expect("main");
        }
        let genesis = engine
            .ancestor(chain.chain().tip_id(), chain.chain().tip_height())
            .expect("genesis");
        for nonce in 1..40u32 {
            let drafted = engine.propose(genesis, NOW, &[]).expect("side");
            let mut header = *drafted.header();
            header.nonce = nonce;
            let body = BlockBody::new(header, drafted.coinbase().clone(), Vec::new());
            engine
                .accept_header(&body.header().encode(), &mut hasher, NOW)
                .expect("side header");
        }
        let before = engine.header_len();
        assert!(before > 20, "side headers stored: {before}");
        engine.drive(&mut chain, &mut hasher, NOW).expect("prune");
        assert!(engine.header_len() <= 13, "headers {}", engine.header_len());
        assert!(engine.body_len() <= 13);
    }

    #[test]
    fn a_max_height_claim_does_not_pin_headers_sync() {
        let (mut engine, mut chain) = open_state(8);
        let mut hasher = ZeroHash;
        engine
            .extend(&mut chain, &mut hasher, NOW, &[])
            .expect("block");
        engine.note_peer_height(u64::MAX);
        assert_ne!(engine.phase(), SyncPhase::HeadersSync);
        assert!(engine.credible_height(u64::MAX).is_none());
    }

    #[test]
    fn a_departed_peer_does_not_leave_headers_sync_pinned() {
        let (mut engine, _) = open_state(8);
        engine.note_peer_height(engine.best_height() + 99_999);
        assert_eq!(engine.phase(), SyncPhase::HeadersSync);
        engine.set_live_heights(&[]);
        assert_ne!(engine.phase(), SyncPhase::HeadersSync);
    }

    struct FailOnce {
        left: u32,
    }

    impl HeaderHasher for FailOnce {
        fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
            if self.left > 0 {
                self.left -= 1;
                return Err("hasher busy".to_string());
            }
            Ok([0u8; 32])
        }
    }

    #[test]
    fn a_transient_hasher_error_does_not_burn_the_header() {
        let (mut engine, mut state) = open_state(8);
        let mut good = ZeroHash;
        let body = engine
            .propose(state.chain().tip_id(), NOW, &[])
            .expect("propose");
        engine
            .accept_header(&body.header().encode(), &mut good, NOW)
            .expect("header");
        engine.insert_body(body.clone()).expect("body");
        let id = body.header().id();
        let mut flaky = FailOnce { left: 1 };
        engine
            .drive(&mut state, &mut flaky, NOW)
            .expect("retry later");
        assert!(
            !engine.tree.invalid.contains(&id),
            "a hasher failure is not a consensus refusal"
        );
        assert_ne!(state.chain().tip_id(), id);
        engine.drive(&mut state, &mut flaky, NOW).expect("connect");
        assert_eq!(state.chain().tip_id(), id);
        assert_eq!(flaky.left, 0);
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct Snap {
        id: [u8; 32],
        height: u64,
        work: U256,
        root: [u8; 32],
        digest: [u8; 32],
        nullifiers: Vec<Nullifier>,
    }

    fn snapshot(disk: &DevnetDisk<ProvisionalDevnetTree>) -> Snap {
        Snap {
            id: disk.chain().expect("open").tip_id(),
            height: disk.chain().expect("open").tip_height(),
            work: disk.cumulative_work().expect("open"),
            root: *disk.ledger().expect("open").root().as_bytes(),
            digest: disk.ledger().expect("open").state_digest(),
            nullifiers: disk.ledger().expect("open").spent_nullifiers(),
        }
    }

    struct Temp {
        path: PathBuf,
    }

    impl Temp {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("scs-sync-{tag}-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&path).expect("mkdir");
            Self { path }
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn a_thousand_orphans_never_pass_the_caps() {
        let mut pool = OrphanPool::default();
        for index in 0..1_000 {
            let peer = u64::try_from(index % 50).unwrap_or(0);
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            assert!(pool.insert(peer, id, vec![1u8; 1024]));
            assert!(pool.within_caps());
        }
        assert!(pool.len() <= ORPHAN_MAX_BLOCKS);
        assert!(pool.bytes() <= ORPHAN_MAX_BYTES);
        for peer in 0..50 {
            assert!(pool.peer_len(peer) <= ORPHAN_MAX_PER_PEER);
        }

        let mut one = OrphanPool::default();
        for index in 0..1_000 {
            let mut id = [1u8; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            one.insert(3, id, vec![2u8; 64]);
            assert!(one.peer_len(3) <= ORPHAN_MAX_PER_PEER);
            assert!(one.within_caps());
        }
        assert!(one.len() <= ORPHAN_MAX_PER_PEER);

        let mut wide = OrphanPool::default();
        for index in 0..1_000 {
            let mut id = [2u8; 32];
            id[..8].copy_from_slice(&(index as u64).to_le_bytes());
            wide.insert(
                u64::try_from(index).unwrap_or(0),
                id,
                vec![3u8; 1024 * 1024],
            );
            assert!(wide.within_caps());
        }
        assert!(wide.bytes() <= ORPHAN_MAX_BYTES);
        assert!(wide.len() <= ORPHAN_MAX_BYTES / (1024 * 1024));
        assert!(!wide.insert(0, [9u8; 32], vec![0u8; ORPHAN_MAX_BYTES + 1]));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn random_orphan_floods_stay_inside_the_caps(
            ops in proptest::collection::vec((0u8..40u8, 1usize..4096), 1000)
        ) {
            let mut pool = OrphanPool::default();
            for (index, (peer, size)) in ops.into_iter().enumerate() {
                let mut id = [0u8; 32];
                let n = index as u64;
                id[..8].copy_from_slice(&n.to_le_bytes());
                pool.insert(u64::from(peer), id, vec![4u8; size]);
                prop_assert!(pool.within_caps());
            }
        }
    }
}
