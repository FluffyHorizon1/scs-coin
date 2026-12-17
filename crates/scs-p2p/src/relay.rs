//! Block inventory relay for the private devnet.
//!
//! **PQC M2-3. PROVISIONAL.** A new best-chain tip is announced as
//! `Inv(Block, id)`. Compact blocks in the BIP-152 style are out of scope.
//!
//! The known-inventory set, the recently-rejected cache, and the per-peer
//! proof-of-work budget are caps, not consensus parameters. A body that does
//! not match the header it names is not entered in the rejected cache.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Instant;

/// Block ids remembered per peer. **PROVISIONAL.**
pub const KNOWN_CAP: usize = 4_096;

/// Block ids that failed a check the header commits to. **PROVISIONAL.**
pub const REJECTED_CAP: usize = 4_096;

/// Proof-of-work hashes one peer may cause in a burst. **PROVISIONAL.**
///
/// Large enough for one headers-first batch on the devnet, and small enough
/// that a flood of tens of thousands of headers stops hashing.
pub const POW_BUDGET: u32 = 1_024;

/// Hashes restored per second after a burst. **PROVISIONAL.**
pub const POW_REFILL_PER_SEC: u32 = 8;

struct Ring {
    order: VecDeque<[u8; 32]>,
    set: HashSet<[u8; 32]>,
    cap: usize,
}

impl Ring {
    fn new(cap: usize) -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
            cap,
        }
    }

    fn contains(&self, id: &[u8; 32]) -> bool {
        self.set.contains(id)
    }

    fn insert(&mut self, id: [u8; 32]) {
        if !self.set.insert(id) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }
}

struct Meter {
    tokens: u32,
    at: Instant,
}

/// Per-peer known ids, a global rejected cache, and the proof-of-work budget.
pub struct RelayBook {
    known: HashMap<u64, Ring>,
    rejected: Ring,
    meters: HashMap<u64, Meter>,
    capacity: u32,
    /// Peers that exhausted the proof-of-work budget.
    penalties: HashMap<u64, u32>,
    out: VecDeque<(u64, [u8; 32])>,
}

impl RelayBook {
    pub fn new(capacity: u32) -> Self {
        Self {
            known: HashMap::new(),
            rejected: Ring::new(REJECTED_CAP),
            meters: HashMap::new(),
            capacity: capacity.max(1),
            penalties: HashMap::new(),
            out: VecDeque::new(),
        }
    }

    pub fn knows(&self, peer: u64, id: &[u8; 32]) -> bool {
        self.known.get(&peer).is_some_and(|ring| ring.contains(id))
    }

    pub fn note(&mut self, peer: u64, id: [u8; 32]) {
        self.known
            .entry(peer)
            .or_insert_with(|| Ring::new(KNOWN_CAP))
            .insert(id);
    }

    pub fn forget_peer(&mut self, peer: u64) {
        self.known.remove(&peer);
        self.meters.remove(&peer);
    }

    pub fn is_rejected(&self, id: &[u8; 32]) -> bool {
        self.rejected.contains(id)
    }

    /// Remember a failure the header itself commits to.
    pub fn reject(&mut self, id: [u8; 32]) {
        self.rejected.insert(id);
    }

    /// Spend one proof-of-work hash for `peer`.
    ///
    /// `false` means the budget is empty. The caller must not hash, and the
    /// peer is penalised.
    pub fn allow_pow(&mut self, peer: u64, now: Instant) -> bool {
        let capacity = self.capacity;
        let meter = self.meters.entry(peer).or_insert(Meter {
            tokens: capacity,
            at: now,
        });
        let elapsed =
            u32::try_from(now.saturating_duration_since(meter.at).as_millis()).unwrap_or(u32::MAX);
        let add = elapsed.saturating_mul(POW_REFILL_PER_SEC) / 1_000;
        if add > 0 {
            meter.tokens = meter.tokens.saturating_add(add).min(capacity);
            meter.at = now;
        }
        if meter.tokens == 0 {
            *self.penalties.entry(peer).or_default() += 1;
            return false;
        }
        meter.tokens -= 1;
        true
    }

    pub fn penalty(&self, peer: u64) -> u32 {
        self.penalties.get(&peer).copied().unwrap_or(0)
    }

    pub fn set_capacity(&mut self, capacity: u32) {
        self.capacity = capacity.max(1);
    }

    /// Queue `Inv` for peers that do not already know `id`.
    ///
    /// `except` is the peer the block came from. A side branch is not passed
    /// here: the caller only announces a block that is the connected tip.
    pub fn announce(
        &mut self,
        peers: impl IntoIterator<Item = u64>,
        id: [u8; 32],
        except: Option<u64>,
    ) {
        for peer in peers {
            if Some(peer) == except || self.knows(peer, &id) {
                continue;
            }
            self.note(peer, id);
            self.out.push_back((peer, id));
        }
    }

    pub fn drain(&mut self) -> Vec<(u64, [u8; 32])> {
        self.out.drain(..).collect()
    }
}
