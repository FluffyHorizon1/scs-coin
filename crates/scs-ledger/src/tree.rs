//! Append-only note-commitment tree.
//!
//! A fixed-depth binary Merkle tree whose leaves are filled left to right;
//! leaves not yet filled hold [`TreeHasher::empty_leaf`]. The tree keeps one
//! node per level (the "frontier"), so appending and computing the root are
//! both `O(depth)` and the state is `depth × 32` bytes. This is the
//! incremental tree of the Ethereum deposit contract and of Zcash.
//!
//! The hash is a parameter. The in-circuit hash (Poseidon2 or a
//! conservative hash) is not decided (ADR 0010), and the tree must use the
//! circuit's hash, so this crate does not pick one. The prototype transfer
//! AIR in `research/pq-bakeoff/transfer-air` is this tree with a zero empty
//! leaf and a level-independent compression.

/// The tree's hash. Must match the circuit's membership check exactly.
pub trait TreeHasher {
    /// A stable name for the hash and its parameters. It is bound into the
    /// journal header, so a journal written under one hash is never replayed
    /// under another.
    const ID: &'static [u8];

    /// The value of a leaf that holds no note.
    fn empty_leaf(&self) -> [u8; 32];

    /// The parent of `left` and `right`, where `level` 0 combines two
    /// leaves. A hasher that does not separate levels ignores it.
    fn combine(&self, level: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32];

    /// The one encoding of `bytes` this hash accepts, or `None` when
    /// `bytes` is not an encoding of a digest at all.
    ///
    /// A hash whose digest is the raw 32 bytes returns `Some(*bytes)` for
    /// every input: there is only one encoding. A hash whose digest is
    /// field elements must return the one canonical limb encoding, which
    /// may be a different byte string, and `canonicalize` of that result
    /// must be the result again. Returning `Some(*bytes)` for every input
    /// on a field-element hash would turn the nullifier check off. A
    /// production hasher of that kind must pass the same checks as
    /// `field_limb_aliases_collapse_and_canonicalize_is_idempotent`.
    /// The ledger stores and looks up the canonical form, and rejects a
    /// block that carries any other encoding.
    fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]>;

    /// Whether `bytes` is already the canonical encoding.
    fn is_canonical(&self, bytes: &[u8; 32]) -> bool {
        matches!(self.canonicalize(bytes), Some(canon) if canon == *bytes)
    }
}

/// The deepest tree supported: the leaf count must fit a `u64`.
pub const MAX_DEPTH: u8 = 63;

/// Errors from the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// Depth 0 or above [`MAX_DEPTH`].
    InvalidDepth(u8),
    /// Every leaf is filled.
    Full,
    /// A snapshot from a tree of a different depth.
    SnapshotDepth,
}

/// The tree's state at one moment, for rolling a block back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeSnapshot {
    size: u64,
    frontier: Vec<[u8; 32]>,
}

impl TreeSnapshot {
    /// Leaf count at the snapshot.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }
}

/// An append-only commitment tree of fixed depth.
#[derive(Clone, Debug)]
pub struct CommitmentTree<H> {
    hasher: H,
    depth: u8,
    size: u64,
    /// `frontier[l]` is the most recent left node at level `l` that is
    /// still waiting for its right sibling. `frontier[depth]` is the root
    /// once the tree is full.
    frontier: Vec<[u8; 32]>,
    /// `empty[l]` is the root of an empty subtree of height `l`.
    empty: Vec<[u8; 32]>,
}

impl<H: TreeHasher> CommitmentTree<H> {
    /// An empty tree of `depth` levels (capacity `2^depth` leaves).
    ///
    /// # Errors
    ///
    /// [`TreeError::InvalidDepth`] for depth 0 or above [`MAX_DEPTH`].
    pub fn new(hasher: H, depth: u8) -> Result<Self, TreeError> {
        if depth == 0 || depth > MAX_DEPTH {
            return Err(TreeError::InvalidDepth(depth));
        }
        let mut empty = Vec::with_capacity(usize::from(depth) + 1);
        empty.push(hasher.empty_leaf());
        for level in 0..depth {
            let below = empty[usize::from(level)];
            empty.push(hasher.combine(level, &below, &below));
        }
        Ok(Self {
            hasher,
            depth,
            size: 0,
            frontier: vec![[0u8; 32]; usize::from(depth) + 1],
            empty,
        })
    }

    /// Levels.
    #[must_use]
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// Filled leaves.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Total leaves.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        1u64 << self.depth
    }

    /// [`TreeHasher::canonicalize`] for this tree's hash.
    #[must_use]
    pub fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
        self.hasher.canonicalize(bytes)
    }

    /// Append `leaf` and return its position.
    ///
    /// # Errors
    ///
    /// [`TreeError::Full`] when every leaf is filled. The tree is unchanged.
    pub fn append(&mut self, leaf: [u8; 32]) -> Result<u64, TreeError> {
        if self.size == self.capacity() {
            return Err(TreeError::Full);
        }
        let position = self.size;
        let mut node = leaf;
        let mut index = position;
        // At `level == depth` the index is always 0, because the position
        // is below the capacity, so the loop always stores `node`.
        for level in 0..=self.depth {
            let l = usize::from(level);
            if index & 1 == 0 {
                self.frontier[l] = node;
                break;
            }
            node = self.hasher.combine(level, &self.frontier[l], &node);
            index >>= 1;
        }
        self.size += 1;
        Ok(position)
    }

    /// The current root.
    #[must_use]
    pub fn root(&self) -> [u8; 32] {
        if self.size == self.capacity() {
            return self.frontier[usize::from(self.depth)];
        }
        let mut node = self.empty[0];
        let mut index = self.size;
        for level in 0..self.depth {
            let l = usize::from(level);
            node = if index & 1 == 1 {
                self.hasher.combine(level, &self.frontier[l], &node)
            } else {
                self.hasher.combine(level, &node, &self.empty[l])
            };
            index >>= 1;
        }
        node
    }

    /// Record the current state.
    #[must_use]
    pub fn snapshot(&self) -> TreeSnapshot {
        TreeSnapshot {
            size: self.size,
            frontier: self.frontier.clone(),
        }
    }

    /// Return to a recorded state.
    ///
    /// # Errors
    ///
    /// [`TreeError::SnapshotDepth`] for a snapshot from a tree of another
    /// depth. The tree is unchanged.
    pub fn restore(&mut self, snapshot: TreeSnapshot) -> Result<(), TreeError> {
        if snapshot.frontier.len() != usize::from(self.depth) + 1 || snapshot.size > self.capacity()
        {
            return Err(TreeError::SnapshotDepth);
        }
        self.size = snapshot.size;
        self.frontier = snapshot.frontier;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{CommitmentTree, TreeError, TreeHasher};

    /// SHA3 with level separation. A test hash only.
    #[derive(Clone, Debug)]
    struct Sha3Levels;

    impl TreeHasher for Sha3Levels {
        const ID: &'static [u8] = b"test/sha3-levels";
        fn empty_leaf(&self) -> [u8; 32] {
            scs_crypto::sha3_256(b"empty")
        }
        fn combine(&self, level: u8, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
            let mut m = [0u8; 65];
            m[0] = level;
            m[1..33].copy_from_slice(l);
            m[33..].copy_from_slice(r);
            scs_crypto::domain_separated_sha3_256(b"test/tree", &m)
        }
        fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*bytes)
        }
    }

    /// Zero empty leaf and no level separation, the prototype AIR's shape.
    #[derive(Clone, Debug)]
    struct ZeroPlain;

    impl TreeHasher for ZeroPlain {
        const ID: &'static [u8] = b"test/zero-plain";
        fn empty_leaf(&self) -> [u8; 32] {
            [0u8; 32]
        }
        fn combine(&self, _level: u8, l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
            let mut m = [0u8; 64];
            m[..32].copy_from_slice(l);
            m[32..].copy_from_slice(r);
            scs_crypto::sha3_256(&m)
        }
        fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
            Some(*bytes)
        }
    }

    /// The full tree, level by level. Reference for small depths.
    fn naive_root<H: TreeHasher>(h: &H, depth: u8, leaves: &[[u8; 32]]) -> [u8; 32] {
        let width = 1usize << depth;
        let mut level: Vec<[u8; 32]> = (0..width)
            .map(|i| leaves.get(i).copied().unwrap_or_else(|| h.empty_leaf()))
            .collect();
        for l in 0..depth {
            level = level
                .chunks(2)
                .map(|p| h.combine(l, &p[0], &p[1]))
                .collect();
        }
        level[0]
    }

    fn leaf(i: u64) -> [u8; 32] {
        scs_crypto::sha3_256(&i.to_le_bytes())
    }

    fn check_against_naive<H: TreeHasher + Clone>(h: H) {
        for depth in 1..=5u8 {
            let mut tree = CommitmentTree::new(h.clone(), depth).expect("depth");
            let mut leaves = Vec::new();
            assert_eq!(tree.root(), naive_root(&h, depth, &leaves));
            for i in 0..(1u64 << depth) {
                assert_eq!(tree.append(leaf(i)).expect("room"), i);
                leaves.push(leaf(i));
                assert_eq!(
                    tree.root(),
                    naive_root(&h, depth, &leaves),
                    "d{depth} n{}",
                    i + 1
                );
            }
            assert_eq!(tree.append(leaf(99)), Err(TreeError::Full));
            assert_eq!(tree.size(), 1u64 << depth);
        }
    }

    #[test]
    fn matches_naive_tree_with_level_separation() {
        check_against_naive(Sha3Levels);
    }

    #[test]
    fn matches_naive_tree_in_prototype_shape() {
        check_against_naive(ZeroPlain);
    }

    #[test]
    fn depth_bounds() {
        assert_eq!(
            CommitmentTree::new(Sha3Levels, 0).unwrap_err(),
            TreeError::InvalidDepth(0)
        );
        assert_eq!(
            CommitmentTree::new(Sha3Levels, 64).unwrap_err(),
            TreeError::InvalidDepth(64)
        );
        let deep = CommitmentTree::new(Sha3Levels, 63).expect("63");
        assert_eq!(deep.capacity(), 1u64 << 63);
    }

    #[test]
    fn snapshot_restore_rewinds() {
        let mut tree = CommitmentTree::new(Sha3Levels, 32).expect("depth");
        for i in 0..5 {
            tree.append(leaf(i)).expect("room");
        }
        let snap = tree.snapshot();
        let root = tree.root();
        for i in 5..40 {
            tree.append(leaf(i)).expect("room");
        }
        assert_ne!(tree.root(), root);
        tree.restore(snap).expect("same depth");
        assert_eq!(tree.root(), root);
        assert_eq!(tree.size(), 5);

        let other = CommitmentTree::new(Sha3Levels, 16)
            .expect("depth")
            .snapshot();
        assert_eq!(tree.restore(other), Err(TreeError::SnapshotDepth));
        assert_eq!(tree.root(), root);
    }

    /// KoalaBear prime. A production field hasher must collapse the same way.
    const KOALABEAR_P: u32 = (1 << 31) - (1 << 24) + 1;

    #[derive(Clone, Debug)]
    struct LimbHash;

    impl TreeHasher for LimbHash {
        const ID: &'static [u8] = b"test/limbs";
        fn empty_leaf(&self) -> [u8; 32] {
            [0; 32]
        }
        fn combine(&self, _level: u8, left: &[u8; 32], _right: &[u8; 32]) -> [u8; 32] {
            *left
        }
        fn canonicalize(&self, bytes: &[u8; 32]) -> Option<[u8; 32]> {
            let mut out = [0u8; 32];
            for limb in 0..8 {
                let value = u32::from_le_bytes(bytes[4 * limb..4 * limb + 4].try_into().unwrap());
                let reduced = value % KOALABEAR_P;
                out[4 * limb..4 * limb + 4].copy_from_slice(&reduced.to_le_bytes());
            }
            Some(out)
        }
    }

    #[test]
    fn field_limb_aliases_collapse_and_canonicalize_is_idempotent() {
        let hasher = LimbHash;
        let mut canonical = [0u8; 32];
        for limb in 0..8 {
            canonical[4 * limb] = 3;
        }
        let once = hasher.canonicalize(&canonical).expect("encoding");
        assert_eq!(hasher.canonicalize(&once), Some(once));
        assert!(hasher.is_canonical(&once));

        for limb in 0..8 {
            let mut alias = once;
            let value = u32::from_le_bytes(alias[4 * limb..4 * limb + 4].try_into().unwrap());
            alias[4 * limb..4 * limb + 4].copy_from_slice(&(value + KOALABEAR_P).to_le_bytes());
            assert!(!hasher.is_canonical(&alias));
            assert_eq!(hasher.canonicalize(&alias), Some(once));
            let twice = value + 2 * KOALABEAR_P;
            alias[4 * limb..4 * limb + 4].copy_from_slice(&twice.to_le_bytes());
            assert_eq!(hasher.canonicalize(&alias), Some(once));
        }

        let mut saturated = once;
        saturated[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let reduced = hasher.canonicalize(&saturated).expect("max limb");
        assert_eq!(hasher.canonicalize(&reduced), Some(reduced));
        assert!(hasher.is_canonical(&reduced));
        assert_ne!(reduced, saturated);
    }
}
