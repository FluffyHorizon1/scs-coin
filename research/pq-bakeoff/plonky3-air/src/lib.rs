//! PQ-3a bake-off, Plonky3 candidate.
//!
//! **Research code. Testnet only. Not audited. Not a consensus circuit.**
//!
//! The reduced AIR proves, for `k` spends against one public Merkle root:
//!
//! - knowledge of an 8-element secret `s` per spend,
//! - that the leaf `H(s || 0^8)` sits in a binary Merkle tree of depth
//!   [`DEPTH`] under the public root, and
//! - that the public nullifier is `H(s || TAG || 0^7)`.
//!
//! `H` is one Poseidon2 permutation of width 16 over KoalaBear, truncated to
//! 8 elements (about 248 bits). It has no balance, range, output, or
//! spend-authority constraints: those are the full circuit's job. The
//! nullifier does not bind the leaf position. The Poseidon2 round constants
//! are Plonky3's published Grain-LFSR set for width-16 KoalaBear. The bake-off
//! numbers were measured with fixed-seed constants; constants do not change
//! proof size or prover time.
//!
//! Trace layout, one Poseidon2 permutation per row. Spend `i` uses the block of
//! rows starting at `i * BLOCK`:
//!
//! | Row in block | Permutation input | Constraint on output |
//! | --- | --- | --- |
//! | 0 | `s || 0^8` (leaf) | |
//! | 1..=DEPTH | `(node, sibling)` ordered by the path bit | row DEPTH: equals the public root |
//! | DEPTH + 1 | `s || TAG || 0^7` (nullifier) | equals public nullifier `i` |
//!
//! Rows after the last block are padding. Row types are periodic columns the
//! verifier computes itself, so the prover cannot move them.

use core::borrow::Borrow;
use std::borrow::Cow;
use std::mem::MaybeUninit;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_field::PrimeCharacteristicRing;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16, KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_16_INTERNAL,
    KOALABEAR_S_BOX_DEGREE, KoalaBear,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_poseidon2_air::{
    Poseidon2Air, Poseidon2Cols, RoundConstants, generate_trace_rows_for_perm, num_cols,
};
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{StarkConfig, SubAirBuilder};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

pub type Val = KoalaBear;

pub const WIDTH: usize = 16;
pub const DIGEST: usize = 8;
const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_16;

/// Merkle depth. 2^32 notes.
pub const DEPTH: usize = 32;
/// Rows per spend: leaf, DEPTH levels, nullifier.
pub const BLOCK: usize = DEPTH + 2;
/// Nullifier domain tag.
pub const TAG: u32 = 0x4e55_4c4c; // "NULL"

type Linear = GenericPoseidon2LinearLayersKoalaBear;
pub type Perm =
    Poseidon2Air<Val, Linear, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>;
pub type PermCols<T> =
    Poseidon2Cols<T, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>;

/// Columns of one Poseidon2 permutation.
pub const PERM_COLS: usize =
    num_cols::<WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>();
/// Offset of the secret `s` (8 columns), then the sibling (8), then the path bit (1).
pub const SECRET: usize = PERM_COLS;
pub const SIBLING: usize = SECRET + DIGEST;
pub const BIT: usize = SIBLING + DIGEST;
pub const NUM_COLS: usize = BIT + 1;

// Periodic selector columns.
const SEL_LEAF: usize = 0; // leaf row
const SEL_LINK: usize = 1; // next row is a Merkle level
const SEL_LEVEL: usize = 2; // this row is a Merkle level
const SEL_ROOT: usize = 3; // this row's output is the root
const SEL_NULL: usize = 4; // nullifier row
const SEL_KEEP: usize = 5; // next row is in the same spend block
const NUM_SEL: usize = 6;
// Then one selector per spend for that spend's nullifier row.

/// Plonky3's published width-16 KoalaBear Poseidon2 round constants
/// (Grain LFSR, `R_F = 8`, `R_P = 20`), the same set
/// `p3_koala_bear::default_koalabear_poseidon2_16` uses.
pub fn round_constants() -> RoundConstants<Val, WIDTH, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_16_INTERNAL,
        KOALABEAR_POSEIDON2_RC_16_EXTERNAL_FINAL,
    )
}

/// The reduced membership-plus-nullifier AIR for `spends` spends.
pub struct SpendAir {
    perm: Perm,
    spends: usize,
    height: usize,
    selectors: Vec<Vec<Val>>,
}

impl SpendAir {
    /// `height` is the trace height: a power of two of at least `spends * BLOCK`.
    pub fn new(spends: usize, height: usize) -> Self {
        assert!(spends >= 1 && height.is_power_of_two() && height >= spends * BLOCK);
        let mut selectors = vec![vec![Val::ZERO; height]; NUM_SEL + spends];
        for i in 0..spends {
            let b = i * BLOCK;
            selectors[SEL_LEAF][b] = Val::ONE;
            selectors[SEL_LINK][b..b + DEPTH].fill(Val::ONE);
            selectors[SEL_LEVEL][b + 1..=b + DEPTH].fill(Val::ONE);
            selectors[SEL_ROOT][b + DEPTH] = Val::ONE;
            selectors[SEL_NULL][b + DEPTH + 1] = Val::ONE;
            selectors[NUM_SEL + i][b + DEPTH + 1] = Val::ONE;
            selectors[SEL_KEEP][b..b + BLOCK - 1].fill(Val::ONE);
        }
        Self {
            perm: Perm::new(round_constants()),
            spends,
            height,
            selectors,
        }
    }

    pub fn spends(&self) -> usize {
        self.spends
    }

    pub fn height(&self) -> usize {
        self.height
    }
}

impl BaseAir<Val> for SpendAir {
    fn width(&self) -> usize {
        NUM_COLS
    }

    fn num_public_values(&self) -> usize {
        DIGEST * (1 + self.spends)
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_SEL + self.spends
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.selectors)
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

/// The permutation's output columns in a row.
pub fn perm_output<T>(cols: &PermCols<T>) -> &[T; WIDTH] {
    &cols.ending_full_rounds[HALF_FULL_ROUNDS - 1].post
}

impl<AB: AirBuilder<F = Val>> Air<AB> for SpendAir {
    fn eval(&self, builder: &mut AB) {
        // One Poseidon2 permutation per row.
        self.perm.eval(&mut SubAirBuilder::<AB, Perm, AB::Var>::new(
            builder,
            0..PERM_COLS,
        ));

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let lp: &PermCols<AB::Var> = local[..PERM_COLS].borrow();
        let np: &PermCols<AB::Var> = next[..PERM_COLS].borrow();
        let out = perm_output(lp);
        let sel: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|v| (*v).into())
            .collect();
        let pis: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|v| (*v).into())
            .collect();

        let secret = |row: &[AB::Var], j: usize| -> AB::Expr { row[SECRET + j].into() };

        for j in 0..DIGEST {
            // The secret is constant within a spend block.
            builder.assert_zero(sel[SEL_KEEP].clone() * (secret(next, j) - secret(local, j)));
            // Leaf row: input = s || 0^8.
            builder.assert_zero(sel[SEL_LEAF].clone() * (lp.inputs[j].into() - secret(local, j)));
            builder.assert_zero(sel[SEL_LEAF].clone() * lp.inputs[DIGEST + j].into());

            // Next row is a Merkle level: its input is (node, sibling) or
            // (sibling, node) by its path bit, where node is this row's output.
            let bit: AB::Expr = next[BIT].into();
            let sib: AB::Expr = next[SIBLING + j].into();
            let node: AB::Expr = out[j].into();
            let left = node.clone() + bit.clone() * (sib.clone() - node.clone());
            let right = sib.clone() + bit * (node - sib);
            builder.assert_zero(sel[SEL_LINK].clone() * (np.inputs[j].into() - left));
            builder.assert_zero(sel[SEL_LINK].clone() * (np.inputs[DIGEST + j].into() - right));

            // Root row: output = public root.
            builder.assert_zero(sel[SEL_ROOT].clone() * (out[j].into() - pis[j].clone()));

            // Nullifier row: input = s || TAG || 0^7.
            builder.assert_zero(sel[SEL_NULL].clone() * (lp.inputs[j].into() - secret(local, j)));
        }
        builder.assert_zero(
            sel[SEL_NULL].clone() * (lp.inputs[DIGEST].into() - AB::Expr::from(Val::from_u32(TAG))),
        );
        for &x in &lp.inputs[DIGEST + 1..WIDTH] {
            builder.assert_zero(sel[SEL_NULL].clone() * x.into());
        }
        // Path bits are boolean.
        let bit: AB::Expr = local[BIT].into();
        builder.assert_zero(sel[SEL_LEVEL].clone() * bit.clone() * (bit - AB::Expr::ONE));

        // Nullifier row of spend i: output = public nullifier i.
        for i in 0..self.spends {
            for j in 0..DIGEST {
                builder.assert_zero(
                    sel[NUM_SEL + i].clone() * (out[j].into() - pis[DIGEST * (1 + i) + j].clone()),
                );
            }
        }
    }
}

/// One spend's witness.
#[derive(Clone)]
pub struct Spend {
    pub secret: [Val; DIGEST],
    pub siblings: Vec<[Val; DIGEST]>,
    pub bits: Vec<bool>,
}

/// Native Poseidon2: run the permutation through the AIR's own trace
/// generator so the native and in-circuit hashes cannot disagree.
pub fn permute(input: [Val; WIDTH]) -> (Vec<Val>, [Val; WIDTH]) {
    let constants = round_constants();
    let mut row: Vec<MaybeUninit<Val>> = vec![MaybeUninit::uninit(); PERM_COLS];
    let (prefix, cols, suffix) = unsafe { row.align_to_mut::<PermCols<MaybeUninit<Val>>>() };
    assert!(prefix.is_empty() && suffix.is_empty() && cols.len() == 1);
    generate_trace_rows_for_perm::<
        Val,
        Linear,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >(&mut cols[0], input, &constants);
    let row: Vec<Val> = row
        .into_iter()
        .map(|x| unsafe { x.assume_init() })
        .collect();
    let cols: &PermCols<Val> = row[..].borrow();
    let out = *perm_output(cols);
    (row, out)
}

pub fn leaf(secret: &[Val; DIGEST]) -> [Val; DIGEST] {
    let mut input = [Val::ZERO; WIDTH];
    input[..DIGEST].copy_from_slice(secret);
    first8(&permute(input).1)
}

pub fn nullifier(secret: &[Val; DIGEST]) -> [Val; DIGEST] {
    let mut input = [Val::ZERO; WIDTH];
    input[..DIGEST].copy_from_slice(secret);
    input[DIGEST] = Val::from_u32(TAG);
    first8(&permute(input).1)
}

pub fn compress(left: &[Val; DIGEST], right: &[Val; DIGEST]) -> [Val; DIGEST] {
    let mut input = [Val::ZERO; WIDTH];
    input[..DIGEST].copy_from_slice(left);
    input[DIGEST..].copy_from_slice(right);
    first8(&permute(input).1)
}

fn first8(x: &[Val; WIDTH]) -> [Val; DIGEST] {
    core::array::from_fn(|i| x[i])
}

/// The root a spend's path leads to.
pub fn root_of(spend: &Spend) -> [Val; DIGEST] {
    let mut node = leaf(&spend.secret);
    for (sib, &bit) in spend.siblings.iter().zip(&spend.bits) {
        node = if bit {
            compress(sib, &node)
        } else {
            compress(&node, sib)
        };
    }
    node
}

/// Public values: root, then one nullifier per spend.
pub fn public_values(root: &[Val; DIGEST], spends: &[Spend]) -> Vec<Val> {
    let mut pv = root.to_vec();
    for s in spends {
        pv.extend_from_slice(&nullifier(&s.secret));
    }
    pv
}

/// Build the trace. Padding rows hash zeros.
pub fn generate_trace(air: &SpendAir, spends: &[Spend]) -> RowMajorMatrix<Val> {
    assert_eq!(spends.len(), air.spends);
    let mut values = Vec::with_capacity(air.height * NUM_COLS);
    let push = |values: &mut Vec<Val>,
                input: [Val; WIDTH],
                secret: &[Val; DIGEST],
                sib: &[Val; DIGEST],
                bit: bool| {
        let (row, out) = permute(input);
        values.extend_from_slice(&row);
        values.extend_from_slice(secret);
        values.extend_from_slice(sib);
        values.push(Val::from_bool(bit));
        out
    };
    let zero = [Val::ZERO; DIGEST];
    for s in spends {
        let mut input = [Val::ZERO; WIDTH];
        input[..DIGEST].copy_from_slice(&s.secret);
        let mut out = push(&mut values, input, &s.secret, &zero, false);
        for (sib, &bit) in s.siblings.iter().zip(&s.bits) {
            let node = first8(&out);
            let mut input = [Val::ZERO; WIDTH];
            let (l, r) = if bit { (sib, &node) } else { (&node, sib) };
            input[..DIGEST].copy_from_slice(l);
            input[DIGEST..].copy_from_slice(r);
            out = push(&mut values, input, &s.secret, sib, bit);
        }
        let mut input = [Val::ZERO; WIDTH];
        input[..DIGEST].copy_from_slice(&s.secret);
        input[DIGEST] = Val::from_u32(TAG);
        let _ = push(&mut values, input, &s.secret, &zero, false);
    }
    while values.len() < air.height * NUM_COLS {
        let _ = push(&mut values, [Val::ZERO; WIDTH], &zero, &zero, false);
    }
    RowMajorMatrix::new(values, NUM_COLS)
}

/// `count` spends with random secrets at leaf positions `0..count` of a
/// sparse depth-[`DEPTH`] tree whose other leaves are zero. Returns the root
/// and the spends. Sibling values do not change proof size or prover time.
pub fn random_spends<R: rand::Rng>(rng: &mut R, count: usize) -> ([Val; DIGEST], Vec<Spend>) {
    assert!(count >= 1);
    let secrets: Vec<[Val; DIGEST]> = (0..count)
        .map(|_| core::array::from_fn(|_| rng.random()))
        .collect();
    // Level 0: the leaves of the smallest power-of-two subtree holding all spends.
    let width = count.next_power_of_two();
    let mut empty = [Val::ZERO; DIGEST];
    let mut level: Vec<[Val; DIGEST]> = (0..width)
        .map(|i| if i < count { leaf(&secrets[i]) } else { empty })
        .collect();
    let mut levels = vec![level.clone()];
    let mut empties = vec![empty];
    for _ in 0..DEPTH {
        level = if level.len() > 1 {
            level.chunks(2).map(|p| compress(&p[0], &p[1])).collect()
        } else {
            vec![compress(&level[0], &empty)]
        };
        empty = compress(&empty, &empty);
        levels.push(level.clone());
        empties.push(empty);
    }
    let root = levels[DEPTH][0];
    let spends = (0..count)
        .map(|idx| {
            let mut siblings = Vec::with_capacity(DEPTH);
            let mut bits = Vec::with_capacity(DEPTH);
            let mut pos = idx;
            for l in 0..DEPTH {
                let sib = pos ^ 1;
                siblings.push(if sib < levels[l].len() {
                    levels[l][sib]
                } else {
                    empties[l]
                });
                bits.push(pos & 1 == 1);
                pos >>= 1;
            }
            Spend {
                secret: secrets[idx],
                siblings,
                bits,
            }
        })
        .collect();
    (root, spends)
}

// ---------------------------------------------------------------------------
// Configurations.

type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type Compress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
pub type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = p3_dft::Radix2DitParallel<Val>;

/// Hiding Merkle commitment: Keccak-f over 64-bit words, 4-word (256-bit)
/// digests, 4 random salt elements per leaf.
pub type HidingMmcs = MerkleTreeHidingMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    StdRng,
    2,
    4,
    4,
>;
/// The same Merkle commitment without salts.
pub type PlainMmcs = MerkleTreeMmcs<
    [Val; p3_keccak::VECTOR_LEN],
    [u64; p3_keccak::VECTOR_LEN],
    FieldHash,
    Compress,
    2,
    4,
>;

/// FRI parameters of one configuration under test.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
}

impl Params {
    /// Plonky3's `FriParameters::new_benchmark_zk`: blowup 4, 100 queries,
    /// 16 bits of query grinding, 10 bits of batch grinding.
    pub const BENCHMARK_ZK: Self = Self {
        log_blowup: 2,
        num_queries: 100,
        query_pow_bits: 16,
    };

    /// The smallest set tried here that Plonky3's estimator reports at 128
    /// proven bits with the degree-5 challenge field: blowup 8, 80 queries,
    /// 16 bits of query grinding.
    pub const PROVEN_128: Self = Self {
        log_blowup: 3,
        num_queries: 80,
        query_pow_bits: 16,
    };

    pub fn fri<M>(self, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            num_queries: self.num_queries,
            query_proof_of_work_bits: self.query_pow_bits,
            ..FriParameters::new_benchmark_zk(mmcs)
        }
    }

    /// The smallest trace height the hiding PCS accepts for `spends` spends
    /// with a challenge field of degree `ext` over KoalaBear.
    ///
    /// `HidingFriPcs` masks each column with as many random values as the
    /// trace has rows, and requires `rows >= 2 * (queries + ext * points)`
    /// (eprint 2024/1037, section 4.2). A uni-STARK opens two points (`zeta`
    /// and `zeta * g`).
    pub fn min_height(self, spends: usize, ext: usize) -> usize {
        let budget = 2 * (self.num_queries + ext * 2);
        (spends * BLOCK).max(budget).next_power_of_two()
    }
}

/// Random codewords for the hiding PCS: the extension degree, the minimum
/// `HidingFriPcs` accepts.
fn os_rng() -> StdRng {
    let mut sys = rand::rngs::SysRng;
    StdRng::try_from_rng(&mut sys).expect("OS RNG")
}

macro_rules! family {
    ($m:ident, $ef:ty, $deg:expr, $doc:expr) => {
        #[doc = $doc]
        pub mod $m {
            use super::*;
            pub type Challenge = $ef;
            pub const EXT_DEGREE: usize = $deg;
            type HidingChallengeMmcs = ExtensionMmcs<Val, Challenge, HidingMmcs>;
            pub type HidingPcs = HidingFriPcs<Val, Dft, HidingMmcs, HidingChallengeMmcs, StdRng>;
            pub type ZkConfig = StarkConfig<HidingPcs, Challenge, Challenger>;
            type PlainChallengeMmcs = ExtensionMmcs<Val, Challenge, PlainMmcs>;
            pub type PlainPcs = TwoAdicFriPcs<Val, Dft, PlainMmcs, PlainChallengeMmcs>;
            pub type PlainConfig = StarkConfig<PlainPcs, Challenge, Challenger>;

            /// Zero-knowledge configuration: hiding Merkle commitments and
            /// hiding FRI, both seeded from the OS RNG.
            pub fn zk_config(p: Params) -> ZkConfig {
                let u64_hash = U64Hash::new(KeccakF {});
                let mmcs = HidingMmcs::new(
                    FieldHash::new(u64_hash),
                    Compress::new(u64_hash),
                    0,
                    os_rng(),
                );
                let challenge_mmcs = HidingChallengeMmcs::new(mmcs.clone());
                let pcs = HidingPcs::new(
                    Dft::default(),
                    mmcs,
                    p.fri(challenge_mmcs),
                    EXT_DEGREE,
                    os_rng(),
                );
                ZkConfig::new(pcs, Challenger::from_hasher(vec![], ByteHash {}))
            }

            /// The same hashes and FRI parameters without hiding. Used only
            /// as the control in the zero-knowledge test.
            pub fn plain_config(p: Params) -> PlainConfig {
                let u64_hash = U64Hash::new(KeccakF {});
                let mmcs = PlainMmcs::new(FieldHash::new(u64_hash), Compress::new(u64_hash), 0);
                let challenge_mmcs = PlainChallengeMmcs::new(mmcs.clone());
                let pcs = PlainPcs::new(Dft::default(), mmcs, p.fri(challenge_mmcs));
                PlainConfig::new(pcs, Challenger::from_hasher(vec![], ByteHash {}))
            }
        }
    };
}

family!(ext4, BinomialExtensionField<Val, 4>, 4, "Degree-4 challenge field (124 bits), as in Plonky3's examples.");
family!(
    ext5,
    p3_field::extension::QuinticTrinomialExtensionField<Val>,
    5,
    "Degree-5 challenge field (155 bits)."
);
family!(ext8, BinomialExtensionField<Val, 8>, 8, "Degree-8 challenge field (248 bits).");
