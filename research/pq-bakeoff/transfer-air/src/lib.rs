//! Prototype shielded transfer AIR on Plonky3 (ADR 0011).
//!
//! **Research code. Testnet only. Not audited. Not a consensus circuit.**
//!
//! Notes and nullifiers follow the Orchard pattern Finnian chose on
//! 10 Dec 2026, rebuilt from one hash. `H` is one Poseidon2 width-16
//! permutation over KoalaBear with Plonky3's published constants, truncated
//! to 8 elements. Domain tags, element counts and the exact hash layout are
//! still placeholders for review.
//!
//! Keys and notes:
//!
//! - spend key `sk`; owner key `pk = H(sk || TAG_PK)`; nullifier key
//!   `nk = H(sk || TAG_NK)`;
//! - a note is `(pk, value, rho, rcm)`, where `rcm` is fresh randomness;
//! - `cm = H(H(pk || value limbs) || H(rho || rcm)[..7] || TAG_CM)`;
//! - `nf = H(H(nk || rho) || cm[..7] || TAG_NF)`;
//! - the `rho` of output `k` is `H(nf_0 || k || TAG_RHO)`, where `nf_0` is the
//!   transaction's first nullifier. Nullifiers are unique on chain, so every
//!   new note gets a fresh `rho` and a fresh nullifier, whatever the sender
//!   does. That closes the "faerie gold" attack, as Orchard's rule does.
//!
//! One proof covers `n_in` spent notes and `n_out` new notes and shows:
//!
//! - **Spend authority:** knowledge of `sk` behind the spent note's `pk`.
//! - **Membership:** each spent `cm` is a leaf of the tree under the public
//!   root. Depth defaults to 32 and is configurable. That depth, and the
//!   Poseidon2 tree hash, are **PROVISIONAL, pending Finnian's decision on
//!   B-N6**.
//! - **Nullifiers:** each `nf` above is public.
//! - **New notes:** each output `cm` is public, with `rho` derived as above.
//! - **Range:** every value is a `u128`, as eight 16-bit limbs, each checked
//!   by bit decomposition (no lookups, per ADR 0011).
//! - **Balance:** `sum(inputs) = sum(outputs) + fee` over the integers, with
//!   the public fee as eight 16-bit limbs.
//! - **Binding:** a [`BINDING`]-element transaction digest is public, so each
//!   proof is tied to the rest of its transaction.
//!
//! Trace layout. One Poseidon2 permutation per row, in blocks. Every row type
//! is a periodic column that the verifier builds itself.
//!
//! | Block | Rows | Content |
//! | --- | --- | --- |
//! | input `i` | 39 | `pk`, `H(pk‖v)`, `nk`, `H(rho‖rcm)`, `cm`, 32 Merkle levels, `H(nk‖rho)`, `nf`; range check on rows 0..32 |
//! | output `k` | 32 | `rho`, `H(pk‖v)`, `H(rho‖rcm)`, `cm`; range check on rows 0..32 |
//! | balance | 8 | carry chain of `sum(in) - sum(out) - fee`, one limb per row |
//!
//! Then padding up to a power of two that also meets the hiding PCS budget.

use core::borrow::Borrow;
use std::borrow::Cow;

use bakeoff_plonky3::{DIGEST, PERM_COLS, Perm, PermCols, WIDTH, perm_output, permute};
pub use bakeoff_plonky3::{Params, Val};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::GrindingChallenger;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::SubAirBuilder;
use p3_uni_stark::{
    PcsError, Proof, StarkGenericConfig, SymbolicAirBuilder, VerificationError,
    VerifierConstraintFolder,
};
use rand::RngExt;

pub type Digest = [Val; DIGEST];

/// Prototype Merkle depth: 2^32 notes.
///
/// **PROVISIONAL, pending Finnian's decision on B-N6.** Pass another depth
/// to [`TransferAir::with_depth`] and [`tree_with_depth`]. The hash is
/// [`TreeHash::Poseidon2KoalaBear`], also provisional.
pub const PROVISIONAL_DEPTH: usize = 32;
/// [`PROVISIONAL_DEPTH`], kept so existing call sites still name it `DEPTH`.
pub const DEPTH: usize = PROVISIONAL_DEPTH;
/// Limbs per value, and bits per limb.
pub const LIMBS: usize = 8;
pub const LIMB_BITS: usize = 16;
/// Rows of an input block, by offset.
const R_PK: usize = 0;
const R_A: usize = 1;
const R_NK: usize = 2;
const R_B: usize = 3;
const R_CM: usize = 4;

/// Rows of one input block at `depth`.
#[must_use]
pub const fn in_block(depth: usize) -> usize {
    // cm row, `depth` Merkle rows, H(nk‖rho), nullifier.
    R_CM + depth + 3
}

const _: () = assert!(in_block(PROVISIONAL_DEPTH) == 39);

/// Rows of an input block at [`PROVISIONAL_DEPTH`].
pub const IN_BLOCK: usize = in_block(PROVISIONAL_DEPTH);

fn r_root(depth: usize) -> usize {
    R_CM + depth
}
fn r_nf1(depth: usize) -> usize {
    r_root(depth) + 1
}
fn r_nf(depth: usize) -> usize {
    r_nf1(depth) + 1
}
/// Rows of an output block, by offset.
const O_RHO: usize = 0;
const O_A: usize = 1;
const O_B: usize = 2;
const O_CM: usize = 3;
pub const OUT_BLOCK: usize = RANGE_ROWS;
/// Rows used by one value's range check: four 4-bit rows per 16-bit limb.
pub const RANGE_ROWS: usize = LIMBS * 4;
/// Rows of the balance carry chain.
pub const BAL_ROWS: usize = LIMBS;
/// Elements of the transaction binding digest: a 256-bit hash as ten
/// 26-bit limbs (each below the KoalaBear modulus).
pub const BINDING: usize = 10;
/// Bits of the balance carry, held in the sibling columns on balance rows.
pub const CARRY_BITS: usize = DIGEST;
/// Largest `n_in + n_out` the carry range covers.
pub const MAX_NOTES: usize = (1 << CARRY_BITS) - 4;
/// Elements of `H(rho || rcm)` and of `cm` that the next hash takes.
const SHORT: usize = DIGEST - 1;

// Domain tags. Placeholders.
pub const TAG_PK: u32 = 0x504b_4559; // "PKEY"
pub const TAG_NK: u32 = 0x4e4b_4559; // "NKEY"
pub const TAG_CM: u32 = 0x4e4f_5445; // "NOTE"
pub const TAG_NF: u32 = 0x4e55_4c4c; // "NULL"
pub const TAG_RHO: u32 = 0x5248_4f30; // "RHO0"

// Column offsets after the permutation columns. Each digest column group is
// constant within a block.
/// Input blocks: the spend key. Output blocks: the recipient's `pk`.
pub const SK: usize = PERM_COLS;
pub const SIB: usize = SK + DIGEST;
pub const BIT: usize = SIB + DIGEST;
pub const VAL: usize = BIT + 1;
pub const RHO_COL: usize = VAL + LIMBS;
pub const RCM: usize = RHO_COL + DIGEST;
/// `nk` (inputs only).
pub const NK: usize = RCM + DIGEST;
/// `H(pk || value limbs)`.
pub const HA: usize = NK + DIGEST;
/// The note commitment (inputs only).
pub const CM: usize = HA + DIGEST;
pub const NIB: usize = CM + DIGEST;
pub const ACC: usize = NIB + 4;
pub const BAL: usize = ACC + 1;
pub const CIN: usize = BAL + LIMBS;
pub const NUM_COLS: usize = CIN + 1;
const KEPT: [usize; 7] = [SK, VAL, RHO_COL, RCM, NK, HA, CM];

// Periodic selectors.
const S_PK: usize = 0; // in = sk || TAG_PK || 0^7
const S_LINK8: usize = 1; // next.in[0..8] = out[0..8]
const S_A: usize = 2; // in[8..16] = VAL; out = HA
const S_A_OUT: usize = 3; // in[0..8] = SK (recipient pk)
const S_NK: usize = 4; // in = sk || TAG_NK || 0^7; out = NK
const S_B: usize = 5; // in = RHO || RCM; next.in[8..15] = out[0..7]
const S_CM: usize = 6; // in[0..8] = HA, in[15] = TAG_CM
const S_CM_COL: usize = 7; // out = CM
const S_LINK: usize = 8; // next row is a Merkle level
const S_LEVEL: usize = 9; // this row is a Merkle level
const S_ROOT: usize = 10; // out = root
const S_NF1: usize = 11; // in = NK || RHO
const S_NF: usize = 12; // in[8..15] = CM[0..7], in[15] = TAG_NF
const S_RHO: usize = 13; // in = nf_0 || OUT_INDEX || TAG_RHO || 0^6; out = RHO
const P_OUT_INDEX: usize = 14; // not a selector: k on output k's rho row
const S_KEEP: usize = 15; // next row is in the same block
const S_ACC0: usize = 16; // first nibble row of a limb
const S_ACC_CONT: usize = 17; // next row continues this limb
const S_ADD_IN: usize = 18; // next row starts an input block
const S_ADD_OUT: usize = 19; // next row starts an output block
const S_CIN0: usize = 20; // first balance row
const S_CIN_LINK: usize = 21; // next row is a later balance row
const S_CLAST: usize = 22; // last balance row: carry out is zero
const S_LIMB: usize = 23; // + k: this row closes limb k
const S_BALROW: usize = S_LIMB + LIMBS; // + t: balance row for limb t
const NUM_SEL: usize = S_BALROW + LIMBS;
// Then one selector per input (its nullifier row) and per output (its cm row).

/// Public value offsets.
pub fn pv_root() -> usize {
    0
}
pub fn pv_nf(i: usize) -> usize {
    DIGEST * (1 + i)
}
pub fn pv_cm(n_in: usize, k: usize) -> usize {
    DIGEST * (1 + n_in + k)
}
pub fn pv_fee(n_in: usize, n_out: usize) -> usize {
    DIGEST * (1 + n_in + n_out)
}
pub fn pv_binding(n_in: usize, n_out: usize) -> usize {
    pv_fee(n_in, n_out) + LIMBS
}

/// Which hash the membership path uses.
///
/// **PROVISIONAL, pending Finnian's decision on B-N6.** Only the prototype
/// Poseidon2 compression is implemented. A later hash is a new variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TreeHash {
    /// One Poseidon2 width-16 permutation, truncated to 8 KoalaBear elements.
    Poseidon2KoalaBear,
}

impl TreeHash {
    /// Stable id for a ledger `TreeHasher`. Not a consensus id.
    #[must_use]
    pub const fn id(self) -> &'static [u8] {
        match self {
            Self::Poseidon2KoalaBear => b"scs-coin/testnet/tree/poseidon2-koalabear/v1",
        }
    }
}

/// Depth and hash for one circuit. The prototype values are the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CircuitConfig {
    /// Merkle depth. The prototype uses [`PROVISIONAL_DEPTH`].
    pub depth: usize,
    /// Membership hash. The prototype uses Poseidon2.
    pub hash: TreeHash,
}

impl CircuitConfig {
    /// Prototype depth 32 and Poseidon2. Provisional for B-N6.
    #[must_use]
    pub const fn provisional() -> Self {
        Self {
            depth: PROVISIONAL_DEPTH,
            hash: TreeHash::Poseidon2KoalaBear,
        }
    }
}

/// The transfer AIR for `n_in` inputs and `n_out` outputs.
pub struct TransferAir {
    perm: Perm,
    n_in: usize,
    n_out: usize,
    depth: usize,
    hash: TreeHash,
    height: usize,
    selectors: Vec<Vec<Val>>,
}

/// Rows a transfer occupies before padding, at [`PROVISIONAL_DEPTH`].
pub fn used_rows(n_in: usize, n_out: usize) -> usize {
    used_rows_at(PROVISIONAL_DEPTH, n_in, n_out)
}

/// Rows a transfer occupies before padding at `depth`.
#[must_use]
pub fn used_rows_at(depth: usize, n_in: usize, n_out: usize) -> usize {
    n_in * in_block(depth) + n_out * OUT_BLOCK + BAL_ROWS
}

/// Smallest trace height for this shape under the hiding PCS budget.
pub fn min_height(p: Params, ext: usize, n_in: usize, n_out: usize) -> usize {
    let budget = 2 * (p.num_queries + ext * 2);
    used_rows(n_in, n_out).max(budget).next_power_of_two()
}

impl TransferAir {
    /// How many notes this proof spends.
    #[must_use]
    pub fn input_count(&self) -> usize {
        self.n_in
    }

    /// How many notes this proof creates.
    #[must_use]
    pub fn output_count(&self) -> usize {
        self.n_out
    }

    /// An AIR at [`PROVISIONAL_DEPTH`] and the prototype Poseidon2 hash.
    pub fn new(n_in: usize, n_out: usize, height: usize) -> Self {
        Self::from_config(CircuitConfig::provisional(), n_in, n_out, height)
    }

    /// An AIR at `depth` with the prototype hash.
    pub fn with_depth(depth: usize, n_in: usize, n_out: usize, height: usize) -> Self {
        Self::from_config(
            CircuitConfig {
                depth,
                hash: TreeHash::Poseidon2KoalaBear,
            },
            n_in,
            n_out,
            height,
        )
    }

    /// An AIR for `config`.
    pub fn from_config(config: CircuitConfig, n_in: usize, n_out: usize, height: usize) -> Self {
        let depth = config.depth;
        assert!((1..=32).contains(&depth), "depth must be 1..=32");
        assert!(n_in >= 1 && n_out >= 1 && n_in + n_out <= MAX_NOTES);
        assert!(height.is_power_of_two() && height >= used_rows_at(depth, n_in, n_out));
        match config.hash {
            TreeHash::Poseidon2KoalaBear => {}
        }
        let block = in_block(depth);
        let root_at = r_root(depth);
        let nf1_at = r_nf1(depth);
        let nf_at = r_nf(depth);
        let mut s = vec![vec![Val::ZERO; height]; NUM_SEL + n_in + n_out];
        let mut set = |sel: usize, row: usize| s[sel][row] = Val::ONE;
        let range = |set: &mut dyn FnMut(usize, usize), b: usize| {
            for k in 0..LIMBS {
                let r = b + 4 * k;
                set(S_ACC0, r);
                for d in 0..3 {
                    set(S_ACC_CONT, r + d);
                }
                set(S_LIMB + k, r + 3);
            }
        };
        for i in 0..n_in {
            let b = i * block;
            set(S_PK, b + R_PK);
            set(S_LINK8, b + R_PK);
            set(S_A, b + R_A);
            set(S_NK, b + R_NK);
            set(S_B, b + R_B);
            set(S_CM, b + R_CM);
            set(S_CM_COL, b + R_CM);
            for r in b + R_CM..b + root_at {
                set(S_LINK, r);
            }
            for r in b + R_CM + 1..=b + root_at {
                set(S_LEVEL, r);
            }
            set(S_ROOT, b + root_at);
            set(S_NF1, b + nf1_at);
            set(S_LINK8, b + nf1_at);
            set(S_NF, b + nf_at);
            set(NUM_SEL + i, b + nf_at);
            for r in b..b + block - 1 {
                set(S_KEEP, r);
            }
            range(&mut set, b);
            if i > 0 {
                set(S_ADD_IN, b - 1);
            }
        }
        for k in 0..n_out {
            let b = n_in * block + k * OUT_BLOCK;
            set(S_RHO, b + O_RHO);
            set(S_A, b + O_A);
            set(S_A_OUT, b + O_A);
            set(S_B, b + O_B);
            set(S_CM, b + O_CM);
            set(NUM_SEL + n_in + k, b + O_CM);
            for r in b..b + OUT_BLOCK - 1 {
                set(S_KEEP, r);
            }
            range(&mut set, b);
            set(S_ADD_OUT, b - 1);
        }
        let q = n_in * block + n_out * OUT_BLOCK;
        set(S_CIN0, q);
        for t in 0..BAL_ROWS {
            set(S_BALROW + t, q + t);
            if t + 1 < BAL_ROWS {
                set(S_CIN_LINK, q + t);
            }
        }
        set(S_CLAST, q + BAL_ROWS - 1);
        for k in 0..n_out {
            s[P_OUT_INDEX][n_in * block + k * OUT_BLOCK + O_RHO] = Val::from_usize(k);
        }
        Self {
            perm: Perm::new(bakeoff_plonky3::round_constants()),
            n_in,
            n_out,
            depth,
            hash: config.hash,
            height,
            selectors: s,
        }
    }

    pub fn n_in(&self) -> usize {
        self.n_in
    }
    pub fn n_out(&self) -> usize {
        self.n_out
    }
    pub fn height(&self) -> usize {
        self.height
    }
    pub fn depth(&self) -> usize {
        self.depth
    }
    pub fn hash(&self) -> TreeHash {
        self.hash
    }
    pub fn width_cols(&self) -> usize {
        NUM_COLS
    }
    fn sel(&self, sel: usize, row: usize) -> bool {
        self.selectors[sel][row] == Val::ONE
    }
}

impl BaseAir<Val> for TransferAir {
    fn width(&self) -> usize {
        NUM_COLS
    }
    fn num_public_values(&self) -> usize {
        DIGEST * (1 + self.n_in + self.n_out) + LIMBS + BINDING
    }
    fn num_periodic_columns(&self) -> usize {
        self.selectors.len()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.selectors)
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

fn c(x: u32) -> Val {
    Val::from_u32(x)
}

/// Offset of the balance carry. On limb `t` the running sum lies in
/// `[-(n_out + 1)(2^16 - 1), n_in (2^16 - 1)]` (fee counted as an output),
/// so with a carry-in in the same range the carry-out lies in
/// `[-(n_out + 2), n_in]`. An offset of `n_out + 2` and `CARRY_BITS` bits
/// cover that while `n_in + n_out <= MAX_NOTES`.
fn carry_offset(n_out: usize) -> u32 {
    n_out as u32 + 2
}

impl<AB: AirBuilder<F = Val>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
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
        let x = |row: &[AB::Var], col: usize| -> AB::Expr { row[col].into() };
        let tag = |t: u32| AB::Expr::from(c(t));
        let inp = |j: usize| -> AB::Expr { lp.inputs[j].into() };

        // Block-constant witness columns.
        for g in KEPT {
            let n = if g == VAL { LIMBS } else { DIGEST };
            for col in g..g + n {
                builder.assert_zero(sel[S_KEEP].clone() * (x(next, col) - x(local, col)));
            }
        }

        let nf0 = pv_nf(0);
        for j in 0..DIGEST {
            let o: AB::Expr = out[j].into();
            let lo = DIGEST + j;
            // pk and nk rows: sk || tag || 0^7.
            builder.assert_zero(sel[S_PK].clone() * (inp(j) - x(local, SK + j)));
            builder.assert_zero(sel[S_NK].clone() * (inp(j) - x(local, SK + j)));
            builder.assert_zero(sel[S_NK].clone() * (o.clone() - x(local, NK + j)));
            // Output pk feeds the next row's first half.
            builder.assert_zero(sel[S_LINK8].clone() * (np.inputs[j].into() - o.clone()));
            // H(pk || value limbs) = HA.
            builder.assert_zero(sel[S_A].clone() * (inp(lo) - x(local, VAL + j)));
            builder.assert_zero(sel[S_A].clone() * (o.clone() - x(local, HA + j)));
            builder.assert_zero(sel[S_A_OUT].clone() * (inp(j) - x(local, SK + j)));
            // H(rho || rcm), whose first 7 elements feed the cm row.
            builder.assert_zero(sel[S_B].clone() * (inp(j) - x(local, RHO_COL + j)));
            builder.assert_zero(sel[S_B].clone() * (inp(lo) - x(local, RCM + j)));
            // cm row.
            builder.assert_zero(sel[S_CM].clone() * (inp(j) - x(local, HA + j)));
            builder.assert_zero(sel[S_CM_COL].clone() * (o.clone() - x(local, CM + j)));
            // Merkle level: (node, sibling) ordered by the next row's bit.
            let bit = x(next, BIT);
            let sib = x(next, SIB + j);
            let left = o.clone() + bit.clone() * (sib.clone() - o.clone());
            let right = sib.clone() + bit * (o.clone() - sib);
            builder.assert_zero(sel[S_LINK].clone() * (np.inputs[j].into() - left));
            builder.assert_zero(sel[S_LINK].clone() * (np.inputs[lo].into() - right));
            builder.assert_zero(sel[S_ROOT].clone() * (o.clone() - pis[pv_root() + j].clone()));
            // H(nk || rho).
            builder.assert_zero(sel[S_NF1].clone() * (inp(j) - x(local, NK + j)));
            builder.assert_zero(sel[S_NF1].clone() * (inp(lo) - x(local, RHO_COL + j)));
            // Output rho = H(nf_0 || k || TAG_RHO || 0^6).
            builder.assert_zero(sel[S_RHO].clone() * (inp(j) - pis[nf0 + j].clone()));
            builder.assert_zero(sel[S_RHO].clone() * (o.clone() - x(local, RHO_COL + j)));
            for i in 0..self.n_in {
                builder.assert_zero(
                    sel[NUM_SEL + i].clone() * (o.clone() - pis[pv_nf(i) + j].clone()),
                );
            }
            for k in 0..self.n_out {
                builder.assert_zero(
                    sel[NUM_SEL + self.n_in + k].clone()
                        * (o.clone() - pis[pv_cm(self.n_in, k) + j].clone()),
                );
            }
        }
        for j in 0..SHORT {
            let o: AB::Expr = out[j].into();
            builder.assert_zero(sel[S_B].clone() * (np.inputs[DIGEST + j].into() - o));
            builder.assert_zero(sel[S_NF].clone() * (inp(DIGEST + j) - x(local, CM + j)));
        }
        for s in [S_PK, S_NK] {
            for &z in &lp.inputs[DIGEST + 1..WIDTH] {
                builder.assert_zero(sel[s].clone() * z.into());
            }
        }
        builder.assert_zero(sel[S_PK].clone() * (inp(DIGEST) - tag(TAG_PK)));
        builder.assert_zero(sel[S_NK].clone() * (inp(DIGEST) - tag(TAG_NK)));
        builder.assert_zero(sel[S_CM].clone() * (inp(WIDTH - 1) - tag(TAG_CM)));
        builder.assert_zero(sel[S_NF].clone() * (inp(WIDTH - 1) - tag(TAG_NF)));
        builder.assert_zero(sel[S_RHO].clone() * (inp(DIGEST) - sel[P_OUT_INDEX].clone()));
        builder.assert_zero(sel[S_RHO].clone() * (inp(DIGEST + 1) - tag(TAG_RHO)));
        for &z in &lp.inputs[DIGEST + 2..WIDTH] {
            builder.assert_zero(sel[S_RHO].clone() * z.into());
        }
        let bit = x(local, BIT);
        builder.assert_zero(sel[S_LEVEL].clone() * bit.clone() * (bit - AB::Expr::ONE));

        // Range: four boolean columns per row, read as a nibble.
        let nib = |row: &[AB::Var]| -> AB::Expr {
            x(row, NIB) + x(row, NIB + 1).double() + x(row, NIB + 2) * c(4) + x(row, NIB + 3) * c(8)
        };
        for b in 0..4 {
            builder.assert_bool(x(local, NIB + b));
        }
        builder.assert_zero(sel[S_ACC0].clone() * (x(local, ACC) - nib(local)));
        builder.assert_zero(
            sel[S_ACC_CONT].clone() * (x(next, ACC) - x(local, ACC) * c(16) - nib(next)),
        );
        for k in 0..LIMBS {
            builder.assert_zero(sel[S_LIMB + k].clone() * (x(local, ACC) - x(local, VAL + k)));
        }

        // Balance: running sum of +input limbs and -output limbs.
        for k in 0..LIMBS {
            builder
                .when_first_row()
                .assert_eq(x(local, BAL + k), x(local, VAL + k));
            let delta = (sel[S_ADD_IN].clone() - sel[S_ADD_OUT].clone()) * x(next, VAL + k);
            builder
                .when_transition()
                .assert_zero(x(next, BAL + k) - x(local, BAL + k) - delta);
        }
        // Carry chain: on balance row t, BAL[t] - fee[t] + cin = carry * 2^16.
        // carry + offset is held as CARRY_BITS booleans in the sibling
        // columns, so carry lies in [-offset, 2^CARRY_BITS - 1 - offset],
        // which covers every carry this shape can produce.
        let offset = carry_offset(self.n_out);
        let mut carry = -AB::Expr::from(c(offset));
        for b in 0..CARRY_BITS {
            carry += x(local, SIB + b) * c(1 << b);
        }
        let fee0 = pv_fee(self.n_in, self.n_out);
        let mut on_bal_row = AB::Expr::ZERO;
        for t in 0..LIMBS {
            let s = sel[S_BALROW + t].clone();
            on_bal_row += s.clone();
            builder.assert_zero(
                s * (x(local, BAL + t) - pis[fee0 + t].clone() + x(local, CIN)
                    - carry.clone() * c(1 << LIMB_BITS)),
            );
        }
        for b in 0..CARRY_BITS {
            let v = x(local, SIB + b);
            builder.assert_zero(on_bal_row.clone() * v.clone() * (v - AB::Expr::ONE));
        }
        builder.assert_zero(sel[S_CIN0].clone() * x(local, CIN));
        builder.assert_zero(sel[S_CIN_LINK].clone() * (x(next, CIN) - carry.clone()));
        builder.assert_zero(sel[S_CLAST].clone() * carry);
    }
}

// ---------------------------------------------------------------------------
// Native side.

fn h(input: [Val; WIDTH]) -> Digest {
    let out = permute(input).1;
    core::array::from_fn(|i| out[i])
}

fn keyed(sk: &Digest, t: u32) -> [Val; WIDTH] {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(sk);
    i[DIGEST] = c(t);
    i
}

fn pair(l: &Digest, r: &[Val]) -> [Val; WIDTH] {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(l);
    i[DIGEST..DIGEST + r.len()].copy_from_slice(r);
    i
}

fn tagged(l: &Digest, r: &Digest, t: u32) -> [Val; WIDTH] {
    let mut i = pair(l, &r[..SHORT]);
    i[WIDTH - 1] = c(t);
    i
}

fn rho_input(nf0: &Digest, k: usize) -> [Val; WIDTH] {
    let mut i = pair(nf0, &[]);
    i[DIGEST] = Val::from_usize(k);
    i[DIGEST + 1] = c(TAG_RHO);
    i
}

pub fn pk_of(sk: &Digest) -> Digest {
    h(keyed(sk, TAG_PK))
}

pub fn nk_of(sk: &Digest) -> Digest {
    h(keyed(sk, TAG_NK))
}

/// `rho` of output `k` in a transaction whose first nullifier is `nf0`.
pub fn derive_rho(nf0: &Digest, k: usize) -> Digest {
    h(rho_input(nf0, k))
}

pub fn limbs_of(value: u128) -> [Val; LIMBS] {
    core::array::from_fn(|k| c(((value >> (LIMB_BITS * k)) & 0xffff) as u32))
}

/// A note. `limbs` are normally [`limbs_of`]`(value)`; tests set them
/// directly to try out-of-range values.
#[derive(Clone, Debug)]
pub struct Note {
    pub pk: Digest,
    pub limbs: [Val; LIMBS],
    pub rho: Digest,
    pub rcm: Digest,
}

impl Note {
    pub fn new(pk: Digest, value: u128, rho: Digest, rcm: Digest) -> Self {
        Self {
            pk,
            limbs: limbs_of(value),
            rho,
            rcm,
        }
    }
    fn ha(&self) -> Digest {
        h(pair(&self.pk, &self.limbs))
    }
    fn hb(&self) -> Digest {
        h(pair(&self.rho, &self.rcm))
    }
    pub fn commitment(&self) -> Digest {
        h(tagged(&self.ha(), &self.hb(), TAG_CM))
    }
}

/// The nullifier of `note`, spent with nullifier key `nk`.
pub fn nullifier(nk: &Digest, note: &Note) -> Digest {
    h(tagged(&h(pair(nk, &note.rho)), &note.commitment(), TAG_NF))
}

/// KoalaBear modulus, `2^31 - 2^24 + 1`. A limb at or above this is not a
/// canonical encoding of a digest.
pub const KOALABEAR_MODULUS: u32 = (1 << 31) - (1 << 24) + 1;

/// `sum(inputs) = sum(outputs) + fee` with no wrap. A wrapped sum is not a
/// balance, even when the field equation would hold.
#[must_use]
pub fn values_conserve(inputs: &[u128], outputs: &[u128], fee: u128) -> bool {
    let mut acc = 0u128;
    for value in inputs {
        acc = match acc.checked_add(*value) {
            Some(sum) => sum,
            None => return false,
        };
    }
    for value in outputs.iter().copied().chain(core::iter::once(fee)) {
        acc = match acc.checked_sub(value) {
            Some(sum) => sum,
            None => return false,
        };
    }
    acc == 0
}

/// Canonical 32-byte encoding: eight little-endian KoalaBear limbs.
#[must_use]
pub fn digest_bytes(digest: &Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in digest.iter().enumerate() {
        let value = limb.as_canonical_u32();
        debug_assert!(value < KOALABEAR_MODULUS);
        out[i * 4..i * 4 + 4].copy_from_slice(&value.to_le_bytes());
    }
    out
}

/// Decode a canonical digest. `None` when any limb is at least the modulus.
#[must_use]
pub fn digest_from_canonical(bytes: &[u8; 32]) -> Option<Digest> {
    let mut out = [Val::ZERO; DIGEST];
    for i in 0..DIGEST {
        let mut limb = [0u8; 4];
        limb.copy_from_slice(&bytes[i * 4..i * 4 + 4]);
        let value = u32::from_le_bytes(limb);
        if value >= KOALABEAR_MODULUS {
            return None;
        }
        out[i] = Val::from_u32(value);
    }
    Some(out)
}

/// `limb + modulus` in the first limb, when that sum fits in a `u32`.
/// The field element is the same. The bytes are not canonical.
#[must_use]
pub fn noncanonical_alias(bytes: &[u8; 32]) -> Option<[u8; 32]> {
    let digest = digest_from_canonical(bytes)?;
    let aliased = digest[0]
        .as_canonical_u32()
        .checked_add(KOALABEAR_MODULUS)?;
    let mut out = *bytes;
    out[..4].copy_from_slice(&aliased.to_le_bytes());
    Some(out)
}

/// Canonical bytes of [`nullifier`].
#[must_use]
pub fn canonical_nullifier(nk: &Digest, note: &Note) -> [u8; 32] {
    digest_bytes(&nullifier(nk, note))
}

/// Whether `siblings` and `bits` open `leaf` to `root`.
#[must_use]
pub fn path_opens(leaf: &Digest, siblings: &[Digest], bits: &[bool], root: &Digest) -> bool {
    if siblings.len() != bits.len() {
        return false;
    }
    let mut node = *leaf;
    for (sibling, bit) in siblings.iter().zip(bits) {
        let (left, right) = if *bit {
            (sibling, &node)
        } else {
            (&node, sibling)
        };
        node = compress(left, right);
    }
    node == *root
}

pub fn compress(l: &Digest, r: &Digest) -> Digest {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(l);
    i[DIGEST..].copy_from_slice(r);
    h(i)
}

/// A Merkle path: siblings from the leaf up, and the matching position bits.
pub type Path = (Vec<Digest>, Vec<bool>);

/// A sparse depth-[`PROVISIONAL_DEPTH`] tree. See [`tree_with_depth`].
pub fn tree(leaves: &[Digest]) -> (Digest, Vec<Path>) {
    tree_with_depth(PROVISIONAL_DEPTH, leaves)
}

/// A sparse tree of `depth` with `leaves` at positions `0..n`, other leaves
/// zero. Returns the root and each leaf's path.
pub fn tree_with_depth(depth: usize, leaves: &[Digest]) -> (Digest, Vec<Path>) {
    assert!((1..=32).contains(&depth));
    let width = leaves.len().next_power_of_two();
    let mut empty = [Val::ZERO; DIGEST];
    let mut level: Vec<Digest> = (0..width)
        .map(|i| leaves.get(i).copied().unwrap_or(empty))
        .collect();
    let mut levels = vec![level.clone()];
    let mut empties = vec![empty];
    for _ in 0..depth {
        level = if level.len() > 1 {
            level.chunks(2).map(|p| compress(&p[0], &p[1])).collect()
        } else {
            vec![compress(&level[0], &empty)]
        };
        empty = compress(&empty, &empty);
        levels.push(level.clone());
        empties.push(empty);
    }
    let paths = (0..leaves.len())
        .map(|idx| {
            let mut pos = idx;
            let mut sibs = Vec::with_capacity(depth);
            let mut bits = Vec::with_capacity(depth);
            for (l, lv) in levels.iter().take(depth).enumerate() {
                sibs.push(lv.get(pos ^ 1).copied().unwrap_or(empties[l]));
                bits.push(pos & 1 == 1);
                pos >>= 1;
            }
            (sibs, bits)
        })
        .collect();
    (levels[depth][0], paths)
}

/// A 256-bit transaction hash as [`BINDING`] public elements of 26 bits each.
///
/// The proof commits to its public values in the Fiat-Shamir transcript, so a
/// proof made for one binding digest does not verify under another. What the
/// hash covers (the ML-KEM ciphertexts, the fee, the rest of the transaction)
/// is a consensus decision outside this circuit.
pub fn binding_from_hash(hash: &[u8; 32]) -> [Val; BINDING] {
    let mut acc = 0u32;
    let mut bits = 0;
    let mut out = [Val::ZERO; BINDING];
    let mut k = 0;
    for &byte in hash.iter() {
        for i in 0..8 {
            acc |= u32::from(byte >> i & 1) << bits;
            bits += 1;
            if bits == 26 {
                out[k] = c(acc);
                k += 1;
                acc = 0;
                bits = 0;
            }
        }
    }
    out[k] = c(acc); // the last 22 bits
    out
}

/// A spent note with its key and Merkle path.
#[derive(Clone, Debug)]
pub struct Input {
    pub sk: Digest,
    pub note: Note,
    pub siblings: Vec<Digest>,
    pub bits: Vec<bool>,
}

impl Input {
    pub fn nullifier(&self) -> Digest {
        nullifier(&nk_of(&self.sk), &self.note)
    }
}

/// Public values: root, nullifiers, output commitments, fee limbs, binding.
pub fn public_values(
    root: &Digest,
    inputs: &[Input],
    outputs: &[Note],
    fee: u128,
    binding: &[Val; BINDING],
) -> Vec<Val> {
    let mut pv = root.to_vec();
    for i in inputs {
        pv.extend_from_slice(&i.nullifier());
    }
    for o in outputs {
        pv.extend_from_slice(&o.commitment());
    }
    pv.extend_from_slice(&limbs_of(fee));
    pv.extend_from_slice(binding);
    pv
}

/// Checks a verifier must make outside the proof: every fee limb is below
/// 2^16, so the limbs denote a `u128`. A vector too short to hold those
/// limbs is not canonical.
pub fn fee_limbs_canonical(pv: &[Val], n_in: usize, n_out: usize) -> bool {
    let start = pv_fee(n_in, n_out);
    let end = pv_binding(n_in, n_out);
    let Some(limbs) = pv.get(start..end) else {
        return false;
    };
    limbs.iter().all(|l| l.as_canonical_u32() < 1 << LIMB_BITS)
}

/// Why [`verify_transfer`] refused a proof.
#[derive(Debug)]
pub enum VerifyFailure<SC: StarkGenericConfig> {
    /// `pv` is not the public-value vector this AIR publishes.
    PublicValues,
    /// A public fee limb is not a 16-bit value.
    NonCanonicalFee,
    /// The STARK verifier refused the proof.
    Proof(VerificationError<PcsError<SC>>),
}

/// Verify a transfer proof.
///
/// The fee check and the STARK check use this `pv` and this `air`. The
/// input and output counts come from `air`. A short `pv` is
/// [`VerifyFailure::PublicValues`] and is not passed to the STARK verifier.
pub fn verify_transfer<SC>(
    config: &SC,
    air: &TransferAir,
    proof: &Proof<SC>,
    pv: &[p3_uni_stark::Val<SC>],
) -> Result<(), VerifyFailure<SC>>
where
    SC: StarkGenericConfig,
    p3_uni_stark::Val<SC>: PrimeField32,
    SC::Challenger: GrindingChallenger<Witness = p3_uni_stark::Val<SC>>,
    TransferAir: Air<SymbolicAirBuilder<p3_uni_stark::Val<SC>>>
        + for<'a> Air<VerifierConstraintFolder<'a, SC>>,
{
    let n_in = air.input_count();
    let n_out = air.output_count();
    if pv.len() != pv_binding(n_in, n_out) + BINDING {
        return Err(VerifyFailure::PublicValues);
    }
    let start = pv_fee(n_in, n_out);
    let end = pv_binding(n_in, n_out);
    let canonical = pv
        .get(start..end)
        .is_some_and(|limbs| limbs.iter().all(|limb| limb.as_canonical_u32() < 1 << LIMB_BITS));
    if !canonical {
        return Err(VerifyFailure::NonCanonicalFee);
    }
    p3_uni_stark::verify(config, air, proof, pv).map_err(VerifyFailure::Proof)
}

fn signed(v: Val) -> i64 {
    let u = v.as_canonical_u32();
    if u > Val::ORDER_U32 / 2 {
        i64::from(u) - i64::from(Val::ORDER_U32)
    } else {
        i64::from(u)
    }
}

fn from_signed(v: i64) -> Val {
    if v < 0 {
        -Val::from_u64(v.unsigned_abs())
    } else {
        Val::from_u64(v as u64)
    }
}

/// Builds the trace. A dishonest witness gives a trace that breaks a
/// constraint; the prover does not check that in release builds.
pub fn generate_trace(
    air: &TransferAir,
    inputs: &[Input],
    outputs: &[Note],
    fee: u128,
) -> RowMajorMatrix<Val> {
    assert_eq!(inputs.len(), air.n_in);
    assert_eq!(outputs.len(), air.n_out);
    for inp in inputs {
        assert_eq!(inp.siblings.len(), air.depth, "Merkle path length");
        assert_eq!(inp.bits.len(), air.depth, "Merkle path length");
    }
    let mut rows: Vec<Vec<Val>> = Vec::with_capacity(air.height);
    // One row: the permutation of `input`, then the block's kept columns.
    let push = |rows: &mut Vec<Vec<Val>>, input: [Val; WIDTH], kept: &[Val]| -> Digest {
        let (mut r, out) = permute(input);
        r.resize(NUM_COLS, Val::ZERO);
        for (g, chunk) in KEPT.iter().zip(kept_chunks(kept)) {
            r[*g..*g + chunk.len()].copy_from_slice(chunk);
        }
        rows.push(r);
        core::array::from_fn(|i| out[i])
    };
    for inp in inputs {
        let n = &inp.note;
        let nk = nk_of(&inp.sk);
        let cm = n.commitment();
        let kept = kept_values(&inp.sk, n, &nk, &n.ha(), &cm);
        let pk = push(&mut rows, keyed(&inp.sk, TAG_PK), &kept);
        let ha = push(&mut rows, pair(&pk, &n.limbs), &kept);
        let _ = push(&mut rows, keyed(&inp.sk, TAG_NK), &kept);
        let hb = push(&mut rows, pair(&n.rho, &n.rcm), &kept);
        let mut node = push(&mut rows, tagged(&ha, &hb, TAG_CM), &kept);
        for (sib, &bit) in inp.siblings.iter().zip(&inp.bits) {
            let (l, r) = if bit { (sib, &node) } else { (&node, sib) };
            node = push(&mut rows, pair(l, r), &kept);
            let last = rows.last_mut().unwrap();
            last[SIB..SIB + DIGEST].copy_from_slice(sib);
            last[BIT] = Val::from_bool(bit);
        }
        let n1 = push(&mut rows, pair(&nk, &n.rho), &kept);
        let _ = push(&mut rows, tagged(&n1, &cm, TAG_NF), &kept);
    }
    let nf0 = inputs[0].nullifier();
    for (k, o) in outputs.iter().enumerate() {
        let zero = [Val::ZERO; DIGEST];
        let kept = kept_values(&o.pk, o, &zero, &o.ha(), &zero);
        let _ = push(&mut rows, rho_input(&nf0, k), &kept);
        let ha = push(&mut rows, pair(&o.pk, &o.limbs), &kept);
        let hb = push(&mut rows, pair(&o.rho, &o.rcm), &kept);
        let _ = push(&mut rows, tagged(&ha, &hb, TAG_CM), &kept);
        for _ in O_CM + 1..OUT_BLOCK {
            let _ = push(&mut rows, [Val::ZERO; WIDTH], &kept);
        }
    }
    let blank = vec![Val::ZERO; 6 * DIGEST + LIMBS];
    while rows.len() < air.height {
        let _ = push(&mut rows, [Val::ZERO; WIDTH], &blank);
    }

    // Range nibbles, most significant first within each limb.
    let block = in_block(air.depth);
    let starts: Vec<usize> = (0..air.n_in)
        .map(|i| i * block)
        .chain((0..air.n_out).map(|k| air.n_in * block + k * OUT_BLOCK))
        .collect();
    for &b in &starts {
        for k in 0..LIMBS {
            let limb = rows[b][VAL + k].as_canonical_u32();
            let mut acc = Val::ZERO;
            for d in 0..4 {
                let nibble = (limb >> (4 * (3 - d))) & 0xf;
                let r = &mut rows[b + 4 * k + d];
                for bit in 0..4 {
                    r[NIB + bit] = Val::from_bool(nibble >> bit & 1 == 1);
                }
                acc = if d == 0 {
                    c(nibble)
                } else {
                    acc * c(16) + c(nibble)
                };
                r[ACC] = acc;
            }
        }
    }

    // Running balance.
    let mut bal: [Val; LIMBS] = core::array::from_fn(|k| rows[0][VAL + k]);
    for r in 0..air.height {
        rows[r][BAL..BAL + LIMBS].copy_from_slice(&bal);
        if r + 1 < air.height {
            for k in 0..LIMBS {
                let v = rows[r + 1][VAL + k];
                if air.sel(S_ADD_IN, r) {
                    bal[k] += v;
                }
                if air.sel(S_ADD_OUT, r) {
                    bal[k] -= v;
                }
            }
        }
    }

    // Carry chain.
    let q = air.n_in * in_block(air.depth) + air.n_out * OUT_BLOCK;
    let fee_l = limbs_of(fee);
    let mut cin = 0i64;
    for t in 0..LIMBS {
        let r = &mut rows[q + t];
        let x = signed(r[BAL + t]) - i64::from(fee_l[t].as_canonical_u32()) + cin;
        let carry = x.div_euclid(1 << LIMB_BITS);
        let code = (carry + i64::from(carry_offset(air.n_out))).clamp(0, (1 << CARRY_BITS) - 1);
        for b in 0..CARRY_BITS {
            r[SIB + b] = Val::from_bool(code >> b & 1 == 1);
        }
        r[CIN] = from_signed(cin);
        cin = carry;
    }

    RowMajorMatrix::new(rows.concat(), NUM_COLS)
}

fn kept_values(sk: &Digest, n: &Note, nk: &Digest, ha: &Digest, cm: &Digest) -> Vec<Val> {
    let mut v = sk.to_vec();
    v.extend_from_slice(&n.limbs);
    v.extend_from_slice(&n.rho);
    v.extend_from_slice(&n.rcm);
    v.extend_from_slice(nk);
    v.extend_from_slice(ha);
    v.extend_from_slice(cm);
    v
}

fn kept_chunks(v: &[Val]) -> impl Iterator<Item = &[Val]> {
    KEPT.iter().scan(0, move |at, &g| {
        let n = if g == VAL { LIMBS } else { DIGEST };
        let chunk = &v[*at..*at + n];
        *at += n;
        Some(chunk)
    })
}

fn random_digest<R: rand::Rng>(rng: &mut R) -> Digest {
    core::array::from_fn(|_| rng.random())
}

/// Random keys, notes and a tree for a transfer of the given values. Spent
/// notes get random `rho` (they came from earlier transactions); new notes
/// get `rho` derived from this transaction's first nullifier. Panics unless
/// the values balance with `fee`.
pub fn random_transfer<R: rand::Rng>(
    rng: &mut R,
    in_values: &[u128],
    out_values: &[u128],
    fee: u128,
) -> (Digest, Vec<Input>, Vec<Note>) {
    let total_in: u128 = in_values.iter().sum();
    let total_out: u128 = out_values.iter().sum::<u128>() + fee;
    assert_eq!(total_in, total_out, "values do not balance");
    let keys: Vec<Digest> = in_values.iter().map(|_| random_digest(rng)).collect();
    let notes: Vec<Note> = in_values
        .iter()
        .zip(&keys)
        .map(|(&v, sk)| Note::new(pk_of(sk), v, random_digest(rng), random_digest(rng)))
        .collect();
    let (root, paths) = tree(&notes.iter().map(Note::commitment).collect::<Vec<_>>());
    let inputs: Vec<Input> = keys
        .into_iter()
        .zip(notes)
        .zip(paths)
        .map(|((sk, note), (siblings, bits))| Input {
            sk,
            note,
            siblings,
            bits,
        })
        .collect();
    let nf0 = inputs[0].nullifier();
    let outputs = out_values
        .iter()
        .enumerate()
        .map(|(k, &v)| {
            let pk = pk_of(&random_digest(rng));
            Note::new(pk, v, derive_rho(&nf0, k), random_digest(rng))
        })
        .collect();
    (root, inputs, outputs)
}
