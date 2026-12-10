//! Prototype shielded transfer AIR on Plonky3 (ADR 0011).
//!
//! **Research code. Testnet only. Not audited. Not a consensus circuit.**
//! Every note-format, key and nullifier choice below is a placeholder that
//! makes the circuit concrete enough to measure. None of them is decided:
//! the in-circuit hash, the note format, the nullifier derivation and the key
//! hierarchy are open for Finnian (ADR 0010, ADR 0011).
//!
//! One proof covers `n_in` spent notes and `n_out` new notes and shows:
//!
//! - **Spend authority:** knowledge of a spend key `sk` with
//!   `pk = H(sk || TAG_PK || 0^7)`, where `pk` is the owner in the spent note.
//! - **Membership:** each spent note's commitment is a leaf of the depth-32
//!   tree under the public root.
//! - **Nullifiers:** `nf = H(sk || rho || TAG_NF)` for each spent note, public.
//! - **New notes:** each output commitment is public and well formed.
//! - **Range:** every note value is a `u128`, as eight 16-bit limbs, each
//!   checked by bit decomposition (no lookups, per ADR 0011).
//! - **Balance:** `sum(inputs) = sum(outputs) + fee` over the integers, with
//!   the public fee given as eight 16-bit limbs.
//!
//! Placeholder note format: a note is `(pk[8], value, rho[7])`, and
//! `cm = H(H(pk || limbs) || rho || TAG_CM)`, where `H` is one Poseidon2
//! width-16 permutation over KoalaBear truncated to 8 elements. `rho` doubles
//! as commitment randomness and nullifier seed. That is simple but leaves the
//! "faerie gold" problem (a sender reusing `rho` makes two notes share a
//! nullifier) for the real design to solve, for example by deriving `rho`
//! from the transaction's input nullifiers.
//!
//! Trace layout. One Poseidon2 permutation per row. Rows are grouped in
//! blocks, and every row type is a periodic column that the verifier builds
//! itself.
//!
//! | Block | Rows | Content |
//! | --- | --- | --- |
//! | input `i` | 36 | `pk`, inner hash, `cm`, 32 Merkle levels, nullifier; range check of the value on rows 0..32 |
//! | output `k` | 32 | inner hash, `cm`; range check of the value |
//! | balance | 8 | carry chain of `sum(in) - sum(out) - fee`, one limb per row |
//!
//! A [`BINDING`]-element transaction digest is a public value too, so each
//! proof is tied to the rest of its transaction.
//!
//! Then padding up to a power of two that also meets the hiding PCS budget.

use core::borrow::Borrow;
use std::borrow::Cow;

use bakeoff_plonky3::{DIGEST, PERM_COLS, Perm, PermCols, WIDTH, perm_output, permute};
pub use bakeoff_plonky3::{Params, Val};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::SubAirBuilder;
use rand::RngExt;

pub type Digest = [Val; DIGEST];

/// Merkle depth: 2^32 notes.
pub const DEPTH: usize = 32;
/// Limbs per value, and bits per limb.
pub const LIMBS: usize = 8;
pub const LIMB_BITS: usize = 16;
/// Rows of an input block: pk, inner, cm, DEPTH levels, nullifier.
pub const IN_BLOCK: usize = 3 + DEPTH + 1;
/// Rows of an output block: inner, cm, then idle rows that hold the range check.
pub const OUT_BLOCK: usize = RANGE_ROWS;
/// Rows used by one value's range check: four 4-bit rows per 16-bit limb.
pub const RANGE_ROWS: usize = LIMBS * 4;
/// Rows of the balance carry chain.
pub const BAL_ROWS: usize = LIMBS;
/// Elements of `rho`.
pub const RHO: usize = 7;
/// Elements of the transaction binding digest: a 256-bit hash as ten
/// 26-bit limbs (each below the KoalaBear modulus).
pub const BINDING: usize = 10;
/// Bits of the balance carry, held in the sibling columns on balance rows.
pub const CARRY_BITS: usize = DIGEST;
/// Largest `n_in + n_out` the carry range covers.
pub const MAX_NOTES: usize = (1 << CARRY_BITS) - 4;

// Domain tags. Placeholders.
pub const TAG_PK: u32 = 0x504b_4559; // "PKEY"
pub const TAG_CM: u32 = 0x4e4f_5445; // "NOTE"
pub const TAG_NF: u32 = 0x4e55_4c4c; // "NULL"

// Column offsets after the permutation columns.
/// Input blocks: the spend key. Output blocks: the recipient's `pk`.
pub const SK: usize = PERM_COLS;
pub const SIB: usize = SK + DIGEST;
pub const BIT: usize = SIB + DIGEST;
pub const VAL: usize = BIT + 1;
pub const RHO_COL: usize = VAL + LIMBS;
pub const NIB: usize = RHO_COL + RHO;
pub const ACC: usize = NIB + 4;
pub const BAL: usize = ACC + 1;
pub const CIN: usize = BAL + LIMBS;
pub const NUM_COLS: usize = CIN + 1;

// Periodic selectors.
const S_PK: usize = 0; // input row 0: pk = H(sk || TAG_PK); links to row 1
const S_INNER: usize = 1; // inner hash row: in[8..16] = VAL; links to cm row
const S_INNER_OUT: usize = 2; // output inner row: in[0..8] = SK (recipient pk)
const S_CM: usize = 3; // cm row: in[8..15] = RHO, in[15] = TAG_CM
const S_LINK: usize = 4; // next row is a Merkle level
const S_LEVEL: usize = 5; // this row is a Merkle level
const S_ROOT: usize = 6; // this row's output is the root
const S_NF: usize = 7; // nullifier row
const S_KEEP: usize = 8; // next row is in the same block
const S_ACC0: usize = 9; // first nibble row of a limb
const S_ACC_CONT: usize = 10; // next row continues this limb
const S_ADD_IN: usize = 11; // next row starts an input block
const S_ADD_OUT: usize = 12; // next row starts an output block
const S_CIN0: usize = 13; // first balance row
const S_CIN_LINK: usize = 14; // next row is a later balance row
const S_CLAST: usize = 15; // last balance row: carry out is zero
const S_LIMB: usize = 16; // + k: this row closes limb k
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

/// The transfer AIR for `n_in` inputs and `n_out` outputs.
pub struct TransferAir {
    perm: Perm,
    n_in: usize,
    n_out: usize,
    height: usize,
    selectors: Vec<Vec<Val>>,
}

/// Rows a transfer occupies before padding.
pub fn used_rows(n_in: usize, n_out: usize) -> usize {
    n_in * IN_BLOCK + n_out * OUT_BLOCK + BAL_ROWS
}

/// Smallest trace height for this shape under the hiding PCS budget.
pub fn min_height(p: Params, ext: usize, n_in: usize, n_out: usize) -> usize {
    let budget = 2 * (p.num_queries + ext * 2);
    used_rows(n_in, n_out).max(budget).next_power_of_two()
}

impl TransferAir {
    pub fn new(n_in: usize, n_out: usize, height: usize) -> Self {
        assert!(n_in >= 1 && n_out >= 1 && n_in + n_out <= MAX_NOTES);
        assert!(height.is_power_of_two() && height >= used_rows(n_in, n_out));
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
            let b = i * IN_BLOCK;
            set(S_PK, b);
            set(S_INNER, b + 1);
            set(S_CM, b + 2);
            for r in b + 2..b + 2 + DEPTH {
                set(S_LINK, r);
            }
            for r in b + 3..=b + 2 + DEPTH {
                set(S_LEVEL, r);
            }
            set(S_ROOT, b + 2 + DEPTH);
            set(S_NF, b + 3 + DEPTH);
            set(NUM_SEL + i, b + 3 + DEPTH);
            for r in b..b + IN_BLOCK - 1 {
                set(S_KEEP, r);
            }
            range(&mut set, b);
            if i > 0 {
                set(S_ADD_IN, b - 1);
            }
        }
        for k in 0..n_out {
            let b = n_in * IN_BLOCK + k * OUT_BLOCK;
            set(S_INNER, b);
            set(S_INNER_OUT, b);
            set(S_CM, b + 1);
            set(NUM_SEL + n_in + k, b + 1);
            for r in b..b + OUT_BLOCK - 1 {
                set(S_KEEP, r);
            }
            range(&mut set, b);
            set(S_ADD_OUT, b - 1);
        }
        let q = n_in * IN_BLOCK + n_out * OUT_BLOCK;
        set(S_CIN0, q);
        for t in 0..BAL_ROWS {
            set(S_BALROW + t, q + t);
            if t + 1 < BAL_ROWS {
                set(S_CIN_LINK, q + t);
            }
        }
        set(S_CLAST, q + BAL_ROWS - 1);
        Self {
            perm: Perm::new(bakeoff_plonky3::round_constants()),
            n_in,
            n_out,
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

        // Block-constant witness columns.
        for col in (SK..SK + DIGEST)
            .chain(VAL..VAL + LIMBS)
            .chain(RHO_COL..RHO_COL + RHO)
        {
            builder.assert_zero(sel[S_KEEP].clone() * (x(next, col) - x(local, col)));
        }

        for j in 0..DIGEST {
            let o: AB::Expr = out[j].into();
            // pk row: input sk || TAG_PK || 0^7; output feeds the inner row.
            builder.assert_zero(sel[S_PK].clone() * (lp.inputs[j].into() - x(local, SK + j)));
            builder.assert_zero(sel[S_PK].clone() * (np.inputs[j].into() - o.clone()));
            // Inner row: second half is the value limbs; output feeds the cm row.
            builder.assert_zero(
                sel[S_INNER].clone() * (lp.inputs[DIGEST + j].into() - x(local, VAL + j)),
            );
            builder.assert_zero(sel[S_INNER].clone() * (np.inputs[j].into() - o.clone()));
            // Output inner row: first half is the recipient's pk.
            builder
                .assert_zero(sel[S_INNER_OUT].clone() * (lp.inputs[j].into() - x(local, SK + j)));
            // Merkle level: (node, sibling) ordered by the next row's bit.
            let bit = x(next, BIT);
            let sib = x(next, SIB + j);
            let left = o.clone() + bit.clone() * (sib.clone() - o.clone());
            let right = sib.clone() + bit * (o.clone() - sib);
            builder.assert_zero(sel[S_LINK].clone() * (np.inputs[j].into() - left));
            builder.assert_zero(sel[S_LINK].clone() * (np.inputs[DIGEST + j].into() - right));
            // Root.
            builder.assert_zero(sel[S_ROOT].clone() * (o.clone() - pis[pv_root() + j].clone()));
            // Nullifier row: input sk || rho || TAG_NF.
            builder.assert_zero(sel[S_NF].clone() * (lp.inputs[j].into() - x(local, SK + j)));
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
        builder.assert_zero(sel[S_PK].clone() * (lp.inputs[DIGEST].into() - tag(TAG_PK)));
        for &z in &lp.inputs[DIGEST + 1..WIDTH] {
            builder.assert_zero(sel[S_PK].clone() * z.into());
        }
        for j in 0..RHO {
            let r = x(local, RHO_COL + j);
            builder.assert_zero(sel[S_CM].clone() * (lp.inputs[DIGEST + j].into() - r.clone()));
            builder.assert_zero(sel[S_NF].clone() * (lp.inputs[DIGEST + j].into() - r));
        }
        builder.assert_zero(sel[S_CM].clone() * (lp.inputs[WIDTH - 1].into() - tag(TAG_CM)));
        builder.assert_zero(sel[S_NF].clone() * (lp.inputs[WIDTH - 1].into() - tag(TAG_NF)));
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

pub fn pk_of(sk: &Digest) -> Digest {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(sk);
    i[DIGEST] = c(TAG_PK);
    h(i)
}

pub fn limbs_of(value: u128) -> [Val; LIMBS] {
    core::array::from_fn(|k| c(((value >> (LIMB_BITS * k)) & 0xffff) as u32))
}

fn inner(pk: &Digest, limbs: &[Val; LIMBS]) -> [Val; WIDTH] {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(pk);
    i[DIGEST..].copy_from_slice(limbs);
    i
}

fn cm_input(inner_out: &Digest, rho: &[Val; RHO]) -> [Val; WIDTH] {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(inner_out);
    i[DIGEST..DIGEST + RHO].copy_from_slice(rho);
    i[WIDTH - 1] = c(TAG_CM);
    i
}

fn nf_input(sk: &Digest, rho: &[Val; RHO]) -> [Val; WIDTH] {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(sk);
    i[DIGEST..DIGEST + RHO].copy_from_slice(rho);
    i[WIDTH - 1] = c(TAG_NF);
    i
}

/// A note: owner, value limbs and `rho`. `limbs` are normally
/// [`limbs_of`]`(value)`; tests set them directly to try out-of-range values.
#[derive(Clone, Debug)]
pub struct Note {
    pub pk: Digest,
    pub limbs: [Val; LIMBS],
    pub rho: [Val; RHO],
}

impl Note {
    pub fn new(pk: Digest, value: u128, rho: [Val; RHO]) -> Self {
        Self {
            pk,
            limbs: limbs_of(value),
            rho,
        }
    }
    pub fn commitment(&self) -> Digest {
        h(cm_input(&h(inner(&self.pk, &self.limbs)), &self.rho))
    }
}

pub fn nullifier(sk: &Digest, rho: &[Val; RHO]) -> Digest {
    h(nf_input(sk, rho))
}

pub fn compress(l: &Digest, r: &Digest) -> Digest {
    let mut i = [Val::ZERO; WIDTH];
    i[..DIGEST].copy_from_slice(l);
    i[DIGEST..].copy_from_slice(r);
    h(i)
}

/// A spent note with its key and Merkle path.
#[derive(Clone, Debug)]
pub struct Input {
    pub sk: Digest,
    pub note: Note,
    pub siblings: Vec<Digest>,
    pub bits: Vec<bool>,
}

/// A Merkle path: siblings from the leaf up, and the matching position bits.
pub type Path = (Vec<Digest>, Vec<bool>);

/// A sparse depth-[`DEPTH`] tree with `leaves` at positions `0..n`, other
/// leaves zero. Returns the root and each leaf's path.
pub fn tree(leaves: &[Digest]) -> (Digest, Vec<Path>) {
    let width = leaves.len().next_power_of_two();
    let mut empty = [Val::ZERO; DIGEST];
    let mut level: Vec<Digest> = (0..width)
        .map(|i| leaves.get(i).copied().unwrap_or(empty))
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
    let paths = (0..leaves.len())
        .map(|idx| {
            let mut pos = idx;
            let mut sibs = Vec::with_capacity(DEPTH);
            let mut bits = Vec::with_capacity(DEPTH);
            for (l, lv) in levels.iter().take(DEPTH).enumerate() {
                sibs.push(lv.get(pos ^ 1).copied().unwrap_or(empties[l]));
                bits.push(pos & 1 == 1);
                pos >>= 1;
            }
            (sibs, bits)
        })
        .collect();
    (levels[DEPTH][0], paths)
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
        pv.extend_from_slice(&nullifier(&i.sk, &i.note.rho));
    }
    for o in outputs {
        pv.extend_from_slice(&o.commitment());
    }
    pv.extend_from_slice(&limbs_of(fee));
    pv.extend_from_slice(binding);
    pv
}

/// Checks a verifier must make outside the proof: every fee limb is below
/// 2^16, so the limbs denote a `u128`.
pub fn fee_limbs_canonical(pv: &[Val], n_in: usize, n_out: usize) -> bool {
    pv[pv_fee(n_in, n_out)..pv_binding(n_in, n_out)]
        .iter()
        .all(|l| l.as_canonical_u32() < 1 << LIMB_BITS)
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
    let zero = [Val::ZERO; DIGEST];
    let mut rows: Vec<Vec<Val>> = Vec::with_capacity(air.height);
    let row = |input: [Val; WIDTH]| -> (Vec<Val>, Digest) {
        let (mut r, out) = permute(input);
        r.resize(NUM_COLS, Val::ZERO);
        (r, core::array::from_fn(|i| out[i]))
    };
    let fill = |r: &mut Vec<Val>, sk: &Digest, note: Option<&Note>| {
        r[SK..SK + DIGEST].copy_from_slice(sk);
        if let Some(n) = note {
            r[VAL..VAL + LIMBS].copy_from_slice(&n.limbs);
            r[RHO_COL..RHO_COL + RHO].copy_from_slice(&n.rho);
        }
    };
    for inp in inputs {
        let n = &inp.note;
        let (mut r, pk) = row({
            let mut i = [Val::ZERO; WIDTH];
            i[..DIGEST].copy_from_slice(&inp.sk);
            i[DIGEST] = c(TAG_PK);
            i
        });
        fill(&mut r, &inp.sk, Some(n));
        rows.push(r);
        let (mut r, inr) = row(inner(&pk, &n.limbs));
        fill(&mut r, &inp.sk, Some(n));
        rows.push(r);
        let (mut r, mut node) = row(cm_input(&inr, &n.rho));
        fill(&mut r, &inp.sk, Some(n));
        rows.push(r);
        for (sib, &bit) in inp.siblings.iter().zip(&inp.bits) {
            let (l, rr) = if bit { (sib, &node) } else { (&node, sib) };
            let mut i = [Val::ZERO; WIDTH];
            i[..DIGEST].copy_from_slice(l);
            i[DIGEST..].copy_from_slice(rr);
            let (mut r, o) = row(i);
            fill(&mut r, &inp.sk, Some(n));
            r[SIB..SIB + DIGEST].copy_from_slice(sib);
            r[BIT] = Val::from_bool(bit);
            rows.push(r);
            node = o;
        }
        let (mut r, _) = row(nf_input(&inp.sk, &n.rho));
        fill(&mut r, &inp.sk, Some(n));
        rows.push(r);
    }
    for o in outputs {
        let (mut r, inr) = row(inner(&o.pk, &o.limbs));
        fill(&mut r, &o.pk, Some(o));
        rows.push(r);
        let (mut r, _) = row(cm_input(&inr, &o.rho));
        fill(&mut r, &o.pk, Some(o));
        rows.push(r);
        for _ in 2..OUT_BLOCK {
            let (mut r, _) = row([Val::ZERO; WIDTH]);
            fill(&mut r, &o.pk, Some(o));
            rows.push(r);
        }
    }
    while rows.len() < air.height {
        let (mut r, _) = row([Val::ZERO; WIDTH]);
        fill(&mut r, &zero, None);
        rows.push(r);
    }

    // Range nibbles, most significant first within each limb.
    let starts: Vec<usize> = (0..air.n_in)
        .map(|i| i * IN_BLOCK)
        .chain((0..air.n_out).map(|k| air.n_in * IN_BLOCK + k * OUT_BLOCK))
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
    let q = air.n_in * IN_BLOCK + air.n_out * OUT_BLOCK;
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

/// Random keys, notes and a tree for an `n_in`-in, `n_out`-out transfer of
/// the given values. Panics unless the values balance with `fee`.
pub fn random_transfer<R: rand::Rng>(
    rng: &mut R,
    in_values: &[u128],
    out_values: &[u128],
    fee: u128,
) -> (Digest, Vec<Input>, Vec<Note>) {
    let total_in: u128 = in_values.iter().sum();
    let total_out: u128 = out_values.iter().sum::<u128>() + fee;
    assert_eq!(total_in, total_out, "values do not balance");
    let keys: Vec<Digest> = in_values
        .iter()
        .map(|_| core::array::from_fn(|_| rng.random()))
        .collect();
    let notes: Vec<Note> = in_values
        .iter()
        .zip(&keys)
        .map(|(&v, sk)| Note::new(pk_of(sk), v, core::array::from_fn(|_| rng.random())))
        .collect();
    let (root, paths) = tree(&notes.iter().map(Note::commitment).collect::<Vec<_>>());
    let inputs = keys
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
    let outputs = out_values
        .iter()
        .map(|&v| {
            let pk = pk_of(&core::array::from_fn(|_| rng.random()));
            Note::new(pk, v, core::array::from_fn(|_| rng.random()))
        })
        .collect();
    (root, inputs, outputs)
}
