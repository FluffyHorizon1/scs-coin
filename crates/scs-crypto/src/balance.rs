//! Consensus balance on combined commitments, and the limb relation.
//!
//! `sum(pseudo_out) = sum(C_out) + fee·H + r_net·G`.
//! Each confidential output also satisfies `C = C_lo + 2^64·C_hi`.
//! Both are group equations on ed25519. They are not a range proof.

use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::EdwardsPoint;

/// `2^64` as a scalar. It is below `L`, so the reduction does not change it.
#[must_use]
pub fn scalar_two_64() -> Scalar {
    let mut bytes = [0u8; 32];
    bytes[8] = 1;
    Scalar::from_bytes_mod_order(bytes)
}

/// `C == C_lo + 2^64·C_hi`.
#[must_use]
pub fn limb_commitments_match(
    combined: &EdwardsPoint,
    lo: &EdwardsPoint,
    hi: &EdwardsPoint,
) -> bool {
    let scaled_hi = hi * scalar_two_64();
    combined == &(lo + scaled_hi)
}

fn amount_scalar(atomic: u128) -> Scalar {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(&atomic.to_le_bytes());
    Scalar::from_bytes_mod_order(bytes)
}

/// Pedersen commitment `r·G + v·H` for a `u128` amount.
#[must_use]
pub fn commit(blinding: &Scalar, atomic: u128, h_gen: &EdwardsPoint) -> EdwardsPoint {
    EdwardsPoint::mul_base(blinding) + (h_gen * amount_scalar(atomic))
}

/// Whether `sum(pseudo) = sum(outputs) + fee·H + r_net·G`.
#[must_use]
pub fn group_balance_holds(
    pseudo_outs: &[EdwardsPoint],
    outputs: &[EdwardsPoint],
    fee: u128,
    r_net: &Scalar,
    h_gen: &EdwardsPoint,
) -> bool {
    let mut left = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order([0u8; 32]));
    for point in pseudo_outs {
        left += point;
    }
    let mut right = EdwardsPoint::mul_base(r_net) + (h_gen * amount_scalar(fee));
    for point in outputs {
        right += point;
    }
    left == right
}

/// Monero's published `H`, `rctTypes.h` at v0.18.5.4.
/// The comment there is `H = toPoint(cn_fast_hash(G))`. The bytes are the pin.
/// This crate does not recompute `toPoint`.
pub const MONERO_H: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

/// Maximum confidential outputs in one version-1 transaction.
///
/// Monero's Bulletproofs+ aggregates at most 16 values (`maxM = 16` in
/// `bulletproofs_plus.cc`). Two limbs per output means 8 outputs.
pub const MAX_CONFIDENTIAL_OUTPUTS: usize = 8;

/// Audited aggregation width, in values, not outputs.
pub const MAX_AGGREGATED_LIMBS: usize = 16;

/// Split a uniform blinding `r` into two full scalars.
///
/// `r_lo` is an independent uniform scalar supplied by the caller, not the
/// low 64 bits of `r`. `r_hi = 2^{-64}·(r − r_lo)`, so
/// `r = r_lo + 2^64·r_hi` and `r` keeps its full entropy.
#[must_use]
pub fn split_blinding(combined: &Scalar, r_lo: &Scalar) -> Scalar {
    let inverse = scalar_two_64().invert();
    (combined - r_lo) * inverse
}

#[cfg(test)]
mod tests {
    use super::{
        commit, group_balance_holds, limb_commitments_match, scalar_two_64, split_blinding,
        MAX_AGGREGATED_LIMBS, MAX_CONFIDENTIAL_OUTPUTS, MONERO_H,
    };
    use crate::points::validate_tx_point;
    use curve25519_dalek::scalar::Scalar;

    fn scalar_from_byte(byte: u8) -> Scalar {
        let mut bytes = [0u8; 32];
        bytes[0] = byte;
        Scalar::from_bytes_mod_order(bytes)
    }

    #[test]
    fn eight_outputs_fill_the_audited_aggregation_limit() {
        assert_eq!(MAX_CONFIDENTIAL_OUTPUTS * 2, MAX_AGGREGATED_LIMBS);
    }

    #[test]
    fn monero_h_is_a_transaction_point() {
        assert!(validate_tx_point(&MONERO_H).is_ok());
    }

    #[test]
    fn limb_relation_and_group_balance_hold_for_a_small_transaction() {
        let h_gen = validate_tx_point(&MONERO_H).expect("H");
        let v0 = 5u128;
        let v1 = (1u128 << 64) + 7;
        let fee = 3u128;
        let r0 = scalar_from_byte(9);
        let r1 = scalar_from_byte(11);
        let r_fee = scalar_from_byte(13);
        let r_lo_0 = scalar_from_byte(2);
        let r_lo_1 = scalar_from_byte(4);
        let r_hi_0 = split_blinding(&r0, &r_lo_0);
        let r_hi_1 = split_blinding(&r1, &r_lo_1);
        assert_eq!(r_lo_0 + scalar_two_64() * r_hi_0, r0);
        assert_eq!(r_lo_1 + scalar_two_64() * r_hi_1, r1);

        let c0 = commit(&r0, v0, &h_gen);
        let c1 = commit(&r1, v1, &h_gen);
        let c0_lo = commit(&r_lo_0, v0 & ((1 << 64) - 1), &h_gen);
        let c0_hi = commit(&r_hi_0, v0 >> 64, &h_gen);
        let c1_lo = commit(&r_lo_1, v1 & ((1 << 64) - 1), &h_gen);
        let c1_hi = commit(&r_hi_1, v1 >> 64, &h_gen);
        assert!(limb_commitments_match(&c0, &c0_lo, &c0_hi));
        assert!(limb_commitments_match(&c1, &c1_lo, &c1_hi));

        let input_value = v0 + v1 + fee;
        let r_in = r0 + r1 + r_fee;
        let pseudo = commit(&r_in, input_value, &h_gen);
        // One pseudo-out standing for the inputs. r_net is the fee blinding
        // the outputs do not carry: pseudo - c0 - c1 - fee·H = r_fee·G.
        assert!(group_balance_holds(
            &[pseudo],
            &[c0, c1],
            fee,
            &r_fee,
            &h_gen
        ));
        assert!(!group_balance_holds(
            &[pseudo],
            &[c0, c1],
            fee + 1,
            &r_fee,
            &h_gen
        ));
    }
}
