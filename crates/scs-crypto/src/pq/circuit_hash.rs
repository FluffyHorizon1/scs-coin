//! Native hashes that match the prototype transfer AIR.
//!
//! **PROVISIONAL, pending Finnian's decision on B-N6 and B-N7.** The
//! permutation is Plonky3's published width-16 KoalaBear Poseidon2
//! (`default_koalabear_poseidon2_16`). This module does not implement it.
//!
//! The layout is the one in `research/pq-bakeoff/transfer-air`:
//!
//! - `pk = H(sk ‖ TAG_PK ‖ 0^7)`
//! - `nk = H(sk ‖ TAG_NK ‖ 0^7)`
//! - `cm = H(H(pk ‖ value limbs) ‖ H(rho ‖ rcm)[..7] ‖ TAG_CM)`
//!
//! `H` is the first eight elements of one permutation. A cross-crate test
//! in the research crate checks `nk` against `bakeoff_transfer::nk_of`.

use zeroize::Zeroizing;

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_symmetric::Permutation;

/// Elements in one Poseidon2 state.
pub const WIDTH: usize = 16;
/// Elements kept from a permutation. A digest.
pub const DIGEST: usize = 8;
/// Owner-key tag, ASCII `PKEY`. Same constant as the prototype AIR.
pub const TAG_PK: u32 = 0x504b_4559;
/// Nullifier-key tag, ASCII `NKEY`. Same constant as the prototype AIR.
pub const TAG_NK: u32 = 0x4e4b_4559;
/// Note-commitment tag, ASCII `NOTE`. Same constant as the prototype AIR.
pub const TAG_CM: u32 = 0x4e4f_5445;

const SHORT: usize = DIGEST - 1;
const LIMB_BITS: u32 = 16;

fn hash8(input: &[u32; WIDTH]) -> [u32; DIGEST] {
    let state = core::array::from_fn(|i| KoalaBear::from_u32(input[i]));
    let out = p3_koala_bear::default_koalabear_poseidon2_16().permute(state);
    core::array::from_fn(|i| out[i].as_canonical_u32())
}

fn keyed(sk: &[u32; DIGEST], tag: u32) -> [u32; DIGEST] {
    let mut input = Zeroizing::new([0u32; WIDTH]);
    input[..DIGEST].copy_from_slice(sk);
    input[DIGEST] = tag;
    hash8(&input)
}

/// `pk = H(sk ‖ TAG_PK ‖ 0^7)`.
#[must_use]
pub fn owner_key(sk: &[u32; DIGEST]) -> Zeroizing<[u32; DIGEST]> {
    Zeroizing::new(keyed(sk, TAG_PK))
}

/// `nk = H(sk ‖ TAG_NK ‖ 0^7)`.
///
/// This is the prototype circuit's nullifier key. It is not a second sample
/// of the spend seed.
#[must_use]
pub fn nullifier_key(sk: &[u32; DIGEST]) -> Zeroizing<[u32; DIGEST]> {
    Zeroizing::new(keyed(sk, TAG_NK))
}

/// Eight 16-bit limbs of `value`, least significant first. The same split
/// the prototype AIR uses for a note amount.
#[must_use]
pub fn value_limbs(value: u128) -> [u32; DIGEST] {
    core::array::from_fn(|k| ((value >> (LIMB_BITS * k as u32)) & 0xffff) as u32)
}

/// The note commitment for `pk`, `value`, `rho` and `rcm`.
///
/// `rho` and `rcm` are eight canonical KoalaBear limbs. `None` when either
/// is not canonical.
#[must_use]
pub fn note_commitment(
    pk: &[u32; DIGEST],
    value: u128,
    rho: &[u32; DIGEST],
    rcm: &[u32; DIGEST],
) -> Option<[u8; 32]> {
    if rho
        .iter()
        .any(|limb| *limb >= crate::pq::spend::KOALABEAR_MODULUS)
        || rcm
            .iter()
            .any(|limb| *limb >= crate::pq::spend::KOALABEAR_MODULUS)
    {
        return None;
    }
    let limbs = value_limbs(value);
    let mut ha_in = [0u32; WIDTH];
    ha_in[..DIGEST].copy_from_slice(pk);
    ha_in[DIGEST..].copy_from_slice(&limbs);
    let ha = hash8(&ha_in);
    let mut hb_in = [0u32; WIDTH];
    hb_in[..DIGEST].copy_from_slice(rho);
    hb_in[DIGEST..].copy_from_slice(rcm);
    let hb = hash8(&hb_in);
    let mut cm_in = [0u32; WIDTH];
    cm_in[..DIGEST].copy_from_slice(&ha);
    cm_in[DIGEST..DIGEST + SHORT].copy_from_slice(&hb[..SHORT]);
    cm_in[WIDTH - 1] = TAG_CM;
    Some(encode(&hash8(&cm_in)))
}

fn encode(limbs: &[u32; DIGEST]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, limb) in limbs.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&limb.to_le_bytes());
    }
    out
}
