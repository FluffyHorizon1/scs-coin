//! Winterfell 0.13.1 has no hiding commitments, no trace blinding and no
//! randomised masking, so its proofs leak the witness.

use bakeoff_winterfell::{Felt, prove, verify};
use winterfell::math::{FieldElement, StarkField};

#[test]
fn honest_proof_verifies() {
    assert!(verify(prove(Felt::new(173))));
}

#[test]
fn proofs_are_deterministic() {
    let a = prove(Felt::new(173)).to_bytes();
    let b = prove(Felt::new(173)).to_bytes();
    assert_eq!(a, b, "same witness gave two different proofs");
}

/// A small secret falls to brute force: re-prove each candidate and compare.
#[test]
fn small_secret_is_recovered_by_reproving() {
    let target = prove(Felt::new(173)).to_bytes();
    let hits: Vec<u64> = (0..256u64)
        .filter(|&c| prove(Felt::new(c as u128)).to_bytes() == target)
        .collect();
    assert_eq!(hits, vec![173]);
}

/// Any secret, however large, can be read straight out of the proof: a
/// constant column's polynomial equals the secret everywhere, including at
/// the out-of-domain point, and the prover sends that value in the clear.
#[test]
fn large_secret_is_read_from_the_ood_frame() {
    let secret = Felt::new(0x5c5c_0123_4567_89ab_cdef_0011_2233_4455);
    let proof = prove(secret);
    let bytes = proof.to_bytes();
    let needle = secret.as_int().to_le_bytes();
    let found = bytes.windows(needle.len()).any(|w| w == needle);
    assert!(found, "secret not found verbatim in the proof");

    // Control: a different secret's bytes are not in it.
    let other = (secret + Felt::ONE).as_int().to_le_bytes();
    assert!(!bytes.windows(other.len()).any(|w| w == other));
}
