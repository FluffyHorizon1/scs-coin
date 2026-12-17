//! The wallet's nullifier key is the circuit's nullifier key.

use bakeoff_transfer::{nk_of, Note, Val, TAG_CM, TAG_NK, TAG_PK};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use scs_crypto::pq::circuit_hash::{self, note_commitment, nullifier_key, DIGEST};
use scs_crypto::pq::spend::{decode_canonical, expand};

#[test]
fn wallet_nk_matches_the_circuit_for_the_same_sk() {
    assert_eq!(circuit_hash::TAG_NK, TAG_NK);
    assert_eq!(circuit_hash::TAG_PK, TAG_PK);
    assert_eq!(circuit_hash::TAG_CM, TAG_CM);

    let material = expand(&[0x07; 32]);
    let mut sk = [Val::ZERO; DIGEST];
    for (slot, limb) in sk.iter_mut().zip(material.sk()) {
        *slot = Val::from_u32(*limb);
    }
    let circuit = nk_of(&sk);
    let wallet = nullifier_key(material.sk());
    assert_eq!(wallet.as_ref(), material.nk());
    for (element, limb) in circuit.iter().zip(wallet.iter()) {
        assert_eq!(element.as_canonical_u32(), *limb);
    }

    let pk = circuit_hash::owner_key(material.sk());
    let value = 1_000u128;
    let rho = [3u32; DIGEST];
    let rcm = [4u32; DIGEST];
    let mut rho_v = [Val::ZERO; DIGEST];
    let mut rcm_v = [Val::ZERO; DIGEST];
    let mut pk_v = [Val::ZERO; DIGEST];
    for i in 0..DIGEST {
        rho_v[i] = Val::from_u32(rho[i]);
        rcm_v[i] = Val::from_u32(rcm[i]);
        pk_v[i] = Val::from_u32(pk[i]);
    }
    let note = Note::new(pk_v, value, rho_v, rcm_v);
    let circuit_cm = note.commitment();
    let wallet_cm = note_commitment(&pk, value, &rho, &rcm).expect("canonical");
    let decoded = decode_canonical(&wallet_cm).expect("canonical bytes");
    for (element, limb) in circuit_cm.iter().zip(decoded) {
        assert_eq!(element.as_canonical_u32(), limb);
    }
}
