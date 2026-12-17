//! QA (SCS Coin QA, 17 Dec 2026): pinned wallet-side nk bytes and a note
//! commitment, from the master seed through the spend seed (#46).
//! Test-only. The master seed is a fixed public test pattern, not a key.
//!
//! This pins the whole wallet path: MasterSeed derivation domain, spend-seed
//! expansion, the Poseidon2 nk map and the cm layout. The scs-crypto pins
//! (crates/scs-crypto/tests/qa_pinned_nk_cm.rs) cover the hash alone.
//! PROVISIONAL: regenerate on a deliberate change and say so in the PR.

use scs_crypto::pq::circuit_hash::{note_commitment, nullifier_key, owner_key};
use scs_crypto::pq::spend::{decode_canonical, expand};
use scs_wallet::seed::MasterSeed;
use scs_wallet::WalletKeys;
use zeroize::Zeroizing;

const WALLET09_NK: &str = "141b73277461cb1a4223fa6f188950741741e76226b2d64b0f19c312c518e53f";
const WALLET09_CM_1000: &str = "a8d3461579de3513ea34aa2319b2f40d23066f5ff97fa77c729ce649cc1ec853";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn qa_pinned_wallet_nk_and_cm() {
    let wallet = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([9; 32])));
    let material = wallet.spend_material();
    assert_eq!(hex(material.nk_bytes().as_ref()), WALLET09_NK);
    assert_eq!(*nullifier_key(material.sk()), *material.nk());
    assert_eq!(
        *expand(&wallet.spend_seed()).nk(),
        *material.nk(),
        "spend_material is expand(spend_seed)"
    );
    let rho = decode_canonical(&[3u8; 32]).expect("rho");
    let rcm = decode_canonical(&[4u8; 32]).expect("rcm");
    let cm = note_commitment(&owner_key(material.sk()), 1_000, &rho, &rcm).expect("cm");
    assert_eq!(hex(&cm), WALLET09_CM_1000);

    let other = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([8; 32])));
    assert_ne!(hex(other.spend_material().nk_bytes().as_ref()), WALLET09_NK);
}
