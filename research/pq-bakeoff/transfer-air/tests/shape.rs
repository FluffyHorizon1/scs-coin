//! Fast checks that do not prove. The soundness suite is `transfer.rs`.

use bakeoff_plonky3::DIGEST;
use bakeoff_transfer::*;
use p3_field::PrimeCharacteristicRing;

#[test]
fn prototype_depth_is_the_documented_default() {
    assert_eq!(PROVISIONAL_DEPTH, 32);
    assert_eq!(DEPTH, 32);
    assert_eq!(in_block(32), IN_BLOCK);
    assert_eq!(IN_BLOCK, 39);
    assert_eq!(
        TreeHash::Poseidon2KoalaBear.id(),
        b"scs-coin/testnet/tree/poseidon2-koalabear/v1"
    );
    let air = TransferAir::new(1, 1, 256);
    assert_eq!(air.depth(), 32);
    assert_eq!(air.hash(), TreeHash::Poseidon2KoalaBear);
    assert_eq!(air.width_cols(), NUM_COLS);
    assert_eq!(used_rows(1, 1), 39 + 32 + 8);
}

#[test]
fn a_shorter_tree_still_opens_and_a_bad_sibling_does_not() {
    let sk = [Val::from_u32(3); DIGEST];
    let note = Note::new(
        pk_of(&sk),
        50,
        [Val::from_u32(1); DIGEST],
        [Val::from_u32(2); DIGEST],
    );
    let cm = note.commitment();
    let (root, paths) = tree_with_depth(4, &[cm]);
    let (siblings, bits) = &paths[0];
    assert_eq!(siblings.len(), 4);
    assert!(path_opens(&cm, siblings, bits, &root));
    let mut bad = siblings.clone();
    bad[0] = [Val::from_u32(9); DIGEST];
    assert!(!path_opens(&cm, &bad, bits, &root));
    let air = TransferAir::with_depth(4, 1, 1, 64);
    assert_eq!(air.depth(), 4);
    assert!(used_rows_at(4, 1, 1) <= 64);
}

#[test]
fn value_conservation_rejects_wrap_and_creation() {
    assert!(values_conserve(&[10, 5], &[12, 2], 1));
    assert!(!values_conserve(&[10], &[11], 0));
    assert!(!values_conserve(&[1], &[0], 2));
    assert!(!values_conserve(&[u128::MAX, 1], &[0], 0));
    assert!(!values_conserve(&[5], &[u128::MAX], 0));
}

#[test]
fn nullifier_bytes_are_canonical_and_an_alias_is_not() {
    let sk = [Val::from_u32(4); DIGEST];
    let nk = nk_of(&sk);
    let note = Note::new(
        pk_of(&sk),
        7,
        [Val::from_u32(8); DIGEST],
        [Val::from_u32(9); DIGEST],
    );
    let bytes = canonical_nullifier(&nk, &note);
    let back = digest_from_canonical(&bytes).expect("canonical");
    assert_eq!(back, nullifier(&nk, &note));
    let alias = noncanonical_alias(&bytes).expect("alias fits");
    assert!(digest_from_canonical(&alias).is_none());
    assert_ne!(alias, bytes);
}
