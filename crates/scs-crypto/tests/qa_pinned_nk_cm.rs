//! QA (SCS Coin QA, 17 Dec 2026): pinned nk, pk and cm vectors for the
//! Poseidon2 circuit hashes from #46 and #48. Test-only.
//!
//! Any change to the permutation, the tags (PKEY, NKEY, NOTE), the input
//! layout, the value limb split, the limb byte order or the spend-seed
//! expansion breaks one of these. The same constants are asserted against
//! the prototype AIR (bakeoff_transfer::nk_of, pk_of, Note::commitment) in
//! research/pq-bakeoff/transfer-air/tests/qa_pinned_nk_cm.rs.
//!
//! The seeds and sk values are fixed public test patterns, not keys.
//! PROVISIONAL, pending B-N6 and B-N7: if the hash is changed on purpose,
//! regenerate these and say so in the PR.

use scs_crypto::pq::circuit_hash::{
    note_commitment, nullifier_key, owner_key, value_limbs, DIGEST, TAG_CM, TAG_NK, TAG_PK,
};
use scs_crypto::pq::spend::{encode_limbs, expand, KOALABEAR_MODULUS};

const FIXED_SK: [u32; DIGEST] = [1, 2, 3, 4, 5, 6, 7, 8];
const FIXED_NK: [u32; DIGEST] = [
    1714086368, 947265987, 838627821, 1891706288, 479097450, 1367662417, 1028843867, 1116963775,
];
const FIXED_PK: [u32; DIGEST] = [
    2025781042, 33028660, 1542720003, 1735888134, 334174850, 2110575681, 973519947, 748751327,
];
/// cm(pk(FIXED_SK), 1000, rho = [3; 8], rcm = [4; 8]).
const FIXED_CM_1000: &str = "2d5dd96114bb3a1a4b0b1b71cde2f85a660c1f0abbe6887ecbf72929489e5109";
/// cm(pk(FIXED_SK), u128::MAX, rho = rcm = [p - 1; 8]).
const FIXED_CM_MAX: &str = "cd3f2f0c72b6e463949d0705aef89b684ea6561cffef76475bb6a83bc308db67";
/// cm(pk(FIXED_SK), 0, rho = rcm = [0; 8]).
const FIXED_CM_ZERO: &str = "285b875e51ecaa5989ffbf6c42471f3aca854363bf681a6cd6c0635c7519491b";

const SEED07_SK: [u32; DIGEST] = [
    288648568, 1823334095, 1995052289, 938179965, 805136187, 464223778, 434289328, 1130213643,
];
const SEED07_NK: [u32; DIGEST] = [
    1482304436, 2079115638, 633722366, 10290883, 970602402, 221732086, 1121140512, 1131375625,
];
const SEED07_PK: [u32; DIGEST] = [
    1615950635, 1441697299, 867923823, 111055826, 1007541130, 1413823982, 1020425435, 1357080247,
];
const SEED07_CM_1000: &str = "b4c5344793fce64bcdd93577c358ef5a03aed76e1c65f16690466a7a64fd680a";

const SEED00_SK: [u32; DIGEST] = [
    1441984409, 1562773282, 2038553843, 2105224898, 1182470245, 1450533885, 2011823225, 1512726495,
];
const SEED00_NK: [u32; DIGEST] = [
    936644678, 191680045, 1343746884, 1504296779, 1471967991, 729734830, 1875240087, 441515659,
];
const SEED00_PK: [u32; DIGEST] = [
    238457004, 728203957, 1845132805, 1277639559, 1395560265, 462944863, 1453725233, 659464623,
];
const SEED00_CM_1000: &str = "4ac6415072ccbf142e472c1b3205b67169e9d814d731ff4f84f1a31eeba72603";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn qa_tags_are_the_ascii_constants() {
    assert_eq!(TAG_PK.to_be_bytes(), *b"PKEY");
    assert_eq!(TAG_NK.to_be_bytes(), *b"NKEY");
    assert_eq!(TAG_CM.to_be_bytes(), *b"NOTE");
}

#[test]
fn qa_pinned_nk_and_pk_for_a_fixed_sk() {
    assert_eq!(*nullifier_key(&FIXED_SK), FIXED_NK);
    assert_eq!(*owner_key(&FIXED_SK), FIXED_PK);
    assert_ne!(FIXED_NK, FIXED_PK, "nk and pk must be domain-separated");
}

#[test]
fn qa_pinned_cm_for_a_fixed_sk() {
    let pk = owner_key(&FIXED_SK);
    let m = KOALABEAR_MODULUS - 1;
    assert_eq!(
        hex(&note_commitment(&pk, 1_000, &[3; DIGEST], &[4; DIGEST]).unwrap()),
        FIXED_CM_1000
    );
    assert_eq!(
        hex(&note_commitment(&pk, u128::MAX, &[m; DIGEST], &[m; DIGEST]).unwrap()),
        FIXED_CM_MAX
    );
    assert_eq!(
        hex(&note_commitment(&pk, 0, &[0; DIGEST], &[0; DIGEST]).unwrap()),
        FIXED_CM_ZERO
    );
    assert_eq!(value_limbs(u128::MAX), [0xffff; DIGEST]);
    assert_eq!(value_limbs(1_000), [1_000, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn qa_cm_changes_with_each_input() {
    let pk = owner_key(&FIXED_SK);
    let base = note_commitment(&pk, 1_000, &[3; DIGEST], &[4; DIGEST]).unwrap();
    let nk_as_pk = nullifier_key(&FIXED_SK);
    let mut rho = [3; DIGEST];
    rho[7] = 4;
    let mut rcm = [4; DIGEST];
    rcm[7] = 5;
    for other in [
        note_commitment(&pk, 1_001, &[3; DIGEST], &[4; DIGEST]).unwrap(),
        note_commitment(&nk_as_pk, 1_000, &[3; DIGEST], &[4; DIGEST]).unwrap(),
        note_commitment(&pk, 1_000, &rho, &[4; DIGEST]).unwrap(),
        note_commitment(&pk, 1_000, &[3; DIGEST], &[4; DIGEST].map(|l| l + 1)).unwrap(),
        note_commitment(&pk, 1_000, &[4; DIGEST], &[3; DIGEST]).unwrap(),
    ] {
        assert_ne!(other, base);
    }
    // H(rho || rcm) is cut to 7 limbs inside cm; the last rcm input limb must still bind.
    assert_ne!(
        note_commitment(&pk, 1_000, &[3; DIGEST], &rcm).unwrap(),
        base,
        "the last rcm limb must still bind the commitment"
    );
}

#[test]
fn qa_non_canonical_rho_or_rcm_has_no_commitment() {
    let pk = owner_key(&FIXED_SK);
    let mut bad = [0; DIGEST];
    bad[0] = KOALABEAR_MODULUS;
    assert_eq!(note_commitment(&pk, 1, &bad, &[0; DIGEST]), None);
    assert_eq!(note_commitment(&pk, 1, &[0; DIGEST], &bad), None);
    bad[0] = u32::MAX;
    assert_eq!(note_commitment(&pk, 1, &[0; DIGEST], &bad), None);
}

#[test]
fn qa_pinned_spend_seed_expansion_nk_pk_cm() {
    for (seed, sk, nk, pk, cm) in [
        (
            [0x07u8; 32],
            SEED07_SK,
            SEED07_NK,
            SEED07_PK,
            SEED07_CM_1000,
        ),
        (
            [0x00u8; 32],
            SEED00_SK,
            SEED00_NK,
            SEED00_PK,
            SEED00_CM_1000,
        ),
    ] {
        let material = expand(&seed);
        assert_eq!(*material.sk(), sk, "sk for seed {:02x}", seed[0]);
        assert_eq!(*material.nk(), nk, "nk for seed {:02x}", seed[0]);
        assert_eq!(*nullifier_key(&sk), nk);
        assert_eq!(*material.nk_bytes(), *encode_limbs(&nk));
        assert_eq!(*material.sk_bytes(), *encode_limbs(&sk));
        let owner = owner_key(material.sk());
        assert_eq!(*owner, pk, "pk for seed {:02x}", seed[0]);
        assert_eq!(
            hex(&note_commitment(&owner, 1_000, &[3; DIGEST], &[4; DIGEST]).unwrap()),
            cm
        );
        assert!(sk.iter().chain(&nk).all(|l| *l < KOALABEAR_MODULUS));
    }
}
