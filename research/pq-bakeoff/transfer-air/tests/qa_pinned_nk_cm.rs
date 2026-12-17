//! QA (SCS Coin QA, 17 Dec 2026): the prototype AIR's own hash functions
//! reproduce the nk, pk and cm constants pinned for scs-crypto in
//! crates/scs-crypto/tests/qa_pinned_nk_cm.rs. Test-only. Research code.
//!
//! This side uses only bakeoff_transfer (nk_of, pk_of, Note::commitment),
//! never scs-crypto, so the two pins are independent reproductions of the
//! same values. The sk limbs are fixed public test patterns, not keys.

use bakeoff_transfer::{Digest, Note, Val, nk_of, pk_of};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

const P: u32 = (1 << 31) - (1 << 24) + 1;

fn d(limbs: [u32; 8]) -> Digest {
    limbs.map(Val::from_u32)
}

fn u(digest: &Digest) -> [u32; 8] {
    core::array::from_fn(|i| digest[i].as_canonical_u32())
}

fn cm_hex(digest: &Digest) -> String {
    u(digest)
        .iter()
        .flat_map(|l| l.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn qa_air_reproduces_the_fixed_sk_vectors() {
    let sk = d([1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        u(&nk_of(&sk)),
        [
            1714086368, 947265987, 838627821, 1891706288, 479097450, 1367662417, 1028843867,
            1116963775
        ]
    );
    let pk = pk_of(&sk);
    assert_eq!(
        u(&pk),
        [
            2025781042, 33028660, 1542720003, 1735888134, 334174850, 2110575681, 973519947,
            748751327
        ]
    );
    assert_eq!(
        cm_hex(&Note::new(pk, 1_000, d([3; 8]), d([4; 8])).commitment()),
        "2d5dd96114bb3a1a4b0b1b71cde2f85a660c1f0abbe6887ecbf72929489e5109"
    );
    assert_eq!(
        cm_hex(&Note::new(pk, u128::MAX, d([P - 1; 8]), d([P - 1; 8])).commitment()),
        "cd3f2f0c72b6e463949d0705aef89b684ea6561cffef76475bb6a83bc308db67"
    );
    assert_eq!(
        cm_hex(&Note::new(pk, 0, d([0; 8]), d([0; 8])).commitment()),
        "285b875e51ecaa5989ffbf6c42471f3aca854363bf681a6cd6c0635c7519491b"
    );
}

#[test]
fn qa_air_reproduces_the_spend_seed_vectors() {
    for (sk, nk, pk, cm) in [
        (
            [
                288648568, 1823334095, 1995052289, 938179965, 805136187, 464223778, 434289328,
                1130213643,
            ],
            [
                1482304436, 2079115638, 633722366, 10290883, 970602402, 221732086, 1121140512,
                1131375625,
            ],
            [
                1615950635, 1441697299, 867923823, 111055826, 1007541130, 1413823982, 1020425435,
                1357080247,
            ],
            "b4c5344793fce64bcdd93577c358ef5a03aed76e1c65f16690466a7a64fd680a",
        ),
        (
            [
                1441984409, 1562773282, 2038553843, 2105224898, 1182470245, 1450533885, 2011823225,
                1512726495,
            ],
            [
                936644678, 191680045, 1343746884, 1504296779, 1471967991, 729734830, 1875240087,
                441515659,
            ],
            [
                238457004, 728203957, 1845132805, 1277639559, 1395560265, 462944863, 1453725233,
                659464623,
            ],
            "4ac6415072ccbf142e472c1b3205b67169e9d814d731ff4f84f1a31eeba72603",
        ),
    ] {
        let sk = d(sk);
        assert_eq!(u(&nk_of(&sk)), nk);
        let owner = pk_of(&sk);
        assert_eq!(u(&owner), pk);
        assert_eq!(
            cm_hex(&Note::new(owner, 1_000, d([3; 8]), d([4; 8])).commitment()),
            cm
        );
    }
}
