//! Correctness and zero-knowledge checks for the Plonky3 candidate.

use bakeoff_plonky3::ext5::*;
use bakeoff_plonky3::*;
use p3_commit::Pcs;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_uni_stark::{StarkGenericConfig, prove, verify};
use rand::SeedableRng;
use rand::rngs::SmallRng;

const HEIGHT: usize = 256;
const P: Params = Params::PROVEN_128;

fn setup(
    spends: usize,
    height: usize,
    seed: u64,
) -> (SpendAir, Vec<Val>, p3_matrix::dense::RowMajorMatrix<Val>) {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (root, s) = random_spends(&mut rng, spends);
    for sp in &s {
        assert_eq!(root_of(sp), root);
    }
    let air = SpendAir::new(spends, height);
    let pv = public_values(&root, &s);
    let trace = generate_trace(&air, &s);
    (air, pv, trace)
}

#[test]
fn min_height_meets_the_hiding_budget() {
    // 2 * (80 + 5 * 2) = 180 rows, rounded up to 256.
    assert_eq!(P.min_height(1, EXT_DEGREE), HEIGHT);
    assert_eq!(P.min_height(7, EXT_DEGREE), HEIGHT);
    assert_eq!(P.min_height(8, EXT_DEGREE), 512);
    // Plonky3's benchmark set with the degree-4 field: 2 * (100 + 4 * 2) = 216.
    assert_eq!(Params::BENCHMARK_ZK.min_height(1, 4), 256);
}

#[test]
fn one_spend_proves_and_verifies_with_zk() {
    let (air, pv, trace) = setup(1, HEIGHT, 1);
    let config = zk_config(P);
    let proof = prove(&config, &air, trace, &pv).expect("prove");
    verify(&config, &air, &proof, &pv).expect("verify");
}

#[test]
fn two_spends_prove_and_verify_with_zk() {
    let (air, pv, trace) = setup(2, HEIGHT, 2);
    let config = zk_config(P);
    let proof = prove(&config, &air, trace, &pv).expect("prove");
    verify(&config, &air, &proof, &pv).expect("verify");
}

#[test]
fn wrong_root_or_nullifier_is_rejected() {
    let (air, pv, trace) = setup(1, HEIGHT, 3);
    let config = zk_config(P);
    let proof = prove(&config, &air, trace, &pv).expect("prove");
    let mut bad_root = pv.clone();
    bad_root[0] += Val::ONE;
    assert!(verify(&config, &air, &proof, &bad_root).is_err());
    let mut bad_null = pv.clone();
    bad_null[DIGEST + 3] += Val::ONE;
    assert!(verify(&config, &air, &proof, &bad_null).is_err());
}

/// A trace that breaks the circuit must not yield a proof that verifies.
/// In debug builds Plonky3's prover checks every constraint and panics.
#[test]
fn bad_witness_does_not_verify() {
    for (row, col, label) in [
        (5, BIT, "non-boolean bit"),
        (7, SECRET, "secret changes mid-block"),
        (0, 3, "leaf input"),
    ] {
        let (air, pv, mut trace) = setup(1, HEIGHT, 4);
        let w = trace.width();
        trace.values[row * w + col] += Val::from_u32(2);
        let config = zk_config(P);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&config, &air, trace, &pv)
                .ok()
                .map(|p| verify(&config, &air, &p, &pv).is_ok())
        }));
        let outcome = match &result {
            Err(_) => "prover panicked (debug constraint check)",
            Ok(None) => "prover refused",
            Ok(Some(false)) => "proof produced, verifier rejected it",
            Ok(Some(true)) => "ACCEPTED",
        };
        eprintln!("{label}: {outcome}");
        assert!(
            !matches!(result, Ok(Some(true))),
            "{label}: a broken trace produced a valid proof"
        );
    }
}

/// ADR 0010 zero-knowledge test: a small secret in an otherwise known trace
/// must not be recoverable from what the proof publishes.
///
/// The hidden cell is the sibling column on the last padding row. The AIR
/// leaves it unconstrained and no public value depends on it, so anything an
/// attacker learns about it comes from the proof alone. The attacker knows
/// every other cell and tries all 256 values by recomputing the trace
/// commitment.
#[test]
fn small_secret_is_recoverable_without_hiding_and_not_with_it() {
    let (air, pv, base) = setup(1, HEIGHT, 5);
    let w = base.width();
    let cell = (HEIGHT - 1) * w + SIBLING;
    let secret = Val::from_u32(173);
    let with = |v: Val| {
        let mut t = base.clone();
        t.values[cell] = v;
        t
    };

    // Control: the same circuit and FRI parameters without hiding.
    let plain = plain_config(P);
    let proof = prove(&plain, &air, with(secret), &pv).expect("prove");
    verify(&plain, &air, &proof, &pv).expect("verify");
    let pcs = plain.pcs();
    let domain = <PlainPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(pcs, HEIGHT);
    let found: Vec<u32> = (0..256u32)
        .filter(|&v| {
            let (c, _) = <PlainPcs as Pcs<Challenge, Challenger>>::commit(
                pcs,
                [(domain, with(Val::from_u32(v)))],
            )
            .expect("commit");
            c == proof.commitments.trace
        })
        .collect();
    assert_eq!(
        found,
        vec![173],
        "without hiding, the trace commitment gives the secret away"
    );

    // Candidate: hiding FRI and hiding Merkle commitments. The attacker can
    // recompute only deterministic commitments, and none matches.
    let zk = zk_config(P);
    let zk_proof = prove(&zk, &air, with(secret), &pv).expect("prove");
    verify(&zk, &air, &zk_proof, &pv).expect("verify");
    let plain_commits_hit = (0..256u32).any(|v| {
        let (c, _) = <PlainPcs as Pcs<Challenge, Challenger>>::commit(
            pcs,
            [(domain, with(Val::from_u32(v)))],
        )
        .expect("commit");
        postcard::to_allocvec(&c).unwrap()
            == postcard::to_allocvec(&zk_proof.commitments.trace).unwrap()
    });
    assert!(!plain_commits_hit);

    // And the hiding prover's output is randomised: the same witness proved
    // twice gives different commitments and different opened values.
    let again = prove(&zk, &air, with(secret), &pv).expect("prove");
    assert_ne!(
        postcard::to_allocvec(&again.commitments.trace).unwrap(),
        postcard::to_allocvec(&zk_proof.commitments.trace).unwrap()
    );
    assert_ne!(
        again.opened_values.trace_local,
        zk_proof.opened_values.trace_local
    );

    // Without hiding, the same witness proved twice is the same proof.
    let plain_again = prove(&plain, &air, with(secret), &pv).expect("prove");
    assert_eq!(
        postcard::to_allocvec(&plain_again).unwrap(),
        postcard::to_allocvec(&proof).unwrap()
    );
}

/// The AIR's permutation is the standard Plonky3 KoalaBear Poseidon2.
#[test]
fn permutation_matches_plonky3_default_poseidon2() {
    use p3_symmetric::Permutation;
    let input: [Val; WIDTH] = core::array::from_fn(|i| Val::from_u32(i as u32 * 7 + 1));
    let reference = p3_koala_bear::default_koalabear_poseidon2_16().permute(input);
    assert_eq!(permute(input).1, reference);
}
