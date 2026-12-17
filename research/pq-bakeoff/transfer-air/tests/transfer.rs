//! Soundness and zero-knowledge checks for the prototype transfer AIR.

use bakeoff_plonky3::ext5::*;
use bakeoff_transfer::*;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify};
use rand::SeedableRng;
use rand::rngs::SmallRng;

const P: Params = Params::PROVEN_128;
const COIN: u128 = 1_000_000_000_000_000; // 10^15 atomic units (ADR 0006)

struct Case {
    air: TransferAir,
    pv: Vec<Val>,
    trace: RowMajorMatrix<Val>,
}

fn case(seed: u64, ins: &[u128], outs: &[u128], fee: u128) -> Case {
    let mut rng = SmallRng::seed_from_u64(seed);
    let (root, inputs, outputs) = random_transfer(&mut rng, ins, outs, fee);
    build(&root, &inputs, &outputs, fee)
}

fn build(root: &Digest, inputs: &[Input], outputs: &[Note], fee: u128) -> Case {
    let h = min_height(P, EXT_DEGREE, inputs.len(), outputs.len());
    let air = TransferAir::new(inputs.len(), outputs.len(), h);
    let pv = public_values(root, inputs, outputs, fee, &binding_from_hash(&[0x5c; 32]));
    let trace = generate_trace(&air, inputs, outputs, fee);
    Case { air, pv, trace }
}

/// Proves and verifies; `None` if the prover panicked (debug builds check
/// every constraint) or refused.
fn outcome(c: Case) -> Option<bool> {
    let config = zk_config(P);
    let n_in = c.air.input_count();
    let n_out = c.air.output_count();
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        prove(&config, &c.air, c.trace, &c.pv).ok().map(|p| {
            verify_transfer(&c.pv, n_in, n_out, || verify(&config, &c.air, &p, &c.pv)).is_ok()
        })
    }))
    .ok()
    .flatten()
}

fn rejected(label: &str, c: Case) {
    let o = outcome(c);
    eprintln!("{label}: {o:?}");
    assert_ne!(o, Some(true), "{label}: an invalid transfer verified");
}

#[test]
fn two_in_two_out_verifies() {
    let c = case(1, &[7 * COIN, 5 * COIN], &[9 * COIN, 2 * COIN], COIN);
    assert_eq!(c.air.height(), 256);
    assert!(fee_limbs_canonical(&c.pv, 2, 2));
    assert_eq!(outcome(c), Some(true));
}

#[test]
fn large_values_use_every_limb() {
    // The 1,600,000-coin genesis allocation needs more than 64 bits.
    let big = 1_600_000 * COIN;
    let c = case(2, &[big, u128::MAX - big], &[u128::MAX - 3, 2], 1);
    assert_eq!(outcome(c), Some(true));
}

#[test]
fn shapes_other_than_two_by_two_verify() {
    assert_eq!(outcome(case(3, &[10], &[10], 0)), Some(true));
    assert_eq!(outcome(case(4, &[10], &[3, 3, 3], 1)), Some(true));
    assert_eq!(outcome(case(5, &[1, 2, 3, 4], &[9], 1)), Some(true));
}

#[test]
fn creating_value_is_rejected() {
    let mut rng = SmallRng::seed_from_u64(6);
    let (root, inputs, mut outputs) = random_transfer(&mut rng, &[100, 50], &[120, 30], 0);
    outputs[0].limbs = limbs_of(121);
    rejected("outputs exceed inputs", build(&root, &inputs, &outputs, 0));
    let (root, inputs, outputs) = random_transfer(&mut rng, &[100, 50], &[120, 30], 0);
    rejected("fee not covered", build(&root, &inputs, &outputs, 1));
}

#[test]
fn wrapped_limb_is_rejected() {
    // A "negative" output limb balances in the field, but fails the range check.
    let mut rng = SmallRng::seed_from_u64(7);
    let (root, inputs, mut outputs) = random_transfer(&mut rng, &[100, 0], &[100, 0], 0);
    outputs[0].limbs[0] += Val::from_u32(5);
    outputs[1].limbs[0] -= Val::from_u32(5);
    rejected("negative limb", build(&root, &inputs, &outputs, 0));
    // A limb of 2^16 carried by hand instead of into the next limb.
    let (root, inputs, mut outputs) = random_transfer(&mut rng, &[1 << 16, 0], &[0, 1 << 16], 0);
    outputs[1].limbs = [Val::ZERO; LIMBS];
    outputs[1].limbs[0] = Val::from_u32(1 << 16);
    rejected("limb of 2^16", build(&root, &inputs, &outputs, 0));
}

#[test]
fn wrong_key_or_unknown_note_is_rejected() {
    let mut rng = SmallRng::seed_from_u64(8);
    let (root, mut inputs, outputs) = random_transfer(&mut rng, &[10, 10], &[20], 0);
    inputs[0].sk[0] += Val::ONE; // not the owner's key
    rejected("wrong spend key", build(&root, &inputs, &outputs, 0));
    let (root, mut inputs, outputs) = random_transfer(&mut rng, &[10, 10], &[20], 0);
    inputs[1].note.rcm[0] += Val::ONE; // a note that is not in the tree
    rejected("note not in tree", build(&root, &inputs, &outputs, 0));
}

#[test]
fn public_values_are_bound() {
    let c = case(9, &[30, 12], &[40, 1], 1);
    let config = zk_config(P);
    let proof = prove(&config, &c.air, c.trace, &c.pv).expect("prove");
    verify_transfer(&c.pv, 2, 2, || verify(&config, &c.air, &proof, &c.pv)).expect("verify");
    for (idx, label) in [
        (pv_root(), "root"),
        (pv_nf(1) + 2, "nullifier"),
        (pv_cm(2, 0) + 7, "output commitment"),
        (pv_fee(2, 2), "fee"),
        (pv_binding(2, 2) + 9, "transaction binding"),
    ] {
        let mut pv = c.pv.clone();
        pv[idx] += Val::ONE;
        assert!(verify(&config, &c.air, &proof, &pv).is_err(), "{label}");
    }
}

#[test]
fn non_canonical_fee_limb_is_flagged() {
    let c = case(10, &[5], &[5], 0);
    let mut pv = c.pv.clone();
    pv[pv_fee(1, 1)] = -Val::ONE;
    assert!(!fee_limbs_canonical(&pv, 1, 1));
}

#[test]
fn verifier_rejects_a_noncanonical_fee_limb() {
    let c = case(12, &[5], &[4], 1);
    let config = zk_config(P);
    let proof = prove(&config, &c.air, c.trace, &c.pv).expect("prove");
    verify_transfer(&c.pv, 1, 1, || verify(&config, &c.air, &proof, &c.pv)).expect("canonical fee");
    let mut pv = c.pv.clone();
    pv[pv_fee(1, 1)] = Val::from_u32(1 << 16);
    let err = verify_transfer(&pv, 1, 1, || {
        // Not reached: the fee check fails first.
        verify(&config, &c.air, &proof, &pv)
    })
    .expect_err("non-canonical fee");
    assert!(matches!(err, VerifyFailure::NonCanonicalFee));
}

#[test]
fn proofs_of_the_same_transfer_differ() {
    let c = case(11, &[3, 4], &[6, 1], 0);
    let config = zk_config(P);
    let a = prove(&config, &c.air, c.trace.clone(), &c.pv).expect("prove");
    let b = prove(&config, &c.air, c.trace, &c.pv).expect("prove");
    assert_ne!(
        postcard::to_allocvec(&a).unwrap(),
        postcard::to_allocvec(&b).unwrap()
    );
    assert_ne!(a.opened_values.trace_local, b.opened_values.trace_local);
}

#[test]
fn output_rho_must_be_derived_from_the_first_nullifier() {
    // A sender who picks rho freely (the faerie-gold attack) cannot prove.
    let mut rng = SmallRng::seed_from_u64(14);
    let (root, inputs, mut outputs) = random_transfer(&mut rng, &[10, 10], &[15, 5], 0);
    outputs[1].rho = outputs[0].rho; // reuse output 0's rho
    rejected("reused rho", build(&root, &inputs, &outputs, 0));
    let (root, inputs, mut outputs) = random_transfer(&mut rng, &[10, 10], &[15, 5], 0);
    outputs[0].rho[3] += Val::ONE;
    rejected("chosen rho", build(&root, &inputs, &outputs, 0));
}

#[test]
fn nullifiers_follow_the_orchard_rule() {
    let mut rng = SmallRng::seed_from_u64(15);
    let (_, inputs, outputs) = random_transfer(&mut rng, &[10, 10], &[15, 5], 0);
    let nf0 = inputs[0].nullifier();
    // Each output's rho is derived from nf_0 and its index, so the two new
    // notes have distinct rho and, for one owner, distinct nullifiers.
    assert_eq!(outputs[0].rho, derive_rho(&nf0, 0));
    assert_eq!(outputs[1].rho, derive_rho(&nf0, 1));
    assert_ne!(outputs[0].rho, outputs[1].rho);
    let sk = [Val::from_u32(9); 8];
    let nk = nk_of(&sk);
    let a = Note::new(pk_of(&sk), 5, outputs[0].rho, outputs[0].rcm);
    let b = Note::new(pk_of(&sk), 5, outputs[1].rho, outputs[0].rcm);
    assert_ne!(nullifier(&nk, &a), nullifier(&nk, &b));
    // The nullifier also binds the whole note through cm.
    let mut a2 = a.clone();
    a2.rcm[0] += Val::ONE;
    assert_ne!(nullifier(&nk, &a), nullifier(&nk, &a2));
    // And it needs nk, which the owner key pk does not reveal.
    assert_ne!(nk, pk_of(&sk));
}

#[test]
fn wide_transfers_with_full_limbs_verify() {
    // Every limb near its maximum, so the carries are as large as they get.
    let m = u128::MAX / 16;
    assert_eq!(
        outcome(case(12, &[m; 6], &[m, m, m, m, m, m - 5], 5)),
        Some(true)
    );
    assert_eq!(
        outcome(case(13, &[m; 3], &[m / 2; 6], 3 * m - 6 * (m / 2))),
        Some(true)
    );
}

#[test]
fn binding_digest_uses_all_256_bits() {
    let a = binding_from_hash(&[0; 32]);
    let mut h = [0u8; 32];
    h[31] = 0x80;
    let b = binding_from_hash(&h);
    assert_ne!(a, b);
    assert!(
        b.iter()
            .all(|v| p3_field::PrimeField32::as_canonical_u32(v) < 1 << 26)
    );
}
