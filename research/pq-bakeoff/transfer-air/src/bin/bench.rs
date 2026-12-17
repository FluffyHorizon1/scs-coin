//! Proof size, prove and verify time, and Plonky3's security estimate for the
//! prototype transfer AIR at ADR 0011's parameters.
//!
//! `cargo run --release -p bakeoff-transfer --bin bench [runs]`

use std::time::{Duration, Instant};

use bakeoff_plonky3::Challenger;
use bakeoff_plonky3::ext5::*;
use bakeoff_transfer::*;
use p3_air::symbolic::AirLayout;
use p3_commit::Pcs;
use p3_fri::FriParameters;
use p3_uni_stark::{
    GrindingSites, OpeningShape, ProvenSecurity, StarkGenericConfig, StarkSecurityParams, prove,
    verify,
};
use rand::SeedableRng;
use rand::rngs::SmallRng;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let p = Params::PROVEN_128;
    println!(
        "| Inputs | Outputs | Trace rows | Columns | Proof bytes | Prove (median) | Verify (median) | Proven bits |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (n_in, n_out) in [(1, 1), (1, 2), (2, 2), (4, 2), (8, 2), (16, 2)] {
        let mut rng = SmallRng::seed_from_u64((n_in * 100 + n_out) as u64);
        let ins: Vec<u128> = (0..n_in).map(|i| 1_000 + i as u128).collect();
        let total: u128 = ins.iter().sum();
        let mut outs = vec![1u128; n_out];
        outs[0] = total - (n_out as u128 - 1) - 7;
        let (root, inputs, outputs) = random_transfer(&mut rng, &ins, &outs, 7);
        let height = min_height(p, EXT_DEGREE, n_in, n_out);
        let air = TransferAir::new(n_in, n_out, height);
        let pv = public_values(&root, &inputs, &outputs, 7, &binding_from_hash(&[0; 32]));
        let trace = generate_trace(&air, &inputs, &outputs, 7);
        let config = zk_config(p);
        let (mut pt, mut vt, mut size, mut degree_bits) = (Vec::new(), Vec::new(), 0, 0);
        for _ in 0..runs {
            let t = Instant::now();
            let proof = prove(&config, &air, trace.clone(), &pv).expect("prove");
            pt.push(t.elapsed());
            size = postcard::to_allocvec(&proof).expect("serialise").len();
            degree_bits = proof.degree_bits;
            let t = Instant::now();
            verify_transfer(&pv, n_in, n_out, || verify(&config, &air, &proof, &pv))
                .expect("verify");
            vt.push(t.elapsed());
        }
        let fri: FriParameters<()> = p.fri(());
        let domain = <HidingPcs as Pcs<Challenge, Challenger>>::natural_domain_for_degree(
            config.pcs(),
            height,
        );
        let params = StarkSecurityParams::from_air::<Val, Challenge, _>(
            fri.security_regime(),
            &air,
            AirLayout::from_air(&air),
            domain,
            31 * EXT_DEGREE,
            128,
            2,
            OpeningShape::hiding(EXT_DEGREE),
            GrindingSites {
                out_of_domain: config.ood_proof_of_work_bits(),
                ..fri.grinding_sites()
            },
        );
        let proven = ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
        println!(
            "| {n_in} | {n_out} | {height} | {NUM_COLS} | {size} | {:.1} ms | {:.2} ms | {proven} |",
            median(pt).as_secs_f64() * 1e3,
            median(vt).as_secs_f64() * 1e3,
        );
    }
}
