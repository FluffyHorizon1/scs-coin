//! Measure proof size, prove time and verify time for the Plonky3 candidate.
//!
//! `cargo run --release -p bakeoff-plonky3 --bin bench [runs]`
//!
//! Prints one Markdown table row per spend count. Times are medians over
//! `runs` (default 10) on the machine that runs it, single process, with
//! Plonky3's default (non-`parallel`) features.

use std::time::{Duration, Instant};

use bakeoff_plonky3::{
    Challenger, Params, SpendAir, Val, generate_trace, public_values, random_spends,
};
use p3_air::symbolic::AirLayout;
use p3_commit::Pcs;
use p3_fri::FriParameters;
use p3_uni_stark::{
    ConjecturedSecurity, GrindingSites, OpeningShape, ProvenSecurity, StarkGenericConfig,
    StarkSecurityParams, prove, verify,
};
use rand::SeedableRng;
use rand::rngs::SmallRng;

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

macro_rules! run_family {
    ($fam:ident, $label:expr, $params:expr, $runs:expr, $spends:expr) => {{
        use bakeoff_plonky3::$fam::*;
        let p: Params = $params;
        for &spends in $spends {
            let height = p.min_height(spends, EXT_DEGREE);
            let air = SpendAir::new(spends, height);
            let mut rng = SmallRng::seed_from_u64(spends as u64);
            let (root, s) = random_spends(&mut rng, spends);
            let pv = public_values(&root, &s);
            let trace = generate_trace(&air, &s);

            let config = zk_config(p);
            let mut prove_t = Vec::new();
            let mut verify_t = Vec::new();
            let mut size = 0;
            let mut degree_bits = 0;
            for _ in 0..$runs {
                let t = Instant::now();
                let proof = prove(&config, &air, trace.clone(), &pv).expect("prove");
                prove_t.push(t.elapsed());
                size = postcard::to_allocvec(&proof).expect("serialise").len();
                degree_bits = proof.degree_bits;
                let t = Instant::now();
                verify(&config, &air, &proof, &pv).expect("verify");
                verify_t.push(t.elapsed());
            }

            // Security as Plonky3's own estimator reports it for this AIR,
            // these FRI parameters, and the hiding opening shape.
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
                128, // Keccak-256 digests: 128-bit collision resistance
                2,
                OpeningShape::hiding(EXT_DEGREE),
                GrindingSites {
                    out_of_domain: config.ood_proof_of_work_bits(),
                    ..fri.grinding_sites()
                },
            );
            let proven = ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
            let conj = ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits;

            println!(
                "| {} | {} | {} | {} | {height} | {size} | {:.1} ms | {:.2} ms | {proven} | {conj} |",
                $label,
                p.num_queries,
                1 << p.log_blowup,
                spends,
                median(prove_t).as_secs_f64() * 1e3,
                median(verify_t).as_secs_f64() * 1e3,
            );
        }
    }};
}

fn main() {
    let runs: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10);
    let only_one = std::env::args().nth(2).as_deref() == Some("quick");
    let spends: &[usize] = if only_one { &[1] } else { &[1, 2, 4, 8, 16] };
    println!(
        "| Challenge field | Queries | Blowup | Spends | Trace rows | Proof bytes | Prove (median) | Verify (median) | Proven bits | Conjectured bits |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    let configs: Vec<Params> = std::env::var("BAKEOFF_PARAMS")
        .ok()
        .map(|v| {
            v.split(',')
                .map(|t| {
                    let f: Vec<usize> = t.split(':').map(|x| x.parse().unwrap()).collect();
                    Params {
                        log_blowup: f[0],
                        num_queries: f[1],
                        query_pow_bits: f[2],
                    }
                })
                .collect()
        })
        .unwrap_or(vec![Params::BENCHMARK_ZK]);
    for &p in &configs {
        run_family!(ext4, "KoalaBear^4", p, runs, spends);
        run_family!(ext5, "KoalaBear^5", p, runs, spends);
        run_family!(ext8, "KoalaBear^8", p, runs, spends);
    }
}
