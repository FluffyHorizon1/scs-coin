//! One prove/verify measurement. Ignored by `cargo test` so the default run
//! stays fast. Run it with:
//!
//! ```text
//! cargo test --release --manifest-path research/pq-bakeoff/Cargo.toml \
//!   -p bakeoff-transfer --test measure -- --ignored --nocapture
//! ```

use std::time::Instant;

use bakeoff_plonky3::ext5::*;
use bakeoff_transfer::*;
use p3_uni_stark::{prove, verify};
use rand::SeedableRng;
use rand::rngs::SmallRng;

#[test]
#[ignore = "proves one transfer; run in release when recording sizes"]
fn one_in_one_out_at_provisional_depth() {
    let mut rng = SmallRng::seed_from_u64(11);
    let (root, inputs, outputs) = random_transfer(&mut rng, &[10], &[9], 1);
    assert!(values_conserve(&[10], &[9], 1));
    let height = min_height(Params::PROVEN_128, EXT_DEGREE, 1, 1);
    let air = TransferAir::new(1, 1, height);
    let pv = public_values(&root, &inputs, &outputs, 1, &binding_from_hash(&[0x5c; 32]));
    let trace = generate_trace(&air, &inputs, &outputs, 1);
    let config = zk_config(Params::PROVEN_128);
    let started = Instant::now();
    let proof = prove(&config, &air, trace, &pv).expect("prove");
    let prove_ms = started.elapsed().as_secs_f64() * 1_000.0;
    let bytes = postcard::to_allocvec(&proof).expect("serialise").len();
    let started = Instant::now();
    verify(&config, &air, &proof, &pv).expect("verify");
    let verify_ms = started.elapsed().as_secs_f64() * 1_000.0;
    eprintln!(
        "transfer 1-in/1-out depth={} cols={} rows={} proof_bytes={bytes} prove_ms={prove_ms:.1} verify_ms={verify_ms:.2}",
        air.depth(),
        air.width_cols(),
        air.height(),
    );
    assert!(bytes > 50_000, "proof was unexpectedly small");
}
