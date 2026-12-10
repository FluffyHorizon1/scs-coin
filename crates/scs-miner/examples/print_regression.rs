//! Prints RandomX of the regression input under the testnet key, with the
//! JIT and with the interpreter. Used to pin `TESTNET_REGRESSION_HEX`.

use scs_miner::hex;
use scs_miner::pow::{Hasher, HasherOptions, Mode, TESTNET_KEY, TESTNET_REGRESSION_INPUT};

fn main() {
    for jit in [true, false] {
        let h = Hasher::new(
            TESTNET_KEY,
            HasherOptions {
                mode: Mode::Light,
                large_pages: false,
                jit,
            },
        )
        .expect("hasher");
        let out = h.hash(TESTNET_REGRESSION_INPUT).expect("hash");
        println!("jit {jit}: {}", hex::encode(&out));
    }
}
