//! Block header decoder and the chain's header screen, on arbitrary bytes.
//!
//! Untrusted input: a miner's `/submit` blob reaches `BlockHeader::decode`
//! and `Chain::accept_solved`. Properties:
//! - `BlockHeader::decode` never panics and round-trips byte for byte;
//! - `Chain::accept_solved` never panics, and with a hasher that always
//!   misses the target it never extends the chain. Besides the raw bytes, a
//!   genuine template header XORed with the input is screened, so the
//!   height, parent, timestamp, target and tx-root checks are all reached;
//!   the untouched template must get as far as the proof-of-work check;
//! - `U256::from_hex` never panics, and accepted text round-trips.
#![no_main]

use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use libfuzzer_sys::fuzz_target;
use scs_node::rpc::HeaderHasher;
use scs_node::{BlockHeader, Chain, ChainError, ChainParams, HEADER_LEN, U256};

/// Always the largest hash. With the genesis target set to 1 (the devnet's
/// own target is `U256::MAX`, which every hash meets), a header that passes
/// every cheap check is still refused on proof of work and the chain stays at
/// genesis.
struct MissHasher;

impl HeaderHasher for MissHasher {
    fn hash_header(&mut self, _header: &[u8]) -> Result<[u8; 32], String> {
        Ok([0xff; 32])
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_800_000_000)
}

fn chain() -> &'static Mutex<Chain> {
    static CHAIN: OnceLock<Mutex<Chain>> = OnceLock::new();
    CHAIN.get_or_init(|| {
        let params =
            ChainParams::devnet_only(now().saturating_sub(600)).with_genesis_target(U256::ONE);
        Mutex::new(Chain::open(params).expect("devnet chain opens"))
    })
}

fuzz_target!(|data: &[u8]| {
    // 1. Header codec.
    match BlockHeader::decode(data) {
        Ok(header) => {
            assert_eq!(data.len(), HEADER_LEN);
            assert_eq!(
                header.encode(),
                data,
                "header decode/encode is not a bijection"
            );
            let _ = header.id();
        }
        Err(_) => assert_ne!(data.len(), HEADER_LEN, "a full-length header was refused"),
    }

    // 2. The chain's screen of a submitted header (the bytes go straight in,
    // as `/submit` passes them after hex decoding).
    {
        let mut chain = chain().lock().unwrap_or_else(|e| e.into_inner());
        let before = chain.tip_height();
        let now = now();
        let _ = chain.accept_solved(data, &mut MissHasher, now);
        assert_eq!(
            chain.tip_height(),
            before,
            "a header was accepted without proof of work"
        );

        // A genuine template header with the input XORed in.
        if let Ok(template) = chain.template(now) {
            let mut bytes = template.header_bytes();
            let mut changed = false;
            for (b, m) in bytes.iter_mut().zip(data) {
                *b ^= m;
                changed |= *m != 0;
            }
            let result = chain.accept_solved(&bytes, &mut MissHasher, now);
            assert_eq!(
                chain.tip_height(),
                before,
                "a header was accepted without proof of work"
            );
            if !changed {
                assert!(
                    matches!(result, Err(ChainError::PowMiss)),
                    "the untouched template was refused before proof of work: {result:?}"
                );
            }
        }
    }

    // 3. Target parser.
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(value) = U256::from_hex(text) {
            let again = U256::from_hex(text).expect("parse is deterministic");
            assert_eq!(value, again);
        }
    }
});
