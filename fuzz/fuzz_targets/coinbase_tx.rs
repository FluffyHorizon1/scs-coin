//! Coinbase transaction decoder on arbitrary bytes.
//!
//! Properties: `CoinbaseTx::decode` never panics, and any byte string it
//! accepts re-encodes to exactly the same bytes. A second encoding of one
//! transaction would give two txids for one coinbase (malleability).
#![no_main]

use libfuzzer_sys::fuzz_target;
use scs_node::CoinbaseTx;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = CoinbaseTx::decode(data) {
        let encoded = tx.encode();
        assert_eq!(
            encoded, data,
            "coinbase decode accepted a non-canonical encoding"
        );
        let again = CoinbaseTx::decode(&encoded).expect("re-encoded coinbase decodes");
        assert_eq!(again.txid(), tx.txid());
        assert_eq!(again.leaf(), tx.leaf());
        let _ = tx.witness_id();
    }
});
