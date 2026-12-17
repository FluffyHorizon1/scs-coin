//! Wallet keystore file decoder on arbitrary bytes.
//!
//! Untrusted input: a keystore file on disk may be truncated, corrupted or
//! planted. `Keystore::from_bytes` must never panic, and a file it accepts
//! must re-encode to the same bytes. Opening (Argon2id) is not fuzzed: the
//! decoder already refuses KDF parameters outside policy, and a policy-sized
//! Argon2id per input would make the run useless.
#![no_main]

use libfuzzer_sys::fuzz_target;
use scs_wallet::Keystore;

fuzz_target!(|data: &[u8]| {
    if let Ok(ks) = Keystore::from_bytes(data) {
        assert_eq!(
            ks.to_bytes(),
            data,
            "keystore decode accepted a non-canonical file"
        );
    }
});
