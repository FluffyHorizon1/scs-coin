//! Key derivation by SHAKE256 with length-prefixed domain separation.
//!
//! This is the XOF counterpart of [`crate::hash::domain_separated_sha3_256`]:
//! a fixed encoding fed to SHAKE256 (FIPS 202, via the `sha3` crate). It is
//! not a new hash function and not a new KDF construction. Every input is
//! length-prefixed, so no two distinct `(domain, info, ikm)` triples share an
//! encoding.
//!
//! Use it to derive independent keys from one high-entropy secret, such as a
//! wallet's master seed. It is not a password hash: a low-entropy input needs
//! a memory-hard function (Argon2id) first.

use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

/// Fixed tag mixed into every [`shake256_derive`] call.
const KDF_TAG: &[u8] = b"scs-coin/kdf/shake256/v1";

/// Fill `out` with SHAKE256 output keyed by `ikm`.
///
/// The encoding is:
///
/// ```text
/// SHAKE256(
///     b"scs-coin/kdf/shake256/v1"
///     || u64_le(domain.len()) || domain
///     || u64_le(info.len())   || info
///     || u64_le(ikm.len())    || ikm
///     || u64_le(out.len())
/// )
/// ```
///
/// The output length is part of the input, so a 32-byte and a 64-byte
/// derivation with the same arguments are unrelated rather than prefixes of
/// each other. `domain` names the protocol and version, `info` names the
/// purpose and index, and `ikm` is the secret. Callers zeroize `out` when it
/// holds key material.
pub fn shake256_derive(domain: &[u8], info: &[u8], ikm: &[u8], out: &mut [u8]) {
    let mut xof = Shake256::default();
    xof.update(KDF_TAG);
    for part in [domain, info, ikm] {
        xof.update(&(part.len() as u64).to_le_bytes());
        xof.update(part);
    }
    xof.update(&(out.len() as u64).to_le_bytes());
    xof.finalize_xof().read(out);
}

#[cfg(test)]
mod tests {
    use super::shake256_derive;
    use sha3::digest::{ExtendableOutput, XofReader};
    use sha3::Shake256;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn shake256_matches_fips_202_empty_message() {
        // FIPS 202 SHAKE256("") first 32 bytes, NIST example values.
        let mut out = [0u8; 32];
        Shake256::default().finalize_xof().read(&mut out);
        assert_eq!(
            hex(&out),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"
        );
    }

    #[test]
    fn derivation_is_deterministic_and_separated() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        shake256_derive(b"d", b"i", b"k", &mut a);
        shake256_derive(b"d", b"i", b"k", &mut b);
        assert_eq!(a, b);

        let mut other = [0u8; 32];
        shake256_derive(b"d", b"j", b"k", &mut other);
        assert_ne!(a, other);
        shake256_derive(b"e", b"i", b"k", &mut other);
        assert_ne!(a, other);
        shake256_derive(b"d", b"i", b"l", &mut other);
        assert_ne!(a, other);
    }

    #[test]
    fn length_prefixes_stop_boundary_shifts() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        shake256_derive(b"ab", b"c", b"k", &mut a);
        shake256_derive(b"a", b"bc", b"k", &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn output_length_is_bound() {
        let mut short = [0u8; 32];
        let mut long = [0u8; 64];
        shake256_derive(b"d", b"i", b"k", &mut short);
        shake256_derive(b"d", b"i", b"k", &mut long);
        assert_ne!(short[..], long[..32]);
    }

    #[test]
    fn pinned_vectors_match_an_independent_implementation() {
        // Computed with Python's hashlib.shake_256 over the documented
        // encoding. Recompute only with a deliberate bump of KDF_TAG.
        let mut short = [0u8; 32];
        shake256_derive(b"domain", b"info", b"ikm", &mut short);
        assert_eq!(
            hex(&short),
            "2f0cf39b64ba3eaf1099781e409b6cbab2fb6f5718c01d0b7d2e1b57d24ce54b"
        );
        let mut long = [0u8; 64];
        shake256_derive(b"domain", b"info", b"ikm", &mut long);
        assert_eq!(
            hex(&long),
            "951826489461c06b09d68fba40ba31e26b5784663fb7c0eda5ee455455c9aec2\
             e7bc027a5b8c507c9d74ff48042533b1a541b292c59e0c77a178c65e5d8c6ad2"
        );
    }
}
