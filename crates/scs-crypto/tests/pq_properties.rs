//! Property tests for the post-quantum wrappers in `scs_crypto::pq` (QA,
//! test-only).
//!
//! These complement the NIST ACVP vector tests in `src/pq/acvp.rs`. They
//! check the wrapper contracts over random inputs: encodings round-trip,
//! wrong lengths are `PqError::Length`, malformed or inconsistent keys are
//! rejected, and a signature made under one context string does not verify
//! under another (ADR 0010 purpose separation).
//!
//! Key generation, signing and verification are slow compared with integer
//! maths, so case counts are small. SLH-DSA-SHA2-128s signing is the slowest
//! and runs only a couple of cases. Fuzzing belongs in CI, not here.

use proptest::prelude::*;
use scs_crypto::pq::{ml_dsa, ml_kem, slh_dsa, PqError, MAX_CONTEXT_LEN};

/// ML-KEM-768's modulus.
const Q: u16 = 3329;

/// Overwrite the `i`-th 12-bit coefficient of an encoded ML-KEM
/// encapsulation key (FIPS 203 ByteEncode_12: two coefficients per three
/// bytes, little-endian).
fn set_coefficient(ek: &mut [u8], i: usize, v: u16) {
    let j = (i / 2) * 3;
    if i.is_multiple_of(2) {
        ek[j] = (v & 0xFF) as u8;
        ek[j + 1] = (ek[j + 1] & 0xF0) | ((v >> 8) as u8 & 0x0F);
    } else {
        ek[j + 1] = (ek[j + 1] & 0x0F) | (((v & 0x0F) as u8) << 4);
        ek[j + 2] = (v >> 4) as u8;
    }
}

/// Number of encoded coefficients in an ML-KEM-768 encapsulation key
/// (k = 3 polynomials of 256 coefficients, followed by the 32-byte rho).
const EK_COEFFICIENTS: usize = 3 * 256;

/// Byte range of H(ek) inside an expanded ML-KEM-768 decapsulation key:
/// dk = dk_pke (1152) || ek (1184) || H(ek) (32) || z (32).
const DK_HASH: core::ops::Range<usize> = 1152 + 1184..1152 + 1184 + 32;

fn context() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=MAX_CONTEXT_LEN)
}

fn message() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..96)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Every parser rejects every wrong length with the exact expected and
    /// actual lengths, and never panics.
    #[test]
    fn wrong_lengths_are_length_errors(n in 0usize..8_000) {
        let bytes = vec![0u8; n];
        let len = |expected: usize| PqError::Length { expected, actual: n };
        if n != ml_kem::ENCAPSULATION_KEY_LEN {
            prop_assert_eq!(ml_kem::EncapsulationKey::from_bytes(&bytes).err(), Some(len(ml_kem::ENCAPSULATION_KEY_LEN)));
        }
        if n != ml_kem::DECAPSULATION_KEY_LEN {
            prop_assert_eq!(ml_kem::DecapsulationKey::from_bytes(&bytes).err(), Some(len(ml_kem::DECAPSULATION_KEY_LEN)));
        }
        if n != ml_kem::CIPHERTEXT_LEN {
            prop_assert_eq!(ml_kem::Ciphertext::from_bytes(&bytes).err(), Some(len(ml_kem::CIPHERTEXT_LEN)));
        }
        if n != ml_dsa::PUBLIC_KEY_LEN {
            prop_assert_eq!(ml_dsa::PublicKey::from_bytes(&bytes).err(), Some(len(ml_dsa::PUBLIC_KEY_LEN)));
        }
        if n != ml_dsa::SIGNATURE_LEN {
            prop_assert_eq!(ml_dsa::Signature::from_bytes(&bytes).err(), Some(len(ml_dsa::SIGNATURE_LEN)));
        }
        if n != slh_dsa::PUBLIC_KEY_LEN {
            prop_assert_eq!(slh_dsa::PublicKey::from_bytes(&bytes).err(), Some(len(slh_dsa::PUBLIC_KEY_LEN)));
        }
        if n != slh_dsa::SECRET_KEY_LEN {
            prop_assert_eq!(slh_dsa::SecretKey::from_bytes(&bytes).err(), Some(len(slh_dsa::SECRET_KEY_LEN)));
        }
        if n != slh_dsa::SIGNATURE_LEN {
            prop_assert_eq!(slh_dsa::Signature::from_bytes(&bytes).err(), Some(len(slh_dsa::SIGNATURE_LEN)));
        }
    }

    /// Any 1,088 bytes parse as a ciphertext and re-encode unchanged.
    #[test]
    fn ml_kem_ciphertext_round_trips(bytes in proptest::collection::vec(any::<u8>(), ml_kem::CIPHERTEXT_LEN)) {
        let ct = ml_kem::Ciphertext::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&ct.as_bytes()[..], &bytes[..]);
    }

    /// Any 32 bytes parse as an SLH-DSA public key and re-encode unchanged.
    #[test]
    fn slh_dsa_public_key_round_trips(bytes in any::<[u8; slh_dsa::PUBLIC_KEY_LEN]>()) {
        let pk = slh_dsa::PublicKey::from_bytes(&bytes).unwrap();
        prop_assert_eq!(pk.to_bytes(), bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// ML-KEM key derivation is deterministic, the expanded decapsulation key
    /// round-trips through the FIPS 203 §7.3 check, and encapsulation and
    /// decapsulation agree. A ciphertext opened with an unrelated key gives a
    /// different secret (implicit rejection).
    #[test]
    fn ml_kem_keys_round_trip_and_agree(seed in any::<[u8; ml_kem::SEED_LEN]>(), other in any::<[u8; ml_kem::SEED_LEN]>()) {
        prop_assume!(seed != other);
        let dk = ml_kem::DecapsulationKey::from_seed(seed);
        let again = ml_kem::DecapsulationKey::from_seed(seed);
        prop_assert_eq!(&dk.to_bytes()[..], &again.to_bytes()[..]);
        prop_assert_eq!(dk.encapsulation_key().as_bytes(), again.encapsulation_key().as_bytes());

        let parsed = ml_kem::DecapsulationKey::from_bytes(&dk.to_bytes()[..]).unwrap();
        prop_assert_eq!(parsed.encapsulation_key().as_bytes(), dk.encapsulation_key().as_bytes());
        let ek = ml_kem::EncapsulationKey::from_bytes(dk.encapsulation_key().as_bytes()).unwrap();
        prop_assert_eq!(ek.as_bytes(), dk.encapsulation_key().as_bytes());

        let (ct, ss) = ek.encapsulate();
        prop_assert!(dk.decapsulate(&ct).ct_eq(&ss));
        prop_assert!(parsed.decapsulate(&ct).ct_eq(&ss));
        let stranger = ml_kem::DecapsulationKey::from_seed(other);
        prop_assert!(!stranger.decapsulate(&ct).ct_eq(&ss));
    }

    /// The FIPS 203 §7.2 modulus check: an encapsulation key with any
    /// coefficient at or above q is rejected, and rewriting a coefficient to
    /// any reduced value is accepted and re-encodes exactly.
    #[test]
    fn ml_kem_encapsulation_key_modulus_check(
        seed in any::<[u8; ml_kem::SEED_LEN]>(),
        i in 0usize..EK_COEFFICIENTS,
        bad in Q..4096u16,
        good in 0u16..Q,
    ) {
        let dk = ml_kem::DecapsulationKey::from_seed(seed);
        let mut bytes = dk.encapsulation_key().as_bytes().to_vec();
        set_coefficient(&mut bytes, i, bad);
        prop_assert_eq!(ml_kem::EncapsulationKey::from_bytes(&bytes).err(), Some(PqError::InvalidEncapsulationKey));
        set_coefficient(&mut bytes, i, good);
        let ek = ml_kem::EncapsulationKey::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&ek.as_bytes()[..], &bytes[..]);
    }

    /// The FIPS 203 §7.3 hash check: flipping any bit of the embedded H(ek),
    /// or making the embedded ek non-canonical, rejects the decapsulation key.
    #[test]
    fn ml_kem_decapsulation_key_hash_check(
        seed in any::<[u8; ml_kem::SEED_LEN]>(),
        byte in DK_HASH,
        bit in 0u8..8,
        i in 0usize..EK_COEFFICIENTS,
        bad in Q..4096u16,
    ) {
        let dk = ml_kem::DecapsulationKey::from_seed(seed);
        let mut bytes = dk.to_bytes().to_vec();
        bytes[byte] ^= 1 << bit;
        prop_assert_eq!(ml_kem::DecapsulationKey::from_bytes(&bytes).err(), Some(PqError::InvalidDecapsulationKey));

        let mut bytes = dk.to_bytes().to_vec();
        set_coefficient(&mut bytes[1152..1152 + ml_kem::ENCAPSULATION_KEY_LEN], i, bad);
        prop_assert_eq!(ml_kem::DecapsulationKey::from_bytes(&bytes).err(), Some(PqError::InvalidDecapsulationKey));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    /// ML-DSA-65: keys are deterministic in the seed, signatures verify, and
    /// a signature does not verify under another context, another message,
    /// another key, or with any bit flipped.
    #[test]
    fn ml_dsa_sign_verify_and_separation(
        seed in any::<[u8; ml_dsa::SEED_LEN]>(),
        other in any::<[u8; ml_dsa::SEED_LEN]>(),
        msg in message(),
        ctx in context(),
        other_ctx in context(),
        bit in 0usize..ml_dsa::SIGNATURE_LEN * 8,
    ) {
        prop_assume!(seed != other && ctx != other_ctx);
        let sk = ml_dsa::SecretKey::from_seed(seed);
        let same = ml_dsa::SecretKey::from_seed(seed);
        prop_assert_eq!(sk.public_key(), same.public_key());
        let pk = sk.public_key();
        let sig = sk.sign(&msg, &ctx).unwrap();
        prop_assert_eq!(pk.verify(&msg, &ctx, &sig), Ok(()));

        prop_assert_eq!(pk.verify(&msg, &other_ctx, &sig), Err(PqError::Verification));
        let mut other_msg = msg.clone();
        other_msg.push(0x5A);
        prop_assert_eq!(pk.verify(&other_msg, &ctx, &sig), Err(PqError::Verification));
        let stranger = ml_dsa::SecretKey::from_seed(other);
        prop_assert_eq!(stranger.public_key().verify(&msg, &ctx, &sig), Err(PqError::Verification));

        let mut bytes = *sig.as_bytes();
        bytes[bit / 8] ^= 1 << (bit % 8);
        let tampered = ml_dsa::Signature::from_bytes(&bytes).unwrap();
        prop_assert_eq!(pk.verify(&msg, &ctx, &tampered), Err(PqError::Verification));

        let parsed = ml_dsa::Signature::from_bytes(sig.as_bytes()).unwrap();
        prop_assert_eq!(pk.verify(&msg, &ctx, &parsed), Ok(()));
        let pk2 = ml_dsa::PublicKey::from_bytes(pk.as_bytes()).unwrap();
        prop_assert_eq!(&pk2, pk);
    }

    /// The expanded secret key round-trips with its own public key and is
    /// refused with any other public key.
    #[test]
    fn ml_dsa_expanded_key_pair_check(
        seed in any::<[u8; ml_dsa::SEED_LEN]>(),
        other in any::<[u8; ml_dsa::SEED_LEN]>(),
    ) {
        prop_assume!(seed != other);
        let sk = ml_dsa::SecretKey::from_seed(seed);
        let expanded = sk.to_expanded_bytes();
        let back = ml_dsa::SecretKey::from_expanded_bytes(&expanded[..], sk.public_key().clone()).unwrap();
        prop_assert_eq!(back.public_key(), sk.public_key());
        let wrong = ml_dsa::SecretKey::from_seed(other).public_key().clone();
        prop_assert_eq!(
            ml_dsa::SecretKey::from_expanded_bytes(&expanded[..], wrong).err(),
            Some(PqError::InvalidSecretKey)
        );
    }

    /// Contexts longer than 255 bytes are refused by sign and verify, for
    /// both signature schemes, before any signing work is done.
    #[test]
    fn over_long_contexts_are_refused(
        seed in any::<[u8; ml_dsa::SEED_LEN]>(),
        extra in 1usize..64,
        msg in message(),
    ) {
        let long = vec![0xC7u8; MAX_CONTEXT_LEN + extra];
        let sk = ml_dsa::SecretKey::from_seed(seed);
        prop_assert_eq!(sk.sign(&msg, &long).err(), Some(PqError::ContextTooLong));
        let sig = sk.sign(&msg, b"").unwrap();
        prop_assert_eq!(sk.public_key().verify(&msg, &long, &sig), Err(PqError::ContextTooLong));

        let slh = slh_dsa::SecretKey::from_bytes(&slh_key_bytes(seed)).unwrap();
        prop_assert_eq!(slh.sign(&msg, &long).err(), Some(PqError::ContextTooLong));
        let junk = slh_dsa::Signature::from_bytes(&vec![0u8; slh_dsa::SIGNATURE_LEN]).unwrap();
        prop_assert_eq!(slh.public_key().verify(&msg, &long, &junk), Err(PqError::ContextTooLong));
    }

    /// SLH-DSA secret keys round-trip, and a stored root that does not match
    /// the seeds (any flipped bit in PK.root or in a seed) is refused.
    #[test]
    fn slh_dsa_secret_key_round_trip_and_root_check(
        seed in any::<[u8; 32]>(),
        byte in 0usize..slh_dsa::SECRET_KEY_LEN,
        bit in 0u8..8,
    ) {
        let bytes = slh_key_bytes(seed);
        let sk = slh_dsa::SecretKey::from_bytes(&bytes).unwrap();
        prop_assert_eq!(&sk.to_bytes()[..], &bytes[..]);
        let mut bad = bytes;
        bad[byte] ^= 1 << bit;
        // SK.prf (bytes 16..32) is not an input to PK.root, so a flip there
        // gives a different but self-consistent key.
        if (slh_dsa::N..2 * slh_dsa::N).contains(&byte) {
            prop_assert!(slh_dsa::SecretKey::from_bytes(&bad).is_ok());
        } else {
            prop_assert_eq!(slh_dsa::SecretKey::from_bytes(&bad).err(), Some(PqError::InvalidSecretKey));
        }
    }
}

/// A consistent 64-byte SLH-DSA secret key derived from a test seed:
/// SK.seed || SK.prf || PK.seed || PK.root.
fn slh_key_bytes(seed: [u8; 32]) -> [u8; slh_dsa::SECRET_KEY_LEN] {
    let n = slh_dsa::N;
    let mut seeds = slh_dsa::Seeds {
        sk_seed: [0; slh_dsa::N],
        sk_prf: [0; slh_dsa::N],
        pk_seed: [0; slh_dsa::N],
    };
    seeds.sk_seed.copy_from_slice(&seed[..n]);
    seeds.sk_prf.copy_from_slice(&seed[n..]);
    seeds.pk_seed.copy_from_slice(&seed[..n]);
    seeds.pk_seed.reverse();
    let mut out = [0u8; slh_dsa::SECRET_KEY_LEN];
    out.copy_from_slice(&slh_dsa::SecretKey::from_seeds(&seeds).to_bytes()[..]);
    out
}

proptest! {
    // SLH-DSA-SHA2-128s signing is thousands of SHA-256 calls.
    #![proptest_config(ProptestConfig::with_cases(2))]

    /// SLH-DSA signatures verify, re-encode, and do not verify under another
    /// context or message.
    #[test]
    fn slh_dsa_sign_verify_and_separation(
        seed in any::<[u8; 32]>(),
        msg in message(),
        ctx in context(),
        other_ctx in context(),
    ) {
        prop_assume!(ctx != other_ctx);
        let sk = slh_dsa::SecretKey::from_bytes(&slh_key_bytes(seed)).unwrap();
        let pk = sk.public_key();
        let sig = sk.sign(&msg, &ctx).unwrap();
        prop_assert_eq!(pk.verify(&msg, &ctx, &sig), Ok(()));
        let parsed = slh_dsa::Signature::from_bytes(&sig.to_bytes()).unwrap();
        prop_assert_eq!(pk.verify(&msg, &ctx, &parsed), Ok(()));
        prop_assert_eq!(pk.verify(&msg, &other_ctx, &sig), Err(PqError::Verification));
        let mut other_msg = msg.clone();
        other_msg.push(0xA5);
        prop_assert_eq!(pk.verify(&other_msg, &ctx, &sig), Err(PqError::Verification));
    }
}
