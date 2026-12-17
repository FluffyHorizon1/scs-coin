//! Post-quantum key, signature and ciphertext decoders, and the canonical
//! digest decoder used for nullifiers, commitments and anchors.
//!
//! Properties:
//! - every `from_bytes` never panics, and accepted bytes round-trip;
//! - ML-DSA-65 verify never panics, and only the one genuine signature
//!   verifies against the fixed key and message (strong unforgeability);
//! - SLH-DSA verify never panics on arbitrary signatures and contexts;
//! - ML-KEM decapsulation never panics on any well-sized ciphertext;
//! - `decode_canonical` accepts exactly the digests whose eight limbs are
//!   below the KoalaBear modulus, and `noncanonical_alias` output is always
//!   refused by it.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use scs_crypto::pq::spend::{
    decode_canonical, encode_limbs, noncanonical_alias, DIGEST_LEN, KOALABEAR_MODULUS,
};
use scs_crypto::pq::{ml_dsa, ml_kem, slh_dsa};

const MESSAGE: &[u8] = b"scs-coin/testnet/fuzz/pq-codecs/v1";

struct Fixed {
    dsa_pk: ml_dsa::PublicKey,
    dsa_sig: ml_dsa::Signature,
    kem_dk: ml_kem::DecapsulationKey,
    kem_ct: ml_kem::Ciphertext,
    slh_pk: slh_dsa::PublicKey,
    slh_sig: slh_dsa::Signature,
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let dsa = ml_dsa::SecretKey::from_seed(&[0x11; ml_dsa::SEED_LEN]);
        let dsa_sig = dsa.sign(MESSAGE, ml_dsa::CONTEXT_RELEASE).expect("sign");
        let kem_dk = ml_kem::DecapsulationKey::from_seed(&[0x22; ml_kem::SEED_LEN]);
        let (kem_ct, _) = kem_dk.encapsulation_key().encapsulate();
        let slh = slh_dsa::SecretKey::generate();
        let slh_sig = slh.sign(MESSAGE, ml_dsa::CONTEXT_RELEASE).expect("sign");
        Fixed {
            dsa_pk: dsa.public_key().clone(),
            dsa_sig,
            kem_dk,
            kem_ct,
            slh_pk: slh.public_key(),
            slh_sig,
        }
    })
}

/// Pad or cut `data` to `len` so the length-gated decoders see a
/// well-sized input most of the time, while the raw input still covers the
/// wrong lengths.
fn sized(data: &[u8], len: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(len, 0);
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let f = fixed();
    let raw = selector & 0x80 != 0;
    match selector & 0x0f {
        0 => {
            let bytes = if raw {
                rest.to_vec()
            } else {
                sized(rest, ml_kem::ENCAPSULATION_KEY_LEN)
            };
            if let Ok(ek) = ml_kem::EncapsulationKey::from_bytes(&bytes) {
                assert_eq!(&ek.as_bytes()[..], &bytes[..]);
                let _ = ek.encapsulate();
            }
        }
        1 => {
            let bytes = if raw {
                rest.to_vec()
            } else {
                sized(rest, ml_kem::DECAPSULATION_KEY_LEN)
            };
            if let Ok(dk) = ml_kem::DecapsulationKey::from_bytes(&bytes) {
                assert_eq!(&dk.to_bytes()[..], &bytes[..]);
                let _ = dk.decapsulate(&f.kem_ct);
            }
        }
        2 => {
            let bytes = if raw {
                rest.to_vec()
            } else {
                sized(rest, ml_kem::CIPHERTEXT_LEN)
            };
            if let Ok(ct) = ml_kem::Ciphertext::from_bytes(&bytes) {
                assert_eq!(&ct.as_bytes()[..], &bytes[..]);
                let _ = f.kem_dk.decapsulate(&ct);
            }
        }
        3 => {
            let bytes = if raw {
                rest.to_vec()
            } else {
                sized(rest, ml_dsa::PUBLIC_KEY_LEN)
            };
            if let Ok(pk) = ml_dsa::PublicKey::from_bytes(&bytes) {
                assert_eq!(&pk.as_bytes()[..], &bytes[..]);
                let ok = pk
                    .verify(MESSAGE, ml_dsa::CONTEXT_RELEASE, &f.dsa_sig)
                    .is_ok();
                if ok {
                    assert_eq!(pk.as_bytes(), f.dsa_pk.as_bytes(), "a foreign key verified");
                }
            }
        }
        4 => {
            // [ctx_len][ctx][signature bytes]
            let (ctx, sig_bytes) = match rest.split_first() {
                Some((&n, tail)) if !raw => {
                    let n = (n as usize).min(tail.len());
                    (&tail[..n], sized(&tail[n..], ml_dsa::SIGNATURE_LEN))
                }
                _ => (ml_dsa::CONTEXT_RELEASE, rest.to_vec()),
            };
            if let Ok(sig) = ml_dsa::Signature::from_bytes(&sig_bytes) {
                assert_eq!(&sig.as_bytes()[..], &sig_bytes[..]);
                let ok = f.dsa_pk.verify(MESSAGE, ctx, &sig).is_ok();
                if ok {
                    assert_eq!(
                        sig.as_bytes(),
                        f.dsa_sig.as_bytes(),
                        "a second signature verified"
                    );
                    assert_eq!(
                        ctx,
                        ml_dsa::CONTEXT_RELEASE,
                        "a signature verified under another context"
                    );
                }
            }
        }
        5 => {
            let bytes = if raw {
                rest.to_vec()
            } else {
                sized(rest, ml_dsa::SECRET_KEY_LEN)
            };
            let _ = ml_dsa::SecretKey::from_expanded_bytes(&bytes, f.dsa_pk.clone());
        }
        6 => {
            if let Ok(pk) = slh_dsa::PublicKey::from_bytes(rest) {
                assert_eq!(&pk.to_bytes()[..], rest);
                let _ = pk.verify(MESSAGE, ml_dsa::CONTEXT_RELEASE, &f.slh_sig);
            }
            if let Ok(sk) = slh_dsa::SecretKey::from_bytes(rest) {
                assert_eq!(&sk.to_bytes()[..], rest);
            }
        }
        7 => {
            let (ctx, sig_bytes) = match rest.split_first() {
                Some((&n, tail)) if !raw => {
                    let n = (n as usize).min(tail.len());
                    (&tail[..n], sized(&tail[n..], slh_dsa::SIGNATURE_LEN))
                }
                _ => (ml_dsa::CONTEXT_RELEASE, rest.to_vec()),
            };
            if let Ok(sig) = slh_dsa::Signature::from_bytes(&sig_bytes) {
                assert_eq!(sig.to_bytes(), sig_bytes);
                let _ = f.slh_pk.verify(MESSAGE, ctx, &sig);
            }
        }
        _ => {
            let mut digest = [0u8; DIGEST_LEN];
            let n = rest.len().min(DIGEST_LEN);
            digest[..n].copy_from_slice(&rest[..n]);
            let all_below = digest
                .chunks_exact(4)
                .all(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) < KOALABEAR_MODULUS);
            match decode_canonical(&digest) {
                Some(limbs) => {
                    assert!(all_below);
                    assert_eq!(&encode_limbs(&limbs)[..], &digest[..]);
                }
                None => assert!(!all_below),
            }
            if let Some(alias) = noncanonical_alias(&digest) {
                assert_ne!(alias, digest);
                assert_eq!(alias[4..], digest[4..]);
                assert!(
                    decode_canonical(&alias).is_none(),
                    "an alias decoded as canonical"
                );
            }
        }
    }
});
