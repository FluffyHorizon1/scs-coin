//! Provisional expansion of a wallet spend seed.
//!
//! **PROVISIONAL, pending Finnian's decision on B-N7** (keystore and
//! key-derivation policy). ADR 0011 records an Orchard-style note: a spend
//! key `sk`, and a nullifier key. It does not fix the byte map from the
//! wallet's spend seed. This module is a testnet stand-in.
//!
//! **Testnet only. Not audited.**
//!
//! The KDF is [`crate::kdf::shake256_derive`] (SHAKE256, FIPS 202, the `sha3`
//! crate). Nothing here is a new hash.
//!
//! | Output | How | What it is |
//! | --- | --- | --- |
//! | `sk` | SHAKE256, `info` `sk` ‖ `u32_le(counter)` | Eight canonical KoalaBear limbs |
//! | `nk` | Poseidon2 `H(sk ‖ TAG_NK ‖ 0^7)` | The prototype circuit's nullifier key |
//! | incoming | SHAKE256, `info` `incoming-ml-kem-768` | 64-byte ML-KEM-768 seed `d ‖ z`, the only receive key |
//!
//! The incoming seed is the recipient's decapsulation seed and the wallet's
//! only ML-KEM receive key. It is not a view key. ADR 0010 has no view key.
//!
//! **PROVISIONAL, pending Finnian's decision on B-N7.** `nk` is
//! [`super::circuit_hash::nullifier_key`], the same input the prototype AIR
//! hashes in-circuit. There is no SHAKE256 `nk`.
//!
//! KoalaBear's modulus is `2^31 − 2^24 + 1`, the field Plonky3 publishes and
//! the prototype AIR uses. Reducing into that range is an integer bound. It
//! is not a field implementation.
//!
//! Every secret buffer in this module is [`Zeroizing`]. The functions return
//! those buffers. They do not copy a seed out into a plain array.

use core::fmt;

use zeroize::Zeroizing;

use crate::kdf::shake256_derive;

/// Domain of every expansion. Provisional.
pub const DERIVE_DOMAIN: &[u8] = b"scs-coin/testnet/spend-seed/v1";

/// KoalaBear modulus, `2^31 - 2^24 + 1`.
pub const KOALABEAR_MODULUS: u32 = (1 << 31) - (1 << 24) + 1;

/// Field elements in one spend or nullifier key.
pub const LIMBS: usize = 8;

/// Bytes in the canonical encoding of [`LIMBS`] elements.
pub const DIGEST_LEN: usize = LIMBS * 4;

const SK_LABEL: &[u8] = b"sk";
const KEM_INFO: &[u8] = b"incoming-ml-kem-768";

/// How many SHAKE blocks to try before treating the sampler as stuck.
const MAX_BLOCKS: u32 = 64;

/// `sk`, `nk`, and the incoming ML-KEM seed from one spend seed.
///
/// Not `Clone`. `Debug` is redacted.
pub struct SpendMaterial {
    sk: Zeroizing<[u32; LIMBS]>,
    nk: Zeroizing<[u32; LIMBS]>,
    incoming: Zeroizing<[u8; 64]>,
}

impl SpendMaterial {
    /// The note spend key, eight canonical KoalaBear limbs.
    #[must_use]
    pub fn sk(&self) -> &[u32; LIMBS] {
        &self.sk
    }

    /// The prototype transfer AIR's nullifier key.
    ///
    /// Eight canonical KoalaBear limbs, `Poseidon2(sk ‖ TAG_NK ‖ 0^7)`.
    /// This is not a second SHAKE sample of the spend seed.
    #[must_use]
    pub fn nk(&self) -> &[u32; LIMBS] {
        &self.nk
    }

    /// The 64-byte ML-KEM-768 seed `d ‖ z`. Borrowed from the zeroizing buffer.
    #[must_use]
    pub fn incoming_seed(&self) -> &[u8; 64] {
        &self.incoming
    }

    /// Canonical 32-byte encoding of `sk`. Zeroized on drop.
    #[must_use]
    pub fn sk_bytes(&self) -> Zeroizing<[u8; DIGEST_LEN]> {
        encode_limbs(&self.sk)
    }

    /// Canonical 32-byte encoding of `nk`. Zeroized on drop.
    #[must_use]
    pub fn nk_bytes(&self) -> Zeroizing<[u8; DIGEST_LEN]> {
        encode_limbs(&self.nk)
    }
}

impl fmt::Debug for SpendMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SpendMaterial(<redacted>)")
    }
}

/// Expand `spend_seed`.
///
/// # Panics
///
/// Panics if 64 blocks of SHAKE output do not yield eight canonical limbs.
/// Each candidate is accepted with probability about one half, so this is a
/// stuck sampler, not a normal return.
#[must_use]
pub fn expand(spend_seed: &[u8; 32]) -> SpendMaterial {
    let mut incoming = Zeroizing::new([0u8; 64]);
    shake256_derive(DERIVE_DOMAIN, KEM_INFO, spend_seed, incoming.as_mut());
    let sk = sample_limbs(spend_seed, SK_LABEL);
    let nk = super::circuit_hash::nullifier_key(&sk);
    SpendMaterial { sk, nk, incoming }
}

/// Little-endian canonical encoding. Each limb is already below the modulus.
#[must_use]
pub fn encode_limbs(limbs: &[u32; LIMBS]) -> Zeroizing<[u8; DIGEST_LEN]> {
    let mut out = Zeroizing::new([0u8; DIGEST_LEN]);
    for (i, limb) in limbs.iter().enumerate() {
        debug_assert!(*limb < KOALABEAR_MODULUS);
        out[i * 4..i * 4 + 4].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// Decode a canonical digest. `None` when any limb is `>=` the modulus,
/// which is how a non-canonical alias (`limb + modulus`) is rejected.
///
/// The returned array is plain. Use it on public digests. Do not pass `sk`
/// or `nk` bytes through it. Those stay in [`SpendMaterial`].
#[must_use]
pub fn decode_canonical(bytes: &[u8; DIGEST_LEN]) -> Option<[u32; LIMBS]> {
    let mut out = [0u32; LIMBS];
    for i in 0..LIMBS {
        let mut limb = [0u8; 4];
        limb.copy_from_slice(&bytes[i * 4..i * 4 + 4]);
        let value = u32::from_le_bytes(limb);
        if value >= KOALABEAR_MODULUS {
            return None;
        }
        out[i] = value;
    }
    Some(out)
}

/// A second encoding of the same first limb, `limb + modulus`, when that
/// sum fits in a `u32`. The ledger must reject it. Public bytes only: this
/// is for nullifier and commitment aliases, which are not secret.
#[must_use]
pub fn noncanonical_alias(bytes: &[u8; DIGEST_LEN]) -> Option<[u8; DIGEST_LEN]> {
    let limbs = decode_canonical(bytes)?;
    let aliased = limbs[0].checked_add(KOALABEAR_MODULUS)?;
    let mut out = *bytes;
    out[..4].copy_from_slice(&aliased.to_le_bytes());
    Some(out)
}

fn sample_limbs(seed: &[u8; 32], label: &[u8]) -> Zeroizing<[u32; LIMBS]> {
    let mut out = Zeroizing::new([0u32; LIMBS]);
    let mut filled = 0;
    for counter in 0..MAX_BLOCKS {
        let mut info = Zeroizing::new([0u8; 16]);
        info[..label.len()].copy_from_slice(label);
        let info_len = label.len() + 4;
        info[label.len()..info_len].copy_from_slice(&counter.to_le_bytes());
        let mut block = Zeroizing::new([0u8; 32]);
        shake256_derive(DERIVE_DOMAIN, &info[..info_len], seed, block.as_mut());
        for chunk in block.as_chunks::<4>().0 {
            let mut limb = [0u8; 4];
            limb.copy_from_slice(chunk);
            let value = u32::from_le_bytes(limb);
            if value < KOALABEAR_MODULUS {
                out[filled] = value;
                filled += 1;
                if filled == LIMBS {
                    return out;
                }
            }
        }
    }
    panic!("spend-seed sampler did not yield {LIMBS} canonical limbs in {MAX_BLOCKS} blocks");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn pinned_expansion_of_a_fixed_seed() {
        // Python hashlib.shake_256 over the documented encoding, with
        // rejection against KOALABEAR_MODULUS. Seed is 32 bytes of 0x07.
        // Recompute only with a deliberate bump of DERIVE_DOMAIN or a label.
        let material = expand(&seed(0x07));
        assert_eq!(
            hex(material.sk_bytes().as_slice()),
            "786d3411cfdead6c0115ea767d7deb373b67fd2f227eab1bb0bae2190bb15d43"
        );
        let nk = super::super::circuit_hash::nullifier_key(material.sk());
        assert_eq!(material.nk(), nk.as_ref());
        // Poseidon2 of this sk. Recompute only if the KoalaBear Poseidon2
        // constants or TAG_NK change. A bump of p3-koala-bear that moves
        // both this crate and the AIR together still fails here.
        assert_eq!(
            hex(material.nk_bytes().as_slice()),
            "b42b5a5876c9ec7bfed5c525c3069d00a237da39f65c370d203fd342096c6f43"
        );
        // cm of pk = H(sk ‖ TAG_PK), value 1000, rho limbs 3, rcm limbs 4.
        let pk = super::super::circuit_hash::owner_key(material.sk());
        let cm = super::super::circuit_hash::note_commitment(&pk, 1_000, &[3; 8], &[4; 8])
            .expect("canonical note");
        assert_eq!(
            hex(&cm),
            "b4c5344793fce64bcdd93577c358ef5a03aed76e1c65f16690466a7a64fd680a"
        );
        assert_eq!(
            hex(material.incoming_seed()),
            "3ecd5914c026c677af5713c017f62b8865f4b07df88ee6d2a0fe6f9017a852c3\
             20ea2446a7eaaaafd6ad4f45f65f7664e72b4168eb1c4920afdbc40b0c05ad15"
        );
    }

    #[test]
    fn keys_are_separated_and_deterministic() {
        let a = expand(&seed(1));
        let again = expand(&seed(1));
        let b = expand(&seed(2));
        assert_eq!(a.sk_bytes().as_slice(), again.sk_bytes().as_slice());
        assert_eq!(a.nk_bytes().as_slice(), again.nk_bytes().as_slice());
        assert_eq!(a.incoming_seed(), again.incoming_seed());
        assert_ne!(a.sk_bytes().as_slice(), a.nk_bytes().as_slice());
        assert_ne!(a.sk_bytes().as_slice(), &a.incoming_seed()[..32]);
        assert_ne!(a.sk_bytes().as_slice(), b.sk_bytes().as_slice());
        assert_ne!(a.nk_bytes().as_slice(), b.nk_bytes().as_slice());
        assert_ne!(a.incoming_seed(), b.incoming_seed());
        assert!(format!("{a:?}").contains("redacted"));
        assert!(!format!("{a:?}").contains("sk"));
    }

    #[test]
    fn limbs_are_canonical_and_aliases_are_rejected() {
        let material = expand(&seed(9));
        for bytes in [material.sk_bytes(), material.nk_bytes()] {
            let limbs = decode_canonical(&bytes).expect("canonical");
            assert!(limbs.iter().all(|limb| *limb < KOALABEAR_MODULUS));
            let alias = noncanonical_alias(&bytes).expect("alias fits");
            assert!(decode_canonical(&alias).is_none());
            assert_ne!(alias, *bytes);
        }
    }
}
