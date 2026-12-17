//! ML-DSA-65 (FIPS 204), through `libcrux-ml-dsa`.
//!
//! ADR 0010 uses ML-DSA-65 outside the shielded pool: node identity, release
//! signing, and cold-device approval of a spend's sighash. It is not a spend
//! signature: a public per-spend key would link spends.
//!
//! Signing is the hedged "pure" ML-DSA of FIPS 204 Algorithm 2 with a context
//! string. HashML-DSA (pre-hash) is not exposed.
//!
//! `libcrux-ml-dsa`'s authors state that its field arithmetic, NTT, and
//! serialisation are formally verified (hax and F*). The rest of the
//! algorithm is tested, not proved. SCS has not reviewed that work.

use core::fmt;

use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_dsa::{KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE};
use zeroize::{Zeroize, Zeroizing};

use super::{check_context, random_bytes, to_array, Algorithm, PqError};

/// FIPS 204 context for a node identity signature. Out of the shielded pool.
pub const CONTEXT_NODE_IDENTITY: &[u8] = b"scs-coin/testnet/ml-dsa-65/node-identity/v1";
/// FIPS 204 context for release signing. Out of the shielded pool.
pub const CONTEXT_RELEASE: &[u8] = b"scs-coin/testnet/ml-dsa-65/release/v1";
/// FIPS 204 context for cold-device approval of a spend sighash.
pub const CONTEXT_COLD_APPROVAL: &[u8] = b"scs-coin/testnet/cold-approval/v1";

/// Public-key length in bytes, FIPS 204 Table 2.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Expanded secret-key length in bytes, FIPS 204 Table 2.
pub const SECRET_KEY_LEN: usize = 4032;
/// Signature length in bytes, FIPS 204 Table 2.
pub const SIGNATURE_LEN: usize = 3309;
/// Key-generation seed `ξ` length in bytes (FIPS 204 Algorithm 6).
pub const SEED_LEN: usize = KEY_GENERATION_RANDOMNESS_SIZE;

const _: () = assert!(SEED_LEN == 32);
const _: () = assert!(SIGNING_RANDOMNESS_SIZE == 32);

/// An ML-DSA-65 public (verification) key.
#[derive(Clone)]
pub struct PublicKey(ml_dsa_65::MLDSA65VerificationKey);

/// An ML-DSA-65 secret (signing) key. The expanded key is zeroized on drop.
pub struct SecretKey {
    sk: ml_dsa_65::MLDSA65SigningKey,
    pk: PublicKey,
}

/// An ML-DSA-65 signature.
#[derive(Clone)]
pub struct Signature(ml_dsa_65::MLDSA65Signature);

impl PublicKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::MlDsa65;

    /// Parse an encoded public key. FIPS 204 defines no public-key check
    /// beyond the length: every 1,952-byte string decodes.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        Ok(Self(ml_dsa_65::MLDSA65VerificationKey::new(to_array::<
            PUBLIC_KEY_LEN,
        >(
            bytes
        )?)))
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        self.0.as_ref()
    }

    /// Verify `signature` on `message` under `context`.
    ///
    /// # Errors
    ///
    /// [`PqError::ContextEmpty`] for an empty context,
    /// [`PqError::ContextTooLong`] for a context over 255 bytes, and
    /// [`PqError::Verification`] for any signature that does not verify,
    /// including a malformed one.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), PqError> {
        require_context(context)?;
        ml_dsa_65::verify(&self.0, message, context, &signature.0)
            .map_err(|_| PqError::Verification)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.as_bytes();
        write!(
            f,
            "PublicKey(ML-DSA-65, {:02x}{:02x}{:02x}{:02x}…)",
            b[0], b[1], b[2], b[3]
        )
    }
}

impl SecretKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::MlDsa65;

    /// Generate a key from the operating-system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let seed = random_bytes::<SEED_LEN>();
        Self::from_seed(&seed)
    }

    /// Derive a key from a 32-byte seed `ξ` (FIPS 204
    /// `ML-DSA.KeyGen_internal`). The same seed always gives the same key.
    ///
    /// The seed is borrowed. This function copies it into a local array
    /// for the backend call and zeroizes that local array before returning.
    /// `[u8; N]` is `Copy`, so the backend holds another copy. This function
    /// does not clear that copy, and it does not claim that the backend does.
    /// Store the seed, not the expanded key.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut owned = *seed;
        let pair = ml_dsa_65::generate_key_pair(owned);
        owned.zeroize();
        Self {
            sk: pair.signing_key,
            pk: PublicKey(pair.verification_key),
        }
    }

    /// Build a key from its expanded 4,032-byte encoding and the matching
    /// public key, for interoperability with tools that store expanded keys.
    ///
    /// FIPS 204 gives no check that an expanded secret key is well formed or
    /// that it matches `public_key`. This function signs and verifies a fixed
    /// test message to reject a mismatched pair.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length, and [`PqError::InvalidSecretKey`]
    /// when the pair does not sign and verify.
    pub fn from_expanded_bytes(bytes: &[u8], public_key: PublicKey) -> Result<Self, PqError> {
        let mut raw = Zeroizing::new(to_array::<SECRET_KEY_LEN>(bytes)?);
        let key = Self {
            sk: ml_dsa_65::MLDSA65SigningKey::new(*raw),
            pk: public_key,
        };
        raw.zeroize();
        const PROBE: &[u8] = b"scs-coin/ml-dsa-65/pair-check/v1";
        let sig = key.sign(PROBE, PROBE)?;
        key.pk
            .verify(PROBE, PROBE, &sig)
            .map_err(|_| PqError::InvalidSecretKey)?;
        Ok(key)
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// A zeroizing copy of the expanded 4,032-byte key.
    #[must_use]
    pub fn to_expanded_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        Zeroizing::new(*self.sk.as_ref())
    }

    /// Sign `message` under `context` (hedged, FIPS 204 Algorithm 2).
    ///
    /// # Errors
    ///
    /// [`PqError::ContextEmpty`] for an empty context,
    /// [`PqError::ContextTooLong`] for a context over 255 bytes, and
    /// [`PqError::Signing`] if the backend's rejection-sampling loop gives up,
    /// which FIPS 204 makes vanishingly unlikely.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Signature, PqError> {
        // Reject the context before sampling, so a bad context does not
        // leave signing randomness on the stack.
        require_context(context)?;
        let rnd = random_bytes::<SIGNING_RANDOMNESS_SIZE>();
        self.sign_with(message, context, &rnd)
    }

    /// Signing with caller-supplied `rnd`. Test vectors only.
    ///
    /// `rnd` stays in [`Zeroizing`] for the whole call. The context is
    /// checked before the backend is invoked. `libcrux-ml-dsa` takes the
    /// 32 bytes by value, so that library holds its own copy; this wrapper
    /// does not keep a second plain array.
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        rnd: &Zeroizing<[u8; SIGNING_RANDOMNESS_SIZE]>,
    ) -> Result<Signature, PqError> {
        require_context(context)?;
        let bytes: &[u8; SIGNING_RANDOMNESS_SIZE] = rnd;
        ml_dsa_65::sign(&self.sk, message, context, *bytes)
            .map(Signature)
            .map_err(|_| PqError::Signing)
    }
}

/// ML-DSA contexts in this crate are non-empty and at most 255 bytes.
fn require_context(context: &[u8]) -> Result<(), PqError> {
    if context.is_empty() {
        return Err(PqError::ContextEmpty);
    }
    check_context(context)
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        // `libcrux-ml-dsa` does not clear its signing key on drop.
        self.sk.as_mut_slice().zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(ML-DSA-65, <redacted>)")
    }
}

impl Signature {
    /// Parse an encoded signature. Malformed contents are rejected when the
    /// signature is verified, not here.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        Ok(Self(ml_dsa_65::MLDSA65Signature::new(to_array::<
            SIGNATURE_LEN,
        >(bytes)?)))
    }

    /// The encoded signature.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        self.0.as_ref()
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Signature {}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.as_bytes();
        write!(
            f,
            "Signature(ML-DSA-65, {:02x}{:02x}{:02x}{:02x}…)",
            b[0], b[1], b[2], b[3]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::acvp::{hex, Vectors};
    use zeroize::Zeroizing;

    const CTX: &[u8] = b"scs-coin/test/v1";

    #[test]
    fn sizes_match_fips_204() {
        let sk = SecretKey::generate();
        assert_eq!(sk.public_key().as_bytes().len(), 1952);
        assert_eq!(sk.to_expanded_bytes().len(), 4032);
        assert_eq!(sk.sign(b"m", CTX).unwrap().as_bytes().len(), 3309);
    }

    #[test]
    fn signing_contexts_are_distinct() {
        let contexts = [
            CONTEXT_NODE_IDENTITY,
            CONTEXT_RELEASE,
            CONTEXT_COLD_APPROVAL,
        ];
        for (i, left) in contexts.iter().enumerate() {
            for right in contexts.iter().skip(i + 1) {
                assert_ne!(left, right);
            }
        }
        let sk = SecretKey::from_seed(&[4; SEED_LEN]);
        let message = [9u8; 32];
        for context in contexts {
            let signature = sk.sign(&message, context).expect("sign");
            sk.public_key()
                .verify(&message, context, &signature)
                .expect("same context");
            for other in contexts {
                if other == context {
                    continue;
                }
                assert_eq!(
                    sk.public_key().verify(&message, other, &signature),
                    Err(PqError::Verification)
                );
            }
        }
    }

    #[test]
    fn sign_and_verify() {
        let sk = SecretKey::generate();
        let sig = sk.sign(b"block header", CTX).unwrap();
        sk.public_key().verify(b"block header", CTX, &sig).unwrap();
    }

    #[test]
    fn rejects_other_message_context_key_and_tampering() {
        let sk = SecretKey::generate();
        let pk = sk.public_key();
        let sig = sk.sign(b"release v0.1", CTX).unwrap();
        assert_eq!(
            pk.verify(b"release v0.2", CTX, &sig),
            Err(PqError::Verification)
        );
        assert!(pk.verify(b"release v0.1", b"other", &sig).is_err());
        assert!(SecretKey::generate()
            .public_key()
            .verify(b"release v0.1", CTX, &sig)
            .is_err());
        let mut bytes = *sig.as_bytes();
        bytes[100] ^= 0x10;
        let bad = Signature::from_bytes(&bytes).unwrap();
        assert!(pk.verify(b"release v0.1", CTX, &bad).is_err());
    }

    #[test]
    fn hedged_signatures_differ() {
        let sk = SecretKey::generate();
        assert_ne!(sk.sign(b"m", CTX).unwrap(), sk.sign(b"m", CTX).unwrap());
    }

    #[test]
    fn context_length_is_limited() {
        let sk = SecretKey::generate();
        assert_eq!(sk.sign(b"m", b"").unwrap_err(), PqError::ContextEmpty);
        assert!(sk.sign(b"m", &[0; 255]).is_ok());
        assert_eq!(
            sk.sign(b"m", &[0; 256]).unwrap_err(),
            PqError::ContextTooLong
        );
        let sig = sk.sign(b"m", CTX).unwrap();
        assert_eq!(
            sk.public_key().verify(b"m", b"", &sig),
            Err(PqError::ContextEmpty)
        );
        assert_eq!(
            sk.public_key().verify(b"m", &[0; 256], &sig),
            Err(PqError::ContextTooLong)
        );
    }

    #[test]
    fn seed_and_expanded_bytes_round_trip() {
        let a = SecretKey::from_seed(&[9; SEED_LEN]);
        let b = SecretKey::from_seed(&[9; SEED_LEN]);
        assert_eq!(a.public_key(), b.public_key());
        let c = SecretKey::from_expanded_bytes(&*a.to_expanded_bytes(), a.public_key().clone())
            .unwrap();
        let sig = c.sign(b"m", CTX).unwrap();
        a.public_key().verify(b"m", CTX, &sig).unwrap();
    }

    #[test]
    fn mismatched_expanded_pair_is_rejected() {
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        assert_eq!(
            SecretKey::from_expanded_bytes(&*a.to_expanded_bytes(), b.public_key().clone())
                .unwrap_err(),
            PqError::InvalidSecretKey
        );
    }

    #[test]
    fn debug_redacts_secret() {
        assert!(format!("{:?}", SecretKey::generate()).contains("redacted"));
    }

    #[test]
    fn acvp_keygen() {
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_dsa_65_keygen.txt"));
        assert_eq!(v.len(), 25);
        for t in v.iter() {
            let seed: [u8; SEED_LEN] = hex(t.get("seed")).try_into().unwrap();
            let sk = SecretKey::from_seed(&seed);
            assert_eq!(
                sk.public_key().as_bytes()[..],
                hex(t.get("pk"))[..],
                "tc {}",
                t.id()
            );
            assert_eq!(
                sk.to_expanded_bytes()[..],
                hex(t.get("sk"))[..],
                "tc {}",
                t.id()
            );
        }
    }

    #[test]
    fn acvp_signature_generation() {
        // Deterministic cases carry rnd = 0^32 (FIPS 204 Algorithm 2).
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_dsa_65_siggen.txt"));
        assert_eq!(v.len(), 10);
        for t in v.iter() {
            let sk = SecretKey {
                sk: ml_dsa_65::MLDSA65SigningKey::new(hex(t.get("sk")).try_into().unwrap()),
                pk: PublicKey::from_bytes(&[0; PUBLIC_KEY_LEN]).unwrap(),
            };
            let rnd = Zeroizing::new(hex(t.get("rnd")).try_into().unwrap());
            let sig = sk
                .sign_with(&hex(t.get("message")), &hex(t.get("context")), &rnd)
                .unwrap();
            assert_eq!(
                sig.as_bytes()[..],
                hex(t.get("signature"))[..],
                "tc {}",
                t.id()
            );
        }
    }

    #[test]
    fn acvp_signature_verification() {
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_dsa_65_sigver.txt"));
        assert_eq!(v.len(), 15);
        for t in v.iter() {
            let pk = PublicKey::from_bytes(&hex(t.get("pk"))).unwrap();
            let ok = Signature::from_bytes(&hex(t.get("signature")))
                .map(|sig| {
                    pk.verify(&hex(t.get("message")), &hex(t.get("context")), &sig)
                        .is_ok()
                })
                .unwrap_or(false);
            assert_eq!(ok, t.flag("testPassed"), "tc {}", t.id());
        }
    }
}
