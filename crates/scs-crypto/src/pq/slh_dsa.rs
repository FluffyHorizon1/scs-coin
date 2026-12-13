//! SLH-DSA-SHA2-128s (FIPS 205), through RustCrypto `slh-dsa`.
//!
//! ADR 0010 uses SLH-DSA-SHA2-128s for the treasury and for recovery keys. Its
//! security rests on SHA-256 alone. Signatures are 7,856 bytes and signing is
//! slow (the "s" parameter sets trade signing time for size); that is
//! acceptable for rare treasury and recovery operations.
//!
//! Signing is the hedged "pure" SLH-DSA of FIPS 205 Algorithm 22 with a
//! context string. HashSLH-DSA (pre-hash) is not exposed.
//!
//! The `slh-dsa` crate states that it has not been independently audited.
//! SCS has not audited it either. Its output is checked here against NIST
//! ACVP vectors.

use core::fmt;

use slh_dsa::signature::Keypair;
use slh_dsa::Sha2_128s;
use zeroize::{Zeroize, Zeroizing};

use super::{check_context, random_bytes, to_array, Algorithm, PqError};

/// Security parameter `n` in bytes for the 128-bit sets, FIPS 205 Table 2.
pub const N: usize = 16;
/// Public-key length in bytes: `PK.seed || PK.root`.
pub const PUBLIC_KEY_LEN: usize = 32;
/// Secret-key length in bytes: `SK.seed || SK.prf || PK.seed || PK.root`.
pub const SECRET_KEY_LEN: usize = 64;
/// Signature length in bytes, FIPS 205 Table 2.
pub const SIGNATURE_LEN: usize = 7856;

type Inner = slh_dsa::SigningKey<Sha2_128s>;
type InnerPk = slh_dsa::VerifyingKey<Sha2_128s>;
type InnerSig = slh_dsa::Signature<Sha2_128s>;

/// An SLH-DSA-SHA2-128s public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(InnerPk);

/// An SLH-DSA-SHA2-128s secret key. The backend zeroizes `SK.seed` and
/// `SK.prf` on drop.
pub struct SecretKey(Inner);

/// An SLH-DSA-SHA2-128s signature.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(InnerSig);

/// The three seeds of FIPS 205 `slh_keygen_internal`. Zeroized on drop.
pub struct Seeds {
    /// `SK.seed`.
    pub sk_seed: [u8; N],
    /// `SK.prf`.
    pub sk_prf: [u8; N],
    /// `PK.seed`.
    pub pk_seed: [u8; N],
}

impl Drop for Seeds {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
        self.pk_seed.zeroize();
    }
}

impl zeroize::ZeroizeOnDrop for Seeds {}

impl PublicKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::SlhDsaSha2_128s;

    /// Parse an encoded public key. FIPS 205 defines no check beyond the
    /// length.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let raw = to_array::<PUBLIC_KEY_LEN>(bytes)?;
        InnerPk::try_from(&raw[..])
            .map(Self)
            .map_err(|_| PqError::Length {
                expected: PUBLIC_KEY_LEN,
                actual: bytes.len(),
            })
    }

    /// The encoded key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        let mut out = [0u8; PUBLIC_KEY_LEN];
        out.copy_from_slice(&self.0.to_bytes());
        out
    }

    /// Verify `signature` on `message` under `context`.
    ///
    /// # Errors
    ///
    /// [`PqError::ContextTooLong`] for a context over 255 bytes, and
    /// [`PqError::Verification`] for a signature that does not verify.
    pub fn verify(
        &self,
        message: &[u8],
        context: &[u8],
        signature: &Signature,
    ) -> Result<(), PqError> {
        check_context(context)?;
        self.0
            .try_verify_with_context(message, context, &signature.0)
            .map_err(|_| PqError::Verification)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.to_bytes();
        write!(
            f,
            "PublicKey(SLH-DSA-SHA2-128s, {:02x}{:02x}{:02x}{:02x}…)",
            b[0], b[1], b[2], b[3]
        )
    }
}

impl SecretKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::SlhDsaSha2_128s;

    /// Generate a key from the operating-system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let seed = random_bytes::<{ 3 * N }>();
        let mut seeds = Seeds {
            sk_seed: [0; N],
            sk_prf: [0; N],
            pk_seed: [0; N],
        };
        seeds.sk_seed.copy_from_slice(&seed[..N]);
        seeds.sk_prf.copy_from_slice(&seed[N..2 * N]);
        seeds.pk_seed.copy_from_slice(&seed[2 * N..]);
        Self::from_seeds(&seeds)
    }

    /// Derive a key from its three seeds (FIPS 205 `slh_keygen_internal`).
    #[must_use]
    pub fn from_seeds(seeds: &Seeds) -> Self {
        Self(Inner::slh_keygen_internal(
            &seeds.sk_seed,
            &seeds.sk_prf,
            &seeds.pk_seed,
        ))
    }

    /// Parse a 64-byte secret key.
    ///
    /// The encoding stores `PK.root`, which is a function of the seeds. This
    /// function recomputes it and rejects a key whose stored root is wrong:
    /// such a key would sign with a different root than it claims, and its
    /// signatures would not verify.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length, and [`PqError::InvalidSecretKey`]
    /// for a root that does not match the seeds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let raw = Zeroizing::new(to_array::<SECRET_KEY_LEN>(bytes)?);
        let mut seeds = Seeds {
            sk_seed: [0; N],
            sk_prf: [0; N],
            pk_seed: [0; N],
        };
        seeds.sk_seed.copy_from_slice(&raw[..N]);
        seeds.sk_prf.copy_from_slice(&raw[N..2 * N]);
        seeds.pk_seed.copy_from_slice(&raw[2 * N..3 * N]);
        let key = Self::from_seeds(&seeds);
        if key.public_key().to_bytes()[N..] == raw[3 * N..] {
            Ok(key)
        } else {
            Err(PqError::InvalidSecretKey)
        }
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// A zeroizing copy of the 64-byte encoding.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LEN]> {
        let mut inner = self.0.to_bytes();
        let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        out.copy_from_slice(&inner);
        inner.zeroize();
        out
    }

    /// Sign `message` under `context` (hedged, FIPS 205 Algorithm 22).
    ///
    /// # Errors
    ///
    /// [`PqError::ContextTooLong`] for a context over 255 bytes.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<Signature, PqError> {
        let addrnd = random_bytes::<N>();
        self.sign_with(message, context, Some(&addrnd[..]))
    }

    /// Signing with caller-supplied `addrnd`; `None` is the deterministic
    /// variant. Test vectors only.
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        addrnd: Option<&[u8]>,
    ) -> Result<Signature, PqError> {
        check_context(context)?;
        if let Some(r) = addrnd {
            to_array::<N>(r)?;
        }
        self.0
            .try_sign_with_context(message, context, addrnd)
            .map(Signature)
            .map_err(|_| PqError::Signing)
    }
}

impl zeroize::ZeroizeOnDrop for SecretKey {}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(SLH-DSA-SHA2-128s, <redacted>)")
    }
}

impl Signature {
    /// Parse an encoded signature.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let raw = bytes;
        to_array::<SIGNATURE_LEN>(raw)?;
        InnerSig::try_from(raw)
            .map(Self)
            .map_err(|_| PqError::Length {
                expected: SIGNATURE_LEN,
                actual: bytes.len(),
            })
    }

    /// The encoded signature.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signature(SLH-DSA-SHA2-128s)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::acvp::{hex, Vectors};

    const CTX: &[u8] = b"scs-coin/test/v1";

    /// One key for the slow tests, so the suite generates it once.
    fn key() -> &'static SecretKey {
        static KEY: std::sync::OnceLock<SecretKey> = std::sync::OnceLock::new();
        KEY.get_or_init(SecretKey::generate)
    }

    #[test]
    fn sizes_match_fips_205() {
        let sk = key();
        assert_eq!(sk.public_key().to_bytes().len(), 32);
        assert_eq!(sk.to_bytes().len(), 64);
        assert_eq!(sk.sign(b"m", CTX).unwrap().to_bytes().len(), 7856);
    }

    #[test]
    fn sign_verify_and_reject() {
        let sk = key();
        let pk = sk.public_key();
        let sig = sk.sign(b"treasury spend 1", CTX).unwrap();
        pk.verify(b"treasury spend 1", CTX, &sig).unwrap();
        assert_eq!(
            pk.verify(b"treasury spend 2", CTX, &sig),
            Err(PqError::Verification)
        );
        assert!(pk.verify(b"treasury spend 1", b"other", &sig).is_err());
        let mut bytes = sig.to_bytes();
        bytes[3000] ^= 1;
        let bad = Signature::from_bytes(&bytes).unwrap();
        assert!(pk.verify(b"treasury spend 1", CTX, &bad).is_err());
        assert_eq!(
            sk.sign(b"m", &[0; 256]).unwrap_err(),
            PqError::ContextTooLong
        );
    }

    #[test]
    fn bytes_round_trip_and_bad_root_is_rejected() {
        let sk = key();
        let bytes = sk.to_bytes();
        let again = SecretKey::from_bytes(&*bytes).unwrap();
        assert_eq!(again.public_key(), sk.public_key());
        let mut bad = *bytes;
        bad[63] ^= 1;
        assert_eq!(
            SecretKey::from_bytes(&bad).unwrap_err(),
            PqError::InvalidSecretKey
        );
        assert!(Signature::from_bytes(&[0; 7855]).is_err());
        assert!(PublicKey::from_bytes(&[0; 31]).is_err());
    }

    #[test]
    fn acvp_keygen() {
        let v = Vectors::load(include_str!(
            "../../tests/data/acvp/slh_dsa_sha2_128s_keygen.txt"
        ));
        assert_eq!(v.len(), 10);
        for t in v.iter() {
            let seeds = Seeds {
                sk_seed: hex(t.get("skSeed")).try_into().unwrap(),
                sk_prf: hex(t.get("skPrf")).try_into().unwrap(),
                pk_seed: hex(t.get("pkSeed")).try_into().unwrap(),
            };
            let sk = SecretKey::from_seeds(&seeds);
            assert_eq!(
                sk.public_key().to_bytes()[..],
                hex(t.get("pk"))[..],
                "tc {}",
                t.id()
            );
            assert_eq!(sk.to_bytes()[..], hex(t.get("sk"))[..], "tc {}", t.id());
        }
    }

    #[test]
    fn acvp_signature_generation() {
        let v = Vectors::load(include_str!(
            "../../tests/data/acvp/slh_dsa_sha2_128s_siggen.txt"
        ));
        assert_eq!(v.len(), 6);
        for t in v.iter() {
            let sk = SecretKey::from_bytes(&hex(t.get("sk"))).unwrap();
            let addrnd = match t.get("additionalRandomness") {
                "-" => None,
                r => Some(hex(r)),
            };
            let sig = sk
                .sign_with(
                    &hex(t.get("message")),
                    &hex(t.get("context")),
                    addrnd.as_deref(),
                )
                .unwrap();
            assert_eq!(sig.to_bytes(), hex(t.get("signature")), "tc {}", t.id());
        }
    }

    #[test]
    fn acvp_signature_verification() {
        let v = Vectors::load(include_str!(
            "../../tests/data/acvp/slh_dsa_sha2_128s_sigver.txt"
        ));
        assert_eq!(v.len(), 14);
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
