//! ML-KEM-768 (FIPS 203), through `libcrux-ml-kem`.
//!
//! ADR 0010 uses ML-KEM-768 to set up one shared secret per output. A sender
//! encapsulates to the recipient's [`EncapsulationKey`] and publishes the
//! 1,088-byte [`Ciphertext`]. The recipient finds its notes by trial
//! decapsulation with its [`DecapsulationKey`]. ADR 0010 does not specify the
//! KDF or the AEAD. [`super::note`] is a provisional testnet format for that
//! step, pending Finnian's decision.
//!
//! Decapsulation never fails. FIPS 203 uses implicit rejection: a ciphertext
//! that was not made for this key gives a pseudorandom secret, not an error.
//! A wallet detects a foreign note when the AEAD tag does not open.
//!
//! Input checks. [`EncapsulationKey::from_bytes`] runs the FIPS 203 §7.2
//! modulus check and [`DecapsulationKey::from_bytes`] runs the §7.3 hash
//! check, so a key that fails either cannot be built.
//!
//! `libcrux-ml-kem`'s portable and AVX2 code is formally verified by its
//! authors (hax and F*): panic freedom, functional correctness against a
//! specification, and secret independence. SCS has not reviewed that proof.

use core::fmt;

use libcrux_ml_kem::mlkem768;
use libcrux_ml_kem::{KEY_GENERATION_SEED_SIZE, SHARED_SECRET_SIZE};
use zeroize::{Zeroize, Zeroizing};

use super::{random_bytes, to_array, Algorithm, PqError};

/// Encapsulation (public) key length in bytes, FIPS 203 Table 3.
pub const ENCAPSULATION_KEY_LEN: usize = 1184;
/// Decapsulation (secret) key length in bytes, FIPS 203 Table 3.
pub const DECAPSULATION_KEY_LEN: usize = 2400;
/// Ciphertext length in bytes, FIPS 203 Table 3.
pub const CIPHERTEXT_LEN: usize = 1088;
/// Shared-secret length in bytes.
pub const SHARED_SECRET_LEN: usize = SHARED_SECRET_SIZE;
/// Key-generation seed length: `d || z`, 32 bytes each (FIPS 203 Algorithm 19).
pub const SEED_LEN: usize = KEY_GENERATION_SEED_SIZE;

const _: () = assert!(SEED_LEN == 64);
const _: () = assert!(SHARED_SECRET_LEN == 32);

/// An ML-KEM-768 encapsulation key. Public.
#[derive(Clone)]
pub struct EncapsulationKey(mlkem768::MlKem768PublicKey);

/// An ML-KEM-768 decapsulation key. Secret. Zeroized on drop by the backend.
pub struct DecapsulationKey {
    dk: mlkem768::MlKem768PrivateKey,
    ek: EncapsulationKey,
}

/// An ML-KEM-768 ciphertext.
#[derive(Clone)]
pub struct Ciphertext(mlkem768::MlKem768Ciphertext);

/// A 32-byte shared secret. Zeroized on drop.
pub struct SharedSecret(Zeroizing<[u8; SHARED_SECRET_LEN]>);

impl EncapsulationKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::MlKem768;

    /// Parse a key and run the FIPS 203 §7.2 encapsulation-key check.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length, and
    /// [`PqError::InvalidEncapsulationKey`] when a coefficient is not reduced
    /// modulo `q`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let key = mlkem768::MlKem768PublicKey::from(to_array::<ENCAPSULATION_KEY_LEN>(bytes)?);
        if mlkem768::validate_public_key(&key) {
            Ok(Self(key))
        } else {
            Err(PqError::InvalidEncapsulationKey)
        }
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; ENCAPSULATION_KEY_LEN] {
        self.0.as_slice()
    }

    /// Encapsulate a fresh shared secret to this key.
    #[must_use]
    pub fn encapsulate(&self) -> (Ciphertext, SharedSecret) {
        let m = random_bytes::<SHARED_SECRET_LEN>();
        self.encapsulate_with(*m)
    }

    /// Deterministic encapsulation with caller-supplied `m`. Test vectors only.
    pub(crate) fn encapsulate_with(
        &self,
        m: [u8; SHARED_SECRET_LEN],
    ) -> (Ciphertext, SharedSecret) {
        let (ct, mut ss) = mlkem768::encapsulate(&self.0, m);
        let out = SharedSecret(Zeroizing::new(ss));
        ss.zeroize();
        (Ciphertext(ct), out)
    }
}

impl PartialEq for EncapsulationKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for EncapsulationKey {}

impl fmt::Debug for EncapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.as_bytes();
        write!(
            f,
            "EncapsulationKey(ML-KEM-768, {:02x}{:02x}{:02x}{:02x}…)",
            b[0], b[1], b[2], b[3]
        )
    }
}

impl DecapsulationKey {
    /// The algorithm.
    pub const ALGORITHM: Algorithm = Algorithm::MlKem768;

    /// Generate a key pair from the operating-system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let seed = random_bytes::<SEED_LEN>();
        Self::from_seed(&seed)
    }

    /// Derive a key pair from a 64-byte seed `d || z` (FIPS 203
    /// `ML-KEM.KeyGen_internal`). The same seed always gives the same keys.
    ///
    /// The seed is borrowed. This function keeps its copy in [`Zeroizing`]
    /// and clears it before returning. `[u8; N]` is `Copy`, so the backend
    /// holds another copy. This function does not clear that copy, and it
    /// does not claim that the backend does. Store the seed, not the
    /// expanded key: it is 64 bytes instead of 2,400.
    #[must_use]
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut owned = Zeroizing::new(*seed);
        let pair = mlkem768::generate_key_pair(*owned);
        owned.zeroize();
        let (dk, ek) = pair.into_parts();
        Self {
            dk,
            ek: EncapsulationKey(ek),
        }
    }

    /// Parse an expanded 2,400-byte key and run the FIPS 203 §7.3 hash check.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length, and
    /// [`PqError::InvalidDecapsulationKey`] when the embedded hash of the
    /// encapsulation key does not match, or the embedded encapsulation key
    /// fails the §7.2 check.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        let mut raw = Zeroizing::new(to_array::<DECAPSULATION_KEY_LEN>(bytes)?);
        let dk = mlkem768::MlKem768PrivateKey::from(&*raw);
        raw.zeroize();
        // The backend's check ignores the ciphertext argument.
        if !mlkem768::validate_private_key(&dk, &mlkem768::MlKem768Ciphertext::default()) {
            return Err(PqError::InvalidDecapsulationKey);
        }
        // dk = dk_pke || ek || H(ek) || z (FIPS 203 Algorithm 16).
        let ek_bytes = &dk.as_slice()[1152..1152 + ENCAPSULATION_KEY_LEN];
        let ek =
            EncapsulationKey::from_bytes(ek_bytes).map_err(|_| PqError::InvalidDecapsulationKey)?;
        Ok(Self { dk, ek })
    }

    /// The matching encapsulation key.
    #[must_use]
    pub fn encapsulation_key(&self) -> &EncapsulationKey {
        &self.ek
    }

    /// A zeroizing copy of the expanded 2,400-byte key.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<[u8; DECAPSULATION_KEY_LEN]> {
        Zeroizing::new(*self.dk.as_slice())
    }

    /// Decapsulate `ciphertext`. Never fails: a ciphertext made for another
    /// key gives an unrelated pseudorandom secret (implicit rejection).
    #[must_use]
    pub fn decapsulate(&self, ciphertext: &Ciphertext) -> SharedSecret {
        let mut ss = mlkem768::decapsulate(&self.dk, &ciphertext.0);
        let out = SharedSecret(Zeroizing::new(ss));
        ss.zeroize();
        out
    }
}

impl fmt::Debug for DecapsulationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DecapsulationKey(ML-KEM-768, <redacted>)")
    }
}

impl Ciphertext {
    /// Parse a ciphertext. Any 1,088 bytes are accepted: FIPS 203 has no
    /// ciphertext check beyond the length.
    ///
    /// # Errors
    ///
    /// [`PqError::Length`] for a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqError> {
        Ok(Self(mlkem768::MlKem768Ciphertext::from(to_array::<
            CIPHERTEXT_LEN,
        >(bytes)?)))
    }

    /// The encoded ciphertext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_LEN] {
        self.0.as_slice()
    }
}

impl PartialEq for Ciphertext {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for Ciphertext {}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.as_bytes();
        write!(
            f,
            "Ciphertext(ML-KEM-768, {:02x}{:02x}{:02x}{:02x}…)",
            b[0], b[1], b[2], b[3]
        )
    }
}

impl SharedSecret {
    /// Wrap an existing shared secret. Takes ownership of the zeroizing
    /// buffer so this type does not start from a second plain copy.
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<[u8; SHARED_SECRET_LEN]>) -> Self {
        Self(bytes)
    }

    /// The secret bytes. Borrowed from the zeroizing buffer. Do not copy
    /// them into a value that is not zeroized on drop.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }

    /// Constant-time comparison.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq;
        bool::from(self.0.as_slice().ct_eq(other.0.as_slice()))
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::acvp::{hex, Vectors};

    #[test]
    fn sizes_match_fips_203() {
        let dk = DecapsulationKey::generate();
        assert_eq!(dk.encapsulation_key().as_bytes().len(), 1184);
        assert_eq!(dk.to_bytes().len(), 2400);
        let (ct, _) = dk.encapsulation_key().encapsulate();
        assert_eq!(ct.as_bytes().len(), 1088);
    }

    #[test]
    fn round_trip() {
        let dk = DecapsulationKey::generate();
        let (ct, ss) = dk.encapsulation_key().encapsulate();
        assert!(dk.decapsulate(&ct).ct_eq(&ss));
    }

    #[test]
    fn wrong_key_gives_a_different_secret() {
        let alice = DecapsulationKey::generate();
        let bob = DecapsulationKey::generate();
        let (ct, ss) = alice.encapsulation_key().encapsulate();
        assert!(!bob.decapsulate(&ct).ct_eq(&ss));
    }

    #[test]
    fn tampered_ciphertext_gives_a_different_secret() {
        let dk = DecapsulationKey::generate();
        let (ct, ss) = dk.encapsulation_key().encapsulate();
        let mut bytes = *ct.as_bytes();
        bytes[500] ^= 1;
        let bad = Ciphertext::from_bytes(&bytes).unwrap();
        assert!(!dk.decapsulate(&bad).ct_eq(&ss));
    }

    #[test]
    fn seed_is_deterministic_and_bytes_round_trip() {
        let a = DecapsulationKey::from_seed(&[7; SEED_LEN]);
        let b = DecapsulationKey::from_seed(&[7; SEED_LEN]);
        assert_eq!(a.encapsulation_key(), b.encapsulation_key());
        let c = DecapsulationKey::from_bytes(&*a.to_bytes()).unwrap();
        assert_eq!(c.encapsulation_key(), a.encapsulation_key());
        let (ct, ss) = a.encapsulation_key().encapsulate();
        assert!(c.decapsulate(&ct).ct_eq(&ss));
    }

    #[test]
    fn lengths_are_checked() {
        assert_eq!(
            EncapsulationKey::from_bytes(&[0; 1183]).unwrap_err(),
            PqError::Length {
                expected: 1184,
                actual: 1183
            }
        );
        assert!(DecapsulationKey::from_bytes(&[0; 2401]).is_err());
        assert!(Ciphertext::from_bytes(&[]).is_err());
    }

    #[test]
    fn debug_redacts_secrets() {
        let dk = DecapsulationKey::generate();
        let (_, ss) = dk.encapsulation_key().encapsulate();
        assert!(format!("{dk:?}").contains("redacted"));
        assert!(format!("{ss:?}").contains("redacted"));
    }

    #[test]
    fn acvp_keygen() {
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_kem_768_keygen.txt"));
        assert_eq!(v.len(), 25);
        for t in v.iter() {
            let mut seed = [0u8; SEED_LEN];
            seed[..32].copy_from_slice(&hex(t.get("d")));
            seed[32..].copy_from_slice(&hex(t.get("z")));
            let dk = DecapsulationKey::from_seed(&seed);
            assert_eq!(
                dk.encapsulation_key().as_bytes()[..],
                hex(t.get("ek"))[..],
                "tc {}",
                t.id()
            );
            assert_eq!(dk.to_bytes()[..], hex(t.get("dk"))[..], "tc {}", t.id());
        }
    }

    #[test]
    fn acvp_encapsulation() {
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_kem_768_encap.txt"));
        assert_eq!(v.len(), 25);
        for t in v.iter() {
            let ek = EncapsulationKey::from_bytes(&hex(t.get("ek"))).unwrap();
            let m: [u8; 32] = hex(t.get("m")).try_into().unwrap();
            let (ct, ss) = ek.encapsulate_with(m);
            assert_eq!(ct.as_bytes()[..], hex(t.get("c"))[..], "tc {}", t.id());
            assert_eq!(ss.as_bytes()[..], hex(t.get("k"))[..], "tc {}", t.id());
        }
    }

    #[test]
    fn acvp_decapsulation() {
        // Includes ciphertexts that exercise implicit rejection.
        let v = Vectors::load(include_str!("../../tests/data/acvp/ml_kem_768_decap.txt"));
        assert_eq!(v.len(), 10);
        for t in v.iter() {
            let dk = DecapsulationKey::from_bytes(&hex(t.get("dk"))).unwrap();
            let ct = Ciphertext::from_bytes(&hex(t.get("c"))).unwrap();
            assert_eq!(
                dk.decapsulate(&ct).as_bytes()[..],
                hex(t.get("k"))[..],
                "tc {}",
                t.id()
            );
        }
    }

    #[test]
    fn acvp_encapsulation_key_check() {
        let v = Vectors::load(include_str!(
            "../../tests/data/acvp/ml_kem_768_ek_check.txt"
        ));
        assert_eq!(v.len(), 10);
        for t in v.iter() {
            let ok = EncapsulationKey::from_bytes(&hex(t.get("ek"))).is_ok();
            assert_eq!(ok, t.flag("testPassed"), "tc {}", t.id());
        }
    }

    #[test]
    fn acvp_decapsulation_key_check() {
        let v = Vectors::load(include_str!(
            "../../tests/data/acvp/ml_kem_768_dk_check.txt"
        ));
        assert_eq!(v.len(), 10);
        for t in v.iter() {
            let ok = DecapsulationKey::from_bytes(&hex(t.get("dk"))).is_ok();
            assert_eq!(ok, t.flag("testPassed"), "tc {}", t.id());
        }
    }
}
