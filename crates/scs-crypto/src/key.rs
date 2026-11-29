//! Ed25519 keys.
//!
//! Key generation, signing, and verification call `ed25519-dalek`. Seeds are
//! drawn from the operating-system CSPRNG: [`getrandom::SysRng`], wrapped in
//! [`rand_core::UnwrapErr`] so it implements [`rand_core::CryptoRng`].
//! `rand_core` 0.10 removed `OsRng`; `SysRng` is that source. This module
//! does not implement a random-number generator or a signature scheme.
//!
//! `SigningKey` zeroizes its seed on drop when the `zeroize` feature is
//! enabled. [`SecretKey`] is a [`ZeroizeOnDrop`] marker around that key.

use core::fmt;

use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use getrandom::SysRng;
use rand_core::UnwrapErr;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// An Ed25519 secret key.
///
/// The seed inside the wrapped `SigningKey` is zeroized when this value is
/// dropped. [`Debug`] prints a redacted marker.
pub struct SecretKey(SigningKey);

impl Drop for SecretKey {
    fn drop(&mut self) {
        // `SigningKey`'s `Drop` clears the seed. This `Drop` exists so the
        // `ZeroizeOnDrop` impl below is paired with a destructor.
    }
}

impl ZeroizeOnDrop for SecretKey {}

impl SecretKey {
    /// Generate a key from the operating system CSPRNG.
    #[must_use]
    pub fn generate() -> Self {
        let mut rng = UnwrapErr(SysRng);
        Self(SigningKey::generate(&mut rng))
    }

    /// Build a key from a 32-byte seed.
    ///
    /// The seed is zeroized before this function returns. `ed25519-dalek`
    /// keeps its own copy inside the signing key, and that copy is zeroized
    /// when the [`SecretKey`] is dropped.
    #[must_use]
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let key = Self(SigningKey::from_bytes(&seed));
        seed.zeroize();
        key
    }

    /// The matching public key.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    /// Sign `message` with Ed25519 (RFC 8032).
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Signature {
        Signature(self.0.sign(message))
    }

    /// A zeroizing copy of the 32-byte seed.
    #[must_use]
    pub fn to_seed_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// Constant-time comparison of the seeds.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut left = self.0.to_bytes();
        let mut right = other.0.to_bytes();
        let equal = bool::from(left.ct_eq(&right));
        left.zeroize();
        right.zeroize();
        equal
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey(redacted)")
    }
}

/// An Ed25519 public key.
#[derive(Clone, Copy)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Parse a 32-byte compressed public key.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, ed25519_dalek::SignatureError> {
        VerifyingKey::from_bytes(bytes).map(Self)
    }

    /// The 32-byte compressed public key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Verify an Ed25519 signature on `message`.
    pub fn verify(
        &self,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), ed25519_dalek::SignatureError> {
        self.0.verify(message, &signature.0)
    }

    /// Constant-time comparison of the compressed public keys.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.as_bytes().ct_eq(other.as_bytes()))
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("PublicKey").field(&self.as_bytes()).finish()
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy)]
pub struct Signature(ed25519_dalek::Signature);

impl Signature {
    /// Parse a 64-byte signature.
    pub fn from_bytes(bytes: &[u8; 64]) -> Result<Self, ed25519_dalek::SignatureError> {
        ed25519_dalek::Signature::from_slice(bytes).map(Self)
    }

    /// The 64-byte signature.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 64] {
        self.0.to_bytes()
    }

    /// Constant-time comparison.
    #[must_use]
    pub fn ct_eq(self, other: Self) -> bool {
        bool::from(self.to_bytes().ct_eq(&other.to_bytes()))
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(*other)
    }
}

impl Eq for Signature {}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Signature").field(&self.to_bytes()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{PublicKey, SecretKey, Signature};

    fn decode_hex<const N: usize>(input: &str) -> [u8; N] {
        let bytes: Vec<u8> = (0..input.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&input[index..index + 2], 16).expect("hex digit"))
            .collect();
        bytes.as_slice().try_into().expect("vector length")
    }

    fn assert_rfc8032_vector(
        seed_hex: &str,
        public_hex: &str,
        message: &[u8],
        signature_hex: &str,
    ) {
        let seed: [u8; 32] = decode_hex(seed_hex);
        let secret = SecretKey::from_seed(seed);
        let public = secret.public_key();
        assert!(public.ct_eq(&PublicKey::from_bytes(&decode_hex(public_hex)).expect("public key")));
        let signature = secret.sign(message);
        let expected = Signature::from_bytes(&decode_hex(signature_hex)).expect("signature");
        assert!(signature.ct_eq(expected));
        public.verify(message, &signature).expect("verify");
    }

    #[test]
    fn rfc8032_test_vector_1_empty_message() {
        // RFC 8032 section 7.1, TEST 1.
        assert_rfc8032_vector(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            b"",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
    }

    #[test]
    fn rfc8032_test_vector_2_one_byte_message() {
        // RFC 8032 section 7.1, TEST 2. The message is the single byte 0x72.
        assert_rfc8032_vector(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            &[0x72],
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
    }

    #[test]
    fn generated_key_round_trip_and_rejected_message() {
        let secret = SecretKey::generate();
        let public = secret.public_key();
        let message = b"scs-coin testnet";
        let signature = secret.sign(message);
        public.verify(message, &signature).expect("round trip");
        assert!(public.verify(b"other", &signature).is_err());
        assert!(secret.ct_eq(&secret));
        assert_eq!(format!("{secret:?}"), "SecretKey(redacted)");
    }
}
