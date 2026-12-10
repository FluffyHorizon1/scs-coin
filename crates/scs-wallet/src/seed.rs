//! The master seed and the derivation of every wallet key from it.
//!
//! One 32-byte seed from the operating-system CSPRNG is the whole wallet
//! secret. Every key is derived from it with
//! [`scs_crypto::kdf::shake256_derive`] under a testnet-only domain, so a
//! backup of the seed restores every key, and the same seed gives unrelated
//! keys on any later network.
//!
//! **Provisional.** The purposes, the domain string and the index encoding
//! are this crate's proposal. They are not a consensus rule and no wallet
//! format has been decided. A change before testnet bumps [`DERIVE_DOMAIN`].

use core::fmt;

use subtle_free::ct_eq_32;
use zeroize::Zeroizing;

use crate::WalletError;

/// Seed length in bytes. 256 bits, so a Grover search over seeds still costs
/// about 2^128 evaluations.
pub const SEED_LEN: usize = 32;

/// Domain of every derivation from the master seed.
pub const DERIVE_DOMAIN: &[u8] = b"scs-coin/testnet/wallet/derive/v1";

/// What a derived key is for. The label is the derivation's `info`, followed
/// by the little-endian `u32` index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// ML-KEM-768 seed `d || z` for receiving notes (ADR 0010 note encryption).
    Receive,
    /// ML-DSA-65 seed `ξ` for cold-device approval of a spend's sighash.
    Approval,
    /// The in-pool spend secret. Its mapping to circuit field elements
    /// belongs to the circuit specification.
    Spend,
}

impl Purpose {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Receive => b"receive/ml-kem-768",
            Self::Approval => b"approval/ml-dsa-65",
            Self::Spend => b"spend/seed",
        }
    }
}

/// The wallet's master seed. Zeroized on drop. Not `Clone`, and `Debug`
/// prints a redacted marker.
pub struct MasterSeed(Zeroizing<[u8; SEED_LEN]>);

impl MasterSeed {
    /// A fresh seed from the operating-system CSPRNG.
    ///
    /// # Errors
    ///
    /// [`WalletError::Rng`] if the operating system cannot supply randomness.
    pub fn generate() -> Result<Self, WalletError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        getrandom::fill(seed.as_mut()).map_err(|_| WalletError::Rng)?;
        Ok(Self(seed))
    }

    /// Wrap existing seed bytes, for example after decrypting a keystore.
    #[must_use]
    pub fn from_bytes(bytes: Zeroizing<[u8; SEED_LEN]>) -> Self {
        Self(bytes)
    }

    /// The raw seed. Only the keystore needs it.
    pub(crate) fn expose(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Constant-time equality, for tests and backup checks.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
    }

    /// Derive `N` bytes for `purpose` at `index`.
    pub(crate) fn derive<const N: usize>(
        &self,
        purpose: Purpose,
        index: u32,
    ) -> Zeroizing<[u8; N]> {
        let label = purpose.label();
        let mut info = [0u8; 64];
        let info_len = label.len() + 4;
        info[..label.len()].copy_from_slice(label);
        info[label.len()..info_len].copy_from_slice(&index.to_le_bytes());
        let mut out = Zeroizing::new([0u8; N]);
        scs_crypto::kdf::shake256_derive(
            DERIVE_DOMAIN,
            &info[..info_len],
            self.0.as_ref(),
            out.as_mut(),
        );
        out
    }
}

impl fmt::Debug for MasterSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSeed(<redacted>)")
    }
}

/// Constant-time comparison without pulling `subtle` into this crate.
mod subtle_free {
    /// `a == b` in time independent of where they differ.
    pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        core::hint::black_box(diff) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::{MasterSeed, Purpose, SEED_LEN};
    use zeroize::Zeroizing;

    fn fixed() -> MasterSeed {
        MasterSeed::from_bytes(Zeroizing::new([7u8; SEED_LEN]))
    }

    #[test]
    fn generated_seeds_differ() {
        let a = MasterSeed::generate().expect("rng");
        let b = MasterSeed::generate().expect("rng");
        assert!(!a.ct_eq(&b));
    }

    #[test]
    fn debug_is_redacted() {
        let s = format!("{:?}", fixed());
        assert_eq!(s, "MasterSeed(<redacted>)");
        assert!(!s.contains("07"));
    }

    #[test]
    fn purposes_and_indices_are_separated() {
        let seed = fixed();
        let r0 = seed.derive::<32>(Purpose::Receive, 0);
        let r1 = seed.derive::<32>(Purpose::Receive, 1);
        let a0 = seed.derive::<32>(Purpose::Approval, 0);
        let s0 = seed.derive::<32>(Purpose::Spend, 0);
        assert_ne!(*r0, *r1);
        assert_ne!(*r0, *a0);
        assert_ne!(*r0, *s0);
        assert_ne!(*a0, *s0);
        assert_eq!(*r0, *seed.derive::<32>(Purpose::Receive, 0));
    }

    #[test]
    fn derivation_is_pinned() {
        // Computed with Python's hashlib.shake_256 over the documented
        // encoding (scs_crypto::kdf), seed = 32 bytes of 0x07.
        let seed = fixed();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(&*seed.derive::<32>(Purpose::Approval, 0)),
            PINNED_APPROVAL_0
        );
        assert_eq!(
            hex(&*seed.derive::<64>(Purpose::Receive, 3)),
            PINNED_RECEIVE_3
        );
    }

    const PINNED_APPROVAL_0: &str =
        "8e468d72baa092a994e7f3af8cafd055df6aecd9f81a6618a844afe5aac08e73";
    const PINNED_RECEIVE_3: &str =
        "3227968059528e03aad44a8032e6525d02a7e171bdf2c3670f17b526b941d463\
        d6305ce6b3a37b5b3ede880fdf62f779bf4dc5f74a9af4f8d147bcc912e75c3a";
}
