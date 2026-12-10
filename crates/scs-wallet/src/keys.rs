//! Keys a wallet derives from its master seed.
//!
//! | Key | Scheme | Use (ADR 0010) |
//! | --- | --- | --- |
//! | [`WalletKeys::receive_key`] | ML-KEM-768 | Decapsulate the per-output shared secret of incoming notes |
//! | [`WalletKeys::approval_key`] | ML-DSA-65 | Cold-device approval of a spend's sighash |
//! | [`WalletKeys::spend_seed`] | 32 bytes | Input to the in-pool spend key `sk` |
//!
//! Every key is recomputed from the seed on demand and dropped (zeroized)
//! after use. Nothing here stores an expanded secret key.
//!
//! Receive and approval keys take an index, so a wallet can rotate them
//! without a new seed. How long a key lives, and when to rotate, is not
//! decided (PQ threat model §8.4).

use core::fmt;

use scs_crypto::pq::{ml_dsa, ml_kem};
use zeroize::Zeroizing;

use crate::seed::{MasterSeed, Purpose};

/// Domain of [`WalletKeys::fingerprint`].
const FINGERPRINT_DOMAIN: &[u8] = b"scs-coin/testnet/wallet/fingerprint/v1";

/// The wallet's keys, all derived from one [`MasterSeed`].
pub struct WalletKeys {
    seed: MasterSeed,
}

impl WalletKeys {
    /// Wrap a seed.
    #[must_use]
    pub fn new(seed: MasterSeed) -> Self {
        Self { seed }
    }

    /// The seed, for sealing into a keystore.
    #[must_use]
    pub fn seed(&self) -> &MasterSeed {
        &self.seed
    }

    /// The ML-KEM-768 receive key at `index`.
    #[must_use]
    pub fn receive_key(&self, index: u32) -> ml_kem::DecapsulationKey {
        let seed = self
            .seed
            .derive::<{ ml_kem::SEED_LEN }>(Purpose::Receive, index);
        // `from_seed` takes the array by value and zeroizes its copy; the
        // `Zeroizing` wrapper clears ours.
        ml_kem::DecapsulationKey::from_seed(*seed)
    }

    /// The ML-DSA-65 approval key at `index`.
    #[must_use]
    pub fn approval_key(&self, index: u32) -> ml_dsa::SecretKey {
        let seed = self
            .seed
            .derive::<{ ml_dsa::SEED_LEN }>(Purpose::Approval, index);
        ml_dsa::SecretKey::from_seed(*seed)
    }

    /// The 32-byte input to the in-pool spend key.
    ///
    /// The circuit specification owns the map from these bytes to the spend
    /// key `sk` (and from `sk` to `pk` and `nk`, per the Orchard-style
    /// decision of 10 Dec 2026). That map is not specified yet, so this
    /// crate stops at the bytes.
    #[must_use]
    pub fn spend_seed(&self) -> Zeroizing<[u8; 32]> {
        self.seed.derive::<32>(Purpose::Spend, 0)
    }

    /// A short public identifier for this wallet, for checking that a
    /// restored backup is the wallet the user expects.
    ///
    /// It hashes the index-0 receive and approval public keys. It is not a
    /// secret, and it is not an address. Show it to the user; do not publish
    /// it next to an address, because it links the two.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        let ek = self.receive_key(0);
        let pk = self.approval_key(0);
        let mut msg = Vec::with_capacity(ml_kem::ENCAPSULATION_KEY_LEN + ml_dsa::PUBLIC_KEY_LEN);
        msg.extend_from_slice(ek.encapsulation_key().as_bytes());
        msg.extend_from_slice(pk.public_key().as_bytes());
        let digest = scs_crypto::domain_separated_sha3_256(FINGERPRINT_DOMAIN, &msg);
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        Fingerprint(out)
    }
}

impl fmt::Debug for WalletKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WalletKeys(<redacted>)")
    }
}

/// A 64-bit wallet fingerprint, shown as four groups of four hex digits.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint(pub [u8; 8]);

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, pair) in self.0.chunks(2).enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            write!(f, "{:02x}{:02x}", pair[0], pair[1])?;
        }
        Ok(())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::WalletKeys;
    use crate::seed::MasterSeed;
    use zeroize::Zeroizing;

    fn keys(byte: u8) -> WalletKeys {
        WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([byte; 32])))
    }

    #[test]
    fn same_seed_same_keys() {
        let a = keys(1);
        let b = keys(1);
        assert_eq!(
            a.receive_key(0).encapsulation_key(),
            b.receive_key(0).encapsulation_key()
        );
        assert_eq!(
            a.approval_key(0).public_key(),
            b.approval_key(0).public_key()
        );
        assert_eq!(*a.spend_seed(), *b.spend_seed());
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn different_seed_or_index_different_keys() {
        let a = keys(1);
        let b = keys(2);
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_ne!(
            a.receive_key(0).encapsulation_key(),
            a.receive_key(1).encapsulation_key()
        );
        assert_ne!(
            a.approval_key(0).public_key(),
            a.approval_key(1).public_key()
        );
    }

    #[test]
    fn derived_keys_work() {
        let k = keys(3);
        let dk = k.receive_key(0);
        let (ct, ss) = dk.encapsulation_key().encapsulate();
        assert!(dk.decapsulate(&ct).ct_eq(&ss));

        let sk = k.approval_key(0);
        let sig = sk.sign(b"sighash", b"scs-test").expect("sign");
        sk.public_key()
            .verify(b"sighash", b"scs-test", &sig)
            .expect("verify");
    }

    #[test]
    fn fingerprint_format() {
        let s = keys(4).fingerprint().to_string();
        assert_eq!(s.len(), 19);
        assert_eq!(s.matches('-').count(), 3);
        assert_eq!(format!("{:?}", keys(4)), "WalletKeys(<redacted>)");
    }
}
