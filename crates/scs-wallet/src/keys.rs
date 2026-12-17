//! Keys a wallet derives from its master seed.
//!
//! | Key | Scheme | Use (ADR 0010) |
//! | --- | --- | --- |
//! | [`WalletKeys::receive_key`] | ML-KEM-768 | The spend-seed incoming key. One key. Provisional (B-N7) |
//! | [`WalletKeys::approval_key`] | ML-DSA-65 | Cold-device approval of a spend's sighash |
//! | [`WalletKeys::spend_seed`] | 32 bytes | Input to the in-pool spend key `sk` |
//!
//! Every key is recomputed from the seed on demand and dropped (zeroized)
//! after use. Nothing here stores an expanded secret key.
//!
//! Approval keys take an index. The ML-KEM receive key does not: it is the
//! spend-seed incoming key. **PROVISIONAL, pending Finnian's decision on
//! B-N7.** How long a key lives, and when to rotate, is not decided (PQ
//! threat model §8.4).

use core::fmt;

use scs_crypto::pq::{ml_dsa, ml_kem};
use zeroize::Zeroizing;

use crate::seed::{MasterSeed, Purpose};

/// Domain of [`WalletKeys::fingerprint`].
const FINGERPRINT_DOMAIN: &[u8] = b"scs-coin/testnet/wallet/fingerprint/v1";

/// FIPS 204 context for a cold-device approval of a spend sighash.
///
/// ADR 0010 assigns no numeric algorithm id. This is the context string the
/// wallet passes to ML-DSA-65, so an approval made for a spend does not
/// verify as any other message. It is not a consensus encoding.
pub const COLD_APPROVAL_CONTEXT: &[u8] = ml_dsa::CONTEXT_COLD_APPROVAL;

/// Length of the sighash a cold device approves.
pub const SIGHASH_LEN: usize = 32;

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

    /// The ML-KEM-768 receive key.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N7.** This is the
    /// spend-seed expansion's incoming seed, and it is the only ML-KEM key
    /// the wallet derives for notes. `index` must be 0. A later rotation
    /// decision can give other indexes their own keys. Until then a non-zero
    /// index is a programming error: it is not a second key.
    #[must_use]
    pub fn receive_key(&self, index: u32) -> ml_kem::DecapsulationKey {
        debug_assert_eq!(
            index, 0,
            "only receive index 0 exists until key rotation is decided"
        );
        let _ = index;
        self.incoming_key()
    }

    /// The ML-DSA-65 approval key at `index`.
    #[must_use]
    pub fn approval_key(&self, index: u32) -> ml_dsa::SecretKey {
        let seed = self
            .seed
            .derive::<{ ml_dsa::SEED_LEN }>(Purpose::Approval, index);
        ml_dsa::SecretKey::from_seed(&seed)
    }

    /// Approve a 32-byte spend sighash with the ML-DSA-65 key at `index`.
    ///
    /// The signature uses [`COLD_APPROVAL_CONTEXT`]. The secret key is
    /// dropped before this returns. ADR 0010 keeps this signature outside
    /// the shielded pool. A routine spend still carries no signature.
    ///
    /// # Errors
    ///
    /// [`crate::WalletError::Approval`] if the backend refuses to sign.
    pub fn approve_sighash(
        &self,
        index: u32,
        sighash: &[u8; SIGHASH_LEN],
    ) -> Result<ml_dsa::Signature, crate::WalletError> {
        self.approval_key(index)
            .sign(sighash, COLD_APPROVAL_CONTEXT)
            .map_err(|_| crate::WalletError::Approval)
    }

    /// The 32-byte input to the in-pool spend key.
    #[must_use]
    pub fn spend_seed(&self) -> Zeroizing<[u8; 32]> {
        self.seed.derive::<32>(Purpose::Spend, 0)
    }

    /// Expand the spend seed into `sk`, `nk`, and the incoming ML-KEM seed.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N7.** `nk` is the
    /// prototype circuit's Poseidon2 nullifier key. The incoming seed is
    /// [`Self::receive_key`]. It is not a view key.
    #[must_use]
    pub fn spend_material(&self) -> scs_crypto::pq::spend::SpendMaterial {
        let seed = self.spend_seed();
        scs_crypto::pq::spend::expand(&seed)
    }

    /// ML-KEM-768 key from the spend seed's incoming material.
    ///
    /// This is the same key as [`Self::receive_key`]. **PROVISIONAL, pending
    /// Finnian's decision on B-N7.**
    #[must_use]
    pub fn incoming_key(&self) -> ml_kem::DecapsulationKey {
        let material = self.spend_material();
        ml_kem::DecapsulationKey::from_seed(material.incoming_seed())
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

/// Check a signature from [`WalletKeys::approve_sighash`].
///
/// # Errors
///
/// [`crate::WalletError::Approval`] when the signature does not verify
/// under [`COLD_APPROVAL_CONTEXT`], including a signature made for another
/// context.
pub fn verify_approval(
    public_key: &ml_dsa::PublicKey,
    sighash: &[u8; SIGHASH_LEN],
    signature: &ml_dsa::Signature,
) -> Result<(), crate::WalletError> {
    public_key
        .verify(sighash, COLD_APPROVAL_CONTEXT, signature)
        .map_err(|_| crate::WalletError::Approval)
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
    use super::{verify_approval, WalletKeys};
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
        assert_eq!(
            a.spend_material().sk_bytes().as_slice(),
            b.spend_material().sk_bytes().as_slice()
        );
        assert_eq!(
            a.incoming_key().encapsulation_key(),
            b.incoming_key().encapsulation_key()
        );
        assert_eq!(a.fingerprint(), b.fingerprint());
    }

    #[test]
    fn the_receive_key_is_the_spend_seed_incoming_key() {
        let k = keys(1);
        let material = k.spend_material();
        assert_ne!(material.sk().as_slice(), material.nk().as_slice());
        assert_eq!(
            k.incoming_key().encapsulation_key(),
            k.receive_key(0).encapsulation_key()
        );
        assert_eq!(
            k.receive_key(0).encapsulation_key(),
            k.incoming_key().encapsulation_key()
        );
        assert!(format!("{material:?}").contains("redacted"));
    }

    #[test]
    fn different_seed_or_index_different_keys() {
        let a = keys(1);
        let b = keys(2);
        assert_ne!(a.fingerprint(), b.fingerprint());
        assert_eq!(
            a.receive_key(0).encapsulation_key(),
            a.incoming_key().encapsulation_key(),
            "the receive key is the spend-seed incoming key"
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
    fn cold_approval_is_bound_to_one_sighash() {
        let k = keys(3);
        let sighash = [9u8; 32];
        let sig = k.approve_sighash(0, &sighash).expect("sign");
        let pk = k.approval_key(0).public_key().clone();
        verify_approval(&pk, &sighash, &sig).expect("verify");

        let mut other = sighash;
        other[0] ^= 1;
        assert!(verify_approval(&pk, &other, &sig).is_err());

        let wrong_context = k
            .approval_key(0)
            .sign(&sighash, b"other-context")
            .expect("other context");
        assert!(verify_approval(&pk, &sighash, &wrong_context).is_err());

        let again = k.approve_sighash(0, &sighash).expect("sign again");
        verify_approval(&pk, &sighash, &again).expect("hedged signature still verifies");
    }

    #[test]
    fn a_different_wallets_approval_key_does_not_verify() {
        let sighash = [7u8; 32];
        let sig = keys(1).approve_sighash(0, &sighash).expect("sign");
        let other = keys(2).approval_key(0).public_key().clone();
        assert!(verify_approval(&other, &sighash, &sig).is_err());
        assert_ne!(
            keys(1).approval_key(0).public_key().as_bytes(),
            other.as_bytes()
        );
    }

    #[test]
    fn fingerprint_format() {
        let s = keys(4).fingerprint().to_string();
        assert_eq!(s.len(), 19);
        assert_eq!(s.matches('-').count(), 3);
        assert_eq!(format!("{:?}", keys(4)), "WalletKeys(<redacted>)");
    }
}
