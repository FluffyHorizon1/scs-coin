//! Passphrase-encrypted keystore, format version 1.
//!
//! The keystore holds the 32-byte [`MasterSeed`] and nothing else. Every key
//! the wallet uses is derived from it ([`crate::keys`]).
//!
//! # Construction
//!
//! - Key: Argon2id v1.3 (RFC 9106) over the passphrase and a fresh 32-byte
//!   salt, 32-byte output.
//! - Cipher: XChaCha20-Poly1305 with a fresh 24-byte nonce.
//! - Associated data: the whole header, so every header byte is
//!   authenticated, including the KDF parameters and the network.
//!
//! There is no public-key step. A harvest-now-decrypt-later attacker who
//! stores a keystore or backup today gains nothing from Shor's algorithm:
//! the attack is a passphrase search through Argon2id, and Grover's
//! algorithm on the 256-bit key leaves about 2^128 work. The passphrase is
//! the weak point, not the cipher.
//!
//! **Decided by Finnian, 10 Dec 2026:** Argon2id + XChaCha20-Poly1305, with
//! [`KdfParams::RECOMMENDED`] at 256 MiB. Nothing in ADR 0010 specifies
//! wallet storage; this is a wallet decision, not a consensus rule.
//!
//! # Byte layout
//!
//! All integers little-endian.
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic `SCSWKEY\0` |
//! | 8 | 2 | format version, `1` |
//! | 10 | 4 | network magic (testnet `SCTN`) |
//! | 14 | 1 | KDF id, `1` = Argon2id v1.3 |
//! | 15 | 1 | AEAD id, `1` = XChaCha20-Poly1305 |
//! | 16 | 4 | Argon2 memory cost, KiB |
//! | 20 | 4 | Argon2 time cost |
//! | 24 | 4 | Argon2 parallelism |
//! | 28 | 32 | salt |
//! | 60 | 24 | nonce |
//! | 84 | 4 | ciphertext length, `49` |
//! | 88 | 49 | ciphertext: payload (33) and tag (16) |
//!
//! The payload is a kind byte (`1` = master seed) and the 32-byte seed.
//! Parsing is strict: any other length, version, id, network or kind is an
//! error. Trailing bytes are an error.

use core::fmt;

use argon2::{Argon2, Block, Params};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use scs_emission::network::TESTNET_MAGIC;
use zeroize::{Zeroize, Zeroizing};

use crate::seed::{MasterSeed, SEED_LEN};
use crate::WalletError;

/// File magic.
pub const MAGIC: [u8; 8] = *b"SCSWKEY\0";
/// The only format version this build writes or reads.
pub const FORMAT_VERSION: u16 = 1;
/// KDF id for Argon2id version 1.3 (0x13).
pub const KDF_ARGON2ID_V13: u8 = 1;
/// AEAD id for XChaCha20-Poly1305.
pub const AEAD_XCHACHA20_POLY1305: u8 = 1;
/// Salt length. RFC 9106 recommends 16 bytes; 32 costs nothing here.
pub const SALT_LEN: usize = 32;
/// XChaCha20 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Header length, which is also the associated data.
pub const HEADER_LEN: usize = 88;
/// Payload kind: master seed.
const PAYLOAD_KIND_SEED: u8 = 1;
/// Payload length: kind byte and seed.
const PAYLOAD_LEN: usize = 1 + SEED_LEN;
/// Ciphertext length, tag included.
pub const CIPHERTEXT_LEN: usize = PAYLOAD_LEN + TAG_LEN;
/// Total keystore length.
pub const KEYSTORE_LEN: usize = HEADER_LEN + CIPHERTEXT_LEN;

/// Argon2id cost parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory, in KiB.
    pub m_cost_kib: u32,
    /// Passes over memory.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// Default for new keystores: 256 MiB, 3 passes, 4 lanes. Four times the
    /// memory of RFC 9106 §4's second recommended option, chosen by Finnian
    /// on 10 Dec 2026. Roughly a second per unlock on a current laptop,
    /// single-threaded; devices without 256 MiB to spare cannot open it.
    pub const RECOMMENDED: Self = Self {
        m_cost_kib: 256 * 1024,
        t_cost: 3,
        p_cost: 4,
    };

    /// Least memory accepted: 19 MiB (the OWASP Argon2id minimum).
    pub const MIN_M_COST_KIB: u32 = 19 * 1024;
    /// Least total work accepted, as memory × passes in KiB: 19 MiB × 2.
    pub const MIN_WORK_KIB: u64 = 2 * 19 * 1024;
    /// Most memory accepted: 2 GiB (RFC 9106 §4, first option). A tampered
    /// or hostile file cannot make the wallet allocate more.
    pub const MAX_M_COST_KIB: u32 = 2 * 1024 * 1024;
    /// Most passes accepted.
    pub const MAX_T_COST: u32 = 16;
    /// Most lanes accepted.
    pub const MAX_P_COST: u32 = 16;

    /// True if the parameters are inside the floor and the ceiling above.
    ///
    /// The floor stops a keystore from being written, or silently accepted,
    /// with a KDF too cheap to slow a passphrase search. The ceiling stops a
    /// file from forcing a huge allocation before its tag is checked.
    #[must_use]
    pub const fn is_within_policy(&self) -> bool {
        let work = self.m_cost_kib as u64 * self.t_cost as u64;
        self.m_cost_kib >= Self::MIN_M_COST_KIB
            && self.m_cost_kib <= Self::MAX_M_COST_KIB
            && self.t_cost >= 1
            && self.t_cost <= Self::MAX_T_COST
            && self.p_cost >= 1
            && self.p_cost <= Self::MAX_P_COST
            && work >= Self::MIN_WORK_KIB
            // Argon2 needs at least 8 KiB per lane.
            && self.m_cost_kib >= 8 * self.p_cost
    }

    fn check(&self) -> Result<(), WalletError> {
        if self.is_within_policy() {
            Ok(())
        } else {
            Err(WalletError::KdfParamsOutOfPolicy(*self))
        }
    }
}

/// A passphrase. Zeroized on drop; `Debug` is redacted.
///
/// The bytes are used exactly as given. Unicode normalisation is the
/// caller's job: the same passphrase typed on two systems can arrive as
/// different bytes (for example composed and decomposed accents).
pub struct Passphrase(Zeroizing<Vec<u8>>);

impl Passphrase {
    /// Take ownership of `s` without copying it.
    ///
    /// # Errors
    ///
    /// [`WalletError::EmptyPassphrase`] for an empty string.
    pub fn new(s: String) -> Result<Self, WalletError> {
        Self::from_bytes(Zeroizing::new(s.into_bytes()))
    }

    /// Wrap raw passphrase bytes.
    ///
    /// # Errors
    ///
    /// [`WalletError::EmptyPassphrase`] for an empty value.
    pub fn from_bytes(bytes: Zeroizing<Vec<u8>>) -> Result<Self, WalletError> {
        if bytes.is_empty() {
            return Err(WalletError::EmptyPassphrase);
        }
        Ok(Self(bytes))
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase(<redacted>)")
    }
}

/// A sealed keystore: header fields and ciphertext. Holds no secret in the
/// clear, so it can be cloned, written and copied freely.
#[derive(Clone, PartialEq, Eq)]
pub struct Keystore {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ciphertext: [u8; CIPHERTEXT_LEN],
}

impl Keystore {
    /// Encrypt `seed` under `passphrase`, with a fresh salt and nonce.
    ///
    /// # Errors
    ///
    /// [`WalletError::KdfParamsOutOfPolicy`] for parameters outside policy,
    /// [`WalletError::Rng`] if the CSPRNG fails, and [`WalletError::Kdf`] if
    /// Argon2id cannot allocate its memory.
    pub fn seal(
        seed: &MasterSeed,
        passphrase: &Passphrase,
        params: KdfParams,
    ) -> Result<Self, WalletError> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut salt).map_err(|_| WalletError::Rng)?;
        getrandom::fill(&mut nonce).map_err(|_| WalletError::Rng)?;
        Self::seal_with(seed, passphrase, params, salt, nonce)
    }

    /// [`Self::seal`] with a caller-chosen salt and nonce. Crate-internal so
    /// tests can pin a byte-exact vector; production always draws both.
    pub(crate) fn seal_with(
        seed: &MasterSeed,
        passphrase: &Passphrase,
        params: KdfParams,
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self, WalletError> {
        params.check()?;
        let header = encode_header(&params, &salt, &nonce);
        let key = derive_key(passphrase, &salt, &params)?;

        let mut buf = Zeroizing::new([0u8; PAYLOAD_LEN]);
        buf[0] = PAYLOAD_KIND_SEED;
        buf[1..].copy_from_slice(seed.expose());

        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("the derived key is 32 bytes");
        let tag = cipher
            .encrypt_inout_detached(&XNonce::from(nonce), &header, buf.as_mut_slice().into())
            .map_err(|_| WalletError::Decrypt)?;

        let mut ciphertext = [0u8; CIPHERTEXT_LEN];
        ciphertext[..PAYLOAD_LEN].copy_from_slice(buf.as_slice());
        ciphertext[PAYLOAD_LEN..].copy_from_slice(tag.as_slice());
        Ok(Self {
            params,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// Decrypt the seed.
    ///
    /// # Errors
    ///
    /// [`WalletError::Decrypt`] for a wrong passphrase or any modification
    /// of the keystore, [`WalletError::Kdf`] if Argon2id cannot allocate its
    /// memory, and [`WalletError::Malformed`] if the authenticated payload
    /// is not a seed (which only a writer holding the key can cause).
    pub fn open(&self, passphrase: &Passphrase) -> Result<MasterSeed, WalletError> {
        self.params.check()?;
        let header = encode_header(&self.params, &self.salt, &self.nonce);
        let key = derive_key(passphrase, &self.salt, &self.params)?;

        let mut buf = Zeroizing::new([0u8; PAYLOAD_LEN]);
        buf.copy_from_slice(&self.ciphertext[..PAYLOAD_LEN]);
        let tag =
            Tag::try_from(&self.ciphertext[PAYLOAD_LEN..]).map_err(|_| WalletError::Decrypt)?;

        let cipher =
            XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("the derived key is 32 bytes");
        cipher
            .decrypt_inout_detached(
                &XNonce::from(self.nonce),
                &header,
                buf.as_mut_slice().into(),
                &tag,
            )
            .map_err(|_| WalletError::Decrypt)?;

        if buf[0] != PAYLOAD_KIND_SEED {
            return Err(WalletError::Malformed("payload kind"));
        }
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        seed.copy_from_slice(&buf[1..]);
        Ok(MasterSeed::from_bytes(seed))
    }

    /// The KDF parameters this keystore was sealed with. A wallet can
    /// re-seal under [`KdfParams::RECOMMENDED`] when these are lower.
    #[must_use]
    pub fn kdf_params(&self) -> KdfParams {
        self.params
    }

    /// Parse a keystore. Checks the format and the KDF policy, not the
    /// passphrase.
    ///
    /// # Errors
    ///
    /// [`WalletError::Malformed`], [`WalletError::UnsupportedVersion`],
    /// [`WalletError::UnsupportedAlgorithm`], [`WalletError::WrongNetwork`]
    /// or [`WalletError::KdfParamsOutOfPolicy`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WalletError> {
        if bytes.len() < HEADER_LEN {
            return Err(WalletError::Malformed("length"));
        }
        if bytes[0..8] != MAGIC {
            return Err(WalletError::Malformed("magic"));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != FORMAT_VERSION {
            return Err(WalletError::UnsupportedVersion(version));
        }
        if bytes[10..14] != TESTNET_MAGIC {
            return Err(WalletError::WrongNetwork);
        }
        if bytes[14] != KDF_ARGON2ID_V13 || bytes[15] != AEAD_XCHACHA20_POLY1305 {
            return Err(WalletError::UnsupportedAlgorithm);
        }
        let params = KdfParams {
            m_cost_kib: read_u32(bytes, 16),
            t_cost: read_u32(bytes, 20),
            p_cost: read_u32(bytes, 24),
        };
        params.check()?;
        let ct_len = read_u32(bytes, 84) as usize;
        if ct_len != CIPHERTEXT_LEN || bytes.len() != KEYSTORE_LEN {
            return Err(WalletError::Malformed("length"));
        }
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[28..60]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[60..84]);
        let mut ciphertext = [0u8; CIPHERTEXT_LEN];
        ciphertext.copy_from_slice(&bytes[HEADER_LEN..]);
        Ok(Self {
            params,
            salt,
            nonce,
            ciphertext,
        })
    }

    /// The encoded keystore.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KEYSTORE_LEN);
        out.extend_from_slice(&encode_header(&self.params, &self.salt, &self.nonce));
        out.extend_from_slice(&self.ciphertext);
        out
    }
}

impl fmt::Debug for Keystore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keystore")
            .field("version", &FORMAT_VERSION)
            .field("params", &self.params)
            .finish_non_exhaustive()
    }
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn encode_header(
    params: &KdfParams,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..8].copy_from_slice(&MAGIC);
    h[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    h[10..14].copy_from_slice(&TESTNET_MAGIC);
    h[14] = KDF_ARGON2ID_V13;
    h[15] = AEAD_XCHACHA20_POLY1305;
    h[16..20].copy_from_slice(&params.m_cost_kib.to_le_bytes());
    h[20..24].copy_from_slice(&params.t_cost.to_le_bytes());
    h[24..28].copy_from_slice(&params.p_cost.to_le_bytes());
    h[28..60].copy_from_slice(salt);
    h[60..84].copy_from_slice(nonce);
    h[84..88].copy_from_slice(&(CIPHERTEXT_LEN as u32).to_le_bytes());
    h
}

/// Argon2id over the passphrase. The working memory is ours, so it is
/// zeroized after use; the `argon2` crate frees its own allocation without
/// clearing it.
fn derive_key(
    passphrase: &Passphrase,
    salt: &[u8; SALT_LEN],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; 32]>, WalletError> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|_| WalletError::KdfParamsOutOfPolicy(*params))?;
    let argon = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        p.clone(),
    );

    let blocks_len = p.block_count();
    let mut blocks: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    blocks
        .try_reserve_exact(blocks_len)
        .map_err(|_| WalletError::Kdf)?;
    blocks.resize(blocks_len, Block::new());

    let mut key = Zeroizing::new([0u8; 32]);
    let result = argon.hash_password_into_with_memory(
        passphrase.as_bytes(),
        salt,
        key.as_mut(),
        blocks.as_mut_slice(),
    );
    blocks.zeroize();
    result.map_err(|_| WalletError::Kdf)?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::{
        KdfParams, Keystore, Passphrase, HEADER_LEN, KEYSTORE_LEN, MAGIC, NONCE_LEN, SALT_LEN,
    };
    use crate::seed::MasterSeed;
    use crate::WalletError;
    use zeroize::Zeroizing;

    fn pass(s: &str) -> Passphrase {
        Passphrase::new(s.to_owned()).expect("non-empty")
    }

    fn seed(b: u8) -> MasterSeed {
        MasterSeed::from_bytes(Zeroizing::new([b; 32]))
    }

    /// Cheapest parameters inside policy, so tests stay quick.
    const FAST: KdfParams = KdfParams {
        m_cost_kib: KdfParams::MIN_M_COST_KIB,
        t_cost: 2,
        p_cost: 1,
    };

    #[test]
    fn recommended_params_are_within_policy() {
        assert!(KdfParams::RECOMMENDED.is_within_policy());
        assert!(FAST.is_within_policy());
    }

    #[test]
    fn policy_rejects_weak_and_absurd_params() {
        let weak_memory = KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 10,
            p_cost: 1,
        };
        let weak_work = KdfParams {
            m_cost_kib: KdfParams::MIN_M_COST_KIB,
            t_cost: 1,
            p_cost: 1,
        };
        let huge = KdfParams {
            m_cost_kib: KdfParams::MAX_M_COST_KIB + 1,
            t_cost: 1,
            p_cost: 1,
        };
        let many_passes = KdfParams {
            t_cost: KdfParams::MAX_T_COST + 1,
            ..FAST
        };
        let zero_lanes = KdfParams { p_cost: 0, ..FAST };
        for p in [weak_memory, weak_work, huge, many_passes, zero_lanes] {
            assert!(!p.is_within_policy(), "{p:?}");
            assert_eq!(
                Keystore::seal(&seed(1), &pass("x"), p).unwrap_err(),
                WalletError::KdfParamsOutOfPolicy(p)
            );
        }
        // RFC 9106's first option (2 GiB, one pass) is inside policy.
        assert!(KdfParams {
            m_cost_kib: 2 * 1024 * 1024,
            t_cost: 1,
            p_cost: 4
        }
        .is_within_policy());
    }

    #[test]
    fn round_trip() {
        let s = seed(9);
        let ks = Keystore::seal(&s, &pass("correct horse"), FAST).expect("seal");
        let bytes = ks.to_bytes();
        assert_eq!(bytes.len(), KEYSTORE_LEN);
        let parsed = Keystore::from_bytes(&bytes).expect("parse");
        assert_eq!(parsed, ks);
        let opened = parsed.open(&pass("correct horse")).expect("open");
        assert!(opened.ct_eq(&s));
    }

    #[test]
    fn wrong_passphrase_is_decrypt_error() {
        let ks = Keystore::seal(&seed(9), &pass("correct horse"), FAST).expect("seal");
        assert_eq!(
            ks.open(&pass("correct horsf")).unwrap_err(),
            WalletError::Decrypt
        );
    }

    #[test]
    fn every_authenticated_byte_is_checked() {
        let ks = Keystore::seal(&seed(9), &pass("pw"), FAST).expect("seal");
        let bytes = ks.to_bytes();
        // Salt, nonce and ciphertext: flipping a bit parses but fails to open.
        for at in (28..HEADER_LEN - 4).chain(HEADER_LEN..KEYSTORE_LEN) {
            let mut b = bytes.clone();
            b[at] ^= 0x01;
            let parsed = Keystore::from_bytes(&b).expect("still parses");
            assert_eq!(
                parsed.open(&pass("pw")).unwrap_err(),
                WalletError::Decrypt,
                "byte {at}"
            );
        }
        // KDF parameters: a change that stays in policy still fails the tag.
        let mut b = bytes.clone();
        b[20] = 3; // t_cost 2 -> 3
        let parsed = Keystore::from_bytes(&b).expect("parses");
        assert_eq!(parsed.open(&pass("pw")).unwrap_err(), WalletError::Decrypt);
    }

    #[test]
    fn header_fields_are_validated_before_the_kdf() {
        let bytes = Keystore::seal(&seed(9), &pass("pw"), FAST)
            .expect("seal")
            .to_bytes();
        let with = |at: usize, v: u8| {
            let mut b = bytes.clone();
            b[at] = v;
            Keystore::from_bytes(&b).unwrap_err()
        };
        assert_eq!(with(0, b'X'), WalletError::Malformed("magic"));
        assert_eq!(with(8, 2), WalletError::UnsupportedVersion(2));
        assert_eq!(with(10, b'M'), WalletError::WrongNetwork);
        assert_eq!(with(14, 2), WalletError::UnsupportedAlgorithm);
        assert_eq!(with(15, 2), WalletError::UnsupportedAlgorithm);
        assert!(matches!(
            with(18, 0x40),
            WalletError::KdfParamsOutOfPolicy(_)
        ));
        assert!(matches!(with(17, 0), WalletError::KdfParamsOutOfPolicy(_)));
        assert_eq!(with(84, 50), WalletError::Malformed("length"));

        assert_eq!(
            Keystore::from_bytes(&bytes[..KEYSTORE_LEN - 1]).unwrap_err(),
            WalletError::Malformed("length")
        );
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(
            Keystore::from_bytes(&long).unwrap_err(),
            WalletError::Malformed("length")
        );
        assert_eq!(
            Keystore::from_bytes(&MAGIC).unwrap_err(),
            WalletError::Malformed("length")
        );
    }

    #[test]
    fn fresh_salt_and_nonce_each_seal() {
        let s = seed(9);
        let a = Keystore::seal(&s, &pass("pw"), FAST).expect("seal");
        let b = Keystore::seal(&s, &pass("pw"), FAST).expect("seal");
        assert_ne!(a.salt, b.salt);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn empty_passphrase_is_refused() {
        assert_eq!(
            Passphrase::new(String::new()).unwrap_err(),
            WalletError::EmptyPassphrase
        );
        assert_eq!(format!("{:?}", pass("hunter2")), "Passphrase(<redacted>)");
    }

    #[test]
    fn debug_shows_no_ciphertext() {
        let ks = Keystore::seal(&seed(9), &pass("pw"), FAST).expect("seal");
        let s = format!("{ks:?}");
        assert!(s.starts_with("Keystore {"));
        assert!(!s.contains("ciphertext"));
        assert!(!s.contains("salt"));
    }

    #[test]
    fn pinned_vector() {
        // Byte-exact keystore for a fixed seed, passphrase, salt and nonce,
        // so a change to the format or the KDF wiring fails CI. The value
        // was reproduced independently with argon2-cffi (the reference C
        // Argon2) and libsodium's XChaCha20-Poly1305; see
        // docs/specs/wallet-keystore.md.
        let ks = Keystore::seal_with(
            &seed(0x42),
            &pass("scs testnet keystore vector"),
            FAST,
            [0x11; SALT_LEN],
            [0x22; NONCE_LEN],
        )
        .expect("seal");
        let hex: String = ks.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, PINNED_KEYSTORE_HEX);
    }

    const PINNED_KEYSTORE_HEX: &str =
        "534353574b45590001005343544e0101004c0000020000000100000011111111\
        1111111111111111111111111111111111111111111111111111111122222222\
        2222222222222222222222222222222222222222310000000e9f6c86a2c068b4\
        b5d36c820ca782693c23dd9e1241e38c2341e0fbf830449ee072ccbbf392cf9a\
        cd5713acbe63d02fd3";
}
