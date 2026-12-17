//! Provisional note encryption under an ML-KEM-768 shared secret.
//!
//! **PROVISIONAL, pending Finnian's decision.** ADR 0010 names ML-KEM-768 for
//! the per-output shared secret and leaves the KDF, the AEAD and the note
//! format unspecified. This module is a testnet stand-in so a wallet can
//! trial-decrypt. It is not a consensus rule. The domain string, the info
//! string and the byte layout are recorded in `docs/specs/wallet-keystore.md`.
//!
//! **Testnet only. Not audited.**
//!
//! What it uses, and nothing else:
//!
//! - the shared secret from [`super::ml_kem`] (FIPS 203, `libcrux-ml-kem`);
//! - [`crate::kdf::shake256_derive`] (SHAKE256, FIPS 202, the `sha3` crate);
//! - XChaCha20-Poly1305 from the `chacha20poly1305` crate, the same AEAD the
//!   wallet keystore uses.
//!
//! The shared secret, the symmetric key and the plaintext buffer stay in
//! [`Zeroizing`]. The symmetric key is not returned. The cipher holds one
//! copy for the duration of the call and is dropped before the function
//! returns; with this crate's `zeroize` feature that copy is cleared on drop.

use core::fmt;

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use super::ml_kem::{Ciphertext, DecapsulationKey, SharedSecret, SHARED_SECRET_LEN};
use super::random_bytes;
use crate::kdf::shake256_derive;

/// Domain of the note-encryption KDF. Provisional.
pub const KDF_DOMAIN: &[u8] = b"scs-coin/testnet/note-enc/v1";

/// Info string that names the AEAD key. Provisional.
pub const KDF_INFO: &[u8] = b"xchacha20-poly1305-key";

/// Wire and plaintext version this module writes.
pub const VERSION: u8 = 1;

/// Plaintext length: version, `u128` value, `rho`, `rcm`.
pub const PLAINTEXT_LEN: usize = 1 + 16 + 32 + 32;

/// XChaCha20 nonce length.
pub const NONCE_LEN: usize = 24;

/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

/// Encoded note ciphertext length.
pub const WIRE_LEN: usize = 1 + NONCE_LEN + PLAINTEXT_LEN + TAG_LEN;

const VERSION_AT: usize = 0;
const NONCE_AT: usize = 1;
const BODY_AT: usize = NONCE_AT + NONCE_LEN;
const TAG_AT: usize = BODY_AT + PLAINTEXT_LEN;

const _: () = assert!(WIRE_LEN == 122);
const _: () = assert!(PLAINTEXT_LEN == 81);
const _: () = assert!(TAG_AT + TAG_LEN == WIRE_LEN);

/// A note opening: the value and the randomness a recipient needs.
///
/// The bytes stay in a zeroizing buffer. This type is not `Clone`.
pub struct NoteOpening {
    plain: Zeroizing<[u8; PLAINTEXT_LEN]>,
}

impl NoteOpening {
    /// Build an opening. `rho` and `rcm` are the 32-byte note nonces the
    /// circuit hashes. What those bytes are is the circuit's concern.
    #[must_use]
    pub fn new(value: u128, rho: &[u8; 32], rcm: &[u8; 32]) -> Self {
        let mut plain = Zeroizing::new([0u8; PLAINTEXT_LEN]);
        plain[0] = VERSION;
        plain[1..17].copy_from_slice(&value.to_le_bytes());
        plain[17..49].copy_from_slice(rho);
        plain[49..81].copy_from_slice(rcm);
        Self { plain }
    }

    /// The value, in atomic units.
    #[must_use]
    pub fn value(&self) -> u128 {
        let mut v = [0u8; 16];
        v.copy_from_slice(&self.plain[1..17]);
        u128::from_le_bytes(v)
    }

    /// Note `rho`. Borrowed from the zeroizing buffer.
    #[must_use]
    pub fn rho(&self) -> &[u8; 32] {
        self.plain[17..49].try_into().expect("rho is 32 bytes")
    }

    /// Note commitment randomness. Borrowed from the zeroizing buffer.
    #[must_use]
    pub fn rcm(&self) -> &[u8; 32] {
        self.plain[49..81].try_into().expect("rcm is 32 bytes")
    }
}

impl fmt::Debug for NoteOpening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoteOpening(<redacted>)")
    }
}

/// An encrypted note opening. Public. The shared secret is not in here.
#[derive(Clone, PartialEq, Eq)]
pub struct NoteCiphertext {
    bytes: [u8; WIRE_LEN],
}

impl NoteCiphertext {
    /// Parse a wire ciphertext. Checks the length and the version byte only.
    ///
    /// # Errors
    ///
    /// [`NoteError::Malformed`] when the length or the version is wrong.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, NoteError> {
        if bytes.len() != WIRE_LEN {
            return Err(NoteError::Malformed);
        }
        if bytes[VERSION_AT] != VERSION {
            return Err(NoteError::Malformed);
        }
        let mut out = [0u8; WIRE_LEN];
        out.copy_from_slice(bytes);
        Ok(Self { bytes: out })
    }

    /// The encoded ciphertext.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; WIRE_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for NoteCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NoteCiphertext(v{}, {:02x}{:02x}…)",
            self.bytes[0], self.bytes[1], self.bytes[2]
        )
    }
}

/// Why a note could not be sealed or opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NoteError {
    /// The bytes are not a version-1 note ciphertext, or the authenticated
    /// plaintext is not a version-1 opening.
    Malformed,
    /// The AEAD tag did not verify. A wrong key and a modified ciphertext
    /// or associated-data string give the same error.
    Rejected,
}

impl fmt::Display for NoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed note ciphertext"),
            Self::Rejected => f.write_str("note ciphertext did not open"),
        }
    }
}

impl std::error::Error for NoteError {}

/// Derive the AEAD key. The output is zeroized on drop. Provisional.
#[must_use]
pub fn note_aead_key(shared_secret: &SharedSecret) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    shake256_derive(KDF_DOMAIN, KDF_INFO, shared_secret.as_bytes(), key.as_mut());
    key
}

/// Associated data for one pool output.
///
/// Length-prefixed, so the fields cannot slide into each other:
/// `u32le(kem_len) ‖ kem ‖ cm ‖ u32le(network_len) ‖ network_id ‖
/// u32le(output_index) ‖ wire_version`.
///
/// The wire version byte on the ciphertext is outside the encrypted body.
/// Putting it here means a version swap fails the tag. Binding `cm` means
/// the same ciphertext does not open under a different output commitment.
/// This does not check that the plaintext is an opening of `cm`. That check
/// is Poseidon2 over KoalaBear, which this crate does not implement.
#[must_use]
pub fn output_aad(kem: &[u8], cm: &[u8; 32], network_id: &[u8], output_index: u32) -> Vec<u8> {
    let kem_len = u32::try_from(kem.len()).expect("ML-KEM ciphertext length fits in u32");
    let network_len = u32::try_from(network_id.len()).expect("network id length fits in u32");
    let mut aad = Vec::with_capacity(4 + kem.len() + 32 + 4 + network_id.len() + 4 + 1);
    aad.extend_from_slice(&kem_len.to_le_bytes());
    aad.extend_from_slice(kem);
    aad.extend_from_slice(cm);
    aad.extend_from_slice(&network_len.to_le_bytes());
    aad.extend_from_slice(network_id);
    aad.extend_from_slice(&output_index.to_le_bytes());
    aad.push(VERSION);
    aad
}

/// Encrypt `opening` under `shared_secret`.
///
/// `aad` is authenticated and not encrypted. The wallet passes
/// [`output_aad`], so a note cannot be moved onto a different encapsulation,
/// commitment, network, or output index. The nonce is fresh from the
/// operating-system CSPRNG.
///
/// # Errors
///
/// [`NoteError::Rejected`] if the AEAD refuses the key length, which this
/// function does not construct.
pub fn seal(
    shared_secret: &SharedSecret,
    opening: &NoteOpening,
    aad: &[u8],
) -> Result<NoteCiphertext, NoteError> {
    let nonce = random_bytes::<NONCE_LEN>();
    seal_with_nonce(shared_secret, opening, aad, &nonce)
}

/// [`seal`] with a caller-chosen nonce. Tests pin vectors with this. A
/// repeated nonce under one key breaks the AEAD, so production code uses
/// [`seal`].
pub fn seal_with_nonce(
    shared_secret: &SharedSecret,
    opening: &NoteOpening,
    aad: &[u8],
    nonce: &[u8; NONCE_LEN],
) -> Result<NoteCiphertext, NoteError> {
    let key = note_aead_key(shared_secret);
    let mut body = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    body.copy_from_slice(opening.plain.as_slice());
    let tag = aead_seal(&key, nonce, aad, body.as_mut())?;
    let mut bytes = [0u8; WIRE_LEN];
    bytes[VERSION_AT] = VERSION;
    bytes[NONCE_AT..BODY_AT].copy_from_slice(nonce);
    bytes[BODY_AT..TAG_AT].copy_from_slice(body.as_slice());
    bytes[TAG_AT..].copy_from_slice(tag.as_slice());
    Ok(NoteCiphertext { bytes })
}

/// Decrypt `ciphertext` under `shared_secret`.
///
/// # Errors
///
/// [`NoteError::Malformed`] when the authenticated plaintext is not a
/// version-1 opening, and [`NoteError::Rejected`] when the tag does not
/// verify.
pub fn open(
    shared_secret: &SharedSecret,
    ciphertext: &NoteCiphertext,
    aad: &[u8],
) -> Result<NoteOpening, NoteError> {
    let key = note_aead_key(shared_secret);
    open_with_key(&key, ciphertext, aad)
}

/// Trial decryption. Decapsulate `kem` with `recipient` and open the note.
///
/// A ciphertext that was not encapsulated to this key, or a note sealed to
/// a different shared secret, comes back as [`NoteError::Rejected`]. The
/// shared secret from implicit rejection is dropped here.
///
/// # Errors
///
/// [`NoteError::Malformed`] or [`NoteError::Rejected`], as [`open`].
pub fn trial_open(
    recipient: &DecapsulationKey,
    kem: &Ciphertext,
    ciphertext: &NoteCiphertext,
    aad: &[u8],
) -> Result<NoteOpening, NoteError> {
    let shared = recipient.decapsulate(kem);
    let key = note_aead_key(&shared);
    // `shared` drops at the end of this function, including on `?`.
    open_with_key(&key, ciphertext, aad)
}

fn open_with_key(
    key: &Zeroizing<[u8; 32]>,
    ciphertext: &NoteCiphertext,
    aad: &[u8],
) -> Result<NoteOpening, NoteError> {
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&ciphertext.bytes[NONCE_AT..BODY_AT]);
    let mut body = Zeroizing::new([0u8; PLAINTEXT_LEN]);
    body.copy_from_slice(&ciphertext.bytes[BODY_AT..TAG_AT]);
    let tag = Tag::try_from(&ciphertext.bytes[TAG_AT..]).map_err(|_| NoteError::Malformed)?;
    aead_open(key, &nonce, aad, body.as_mut(), &tag)?;
    if body[0] != VERSION {
        return Err(NoteError::Malformed);
    }
    Ok(NoteOpening { plain: body })
}

/// Run the AEAD. The cipher, which holds a copy of `key`, drops before this
/// returns.
fn aead_seal(
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
) -> Result<Tag, NoteError> {
    let cipher = cipher(key)?;
    cipher
        .encrypt_inout_detached(&XNonce::from(*nonce), aad, body.into())
        .map_err(|_| NoteError::Rejected)
}

fn aead_open(
    key: &Zeroizing<[u8; 32]>,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    body: &mut [u8],
    tag: &Tag,
) -> Result<(), NoteError> {
    let cipher = cipher(key)?;
    cipher
        .decrypt_inout_detached(&XNonce::from(*nonce), aad, body.into(), tag)
        .map_err(|_| NoteError::Rejected)
}

fn cipher(key: &Zeroizing<[u8; 32]>) -> Result<XChaCha20Poly1305, NoteError> {
    // 32 bytes is the key length, so this does not fail for a key this
    // module derives. The `expect` would panic on a length bug; `Result`
    // keeps that path the same shape as a rejected tag.
    XChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| NoteError::Rejected)
}

const _: fn() = || {
    // The AEAD key copy inside the cipher is cleared when the cipher drops.
    fn assert_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_drop::<XChaCha20Poly1305>();
};

/// Move `bytes` into a [`SharedSecret`] and clear the source array.
///
/// `[u8; N]` is `Copy`, so a caller that still holds another copy has to
/// clear that copy itself. This function clears the copy it was given.
#[must_use]
pub fn shared_secret_from(mut bytes: [u8; SHARED_SECRET_LEN]) -> SharedSecret {
    let secret = SharedSecret::from_bytes(Zeroizing::new(bytes));
    bytes.zeroize();
    secret
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pq::ml_kem::DecapsulationKey;

    fn secret(byte: u8) -> SharedSecret {
        shared_secret_from([byte; 32])
    }

    fn opening(value: u128) -> NoteOpening {
        NoteOpening::new(value, &[0x11; 32], &[0x22; 32])
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn round_trip() {
        let ss = secret(0x11);
        let note = opening(1_600_000 * 1_000_000_000_000_000);
        let aad = b"kem-ciphertext";
        let ct = seal(&ss, &note, aad).expect("seal");
        let opened = open(&ss, &ct, aad).expect("open");
        assert_eq!(opened.value(), note.value());
        assert_eq!(opened.rho(), note.rho());
        assert_eq!(opened.rcm(), note.rcm());
        assert!(format!("{note:?}").contains("redacted"));
        assert!(!format!("{note:?}").contains("11"));
    }

    #[test]
    fn two_seals_differ() {
        let ss = secret(0x11);
        let note = opening(9);
        let a = seal(&ss, &note, b"aad").expect("seal");
        let b = seal(&ss, &note, b"aad").expect("seal");
        assert_ne!(a.as_bytes(), b.as_bytes());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let note = opening(4);
        let ct = seal(&secret(1), &note, b"aad").expect("seal");
        assert!(matches!(
            open(&secret(2), &ct, b"aad"),
            Err(NoteError::Rejected)
        ));
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let ss = secret(3);
        let mut ct = seal(&ss, &opening(4), b"aad").expect("seal");
        ct.bytes[BODY_AT + 4] ^= 0x01;
        assert!(matches!(open(&ss, &ct, b"aad"), Err(NoteError::Rejected)));
    }

    #[test]
    fn tampered_tag_is_rejected() {
        let ss = secret(3);
        let mut ct = seal(&ss, &opening(4), b"aad").expect("seal");
        ct.bytes[TAG_AT] ^= 0x01;
        assert!(matches!(open(&ss, &ct, b"aad"), Err(NoteError::Rejected)));
    }

    #[test]
    fn tampered_aad_is_rejected() {
        let ss = secret(5);
        let ct = seal(&ss, &opening(4), b"aad").expect("seal");
        assert!(matches!(open(&ss, &ct, b"aad-2"), Err(NoteError::Rejected)));
    }

    #[test]
    fn malformed_payload_is_rejected() {
        assert_eq!(NoteCiphertext::from_bytes(&[]), Err(NoteError::Malformed));
        assert_eq!(
            NoteCiphertext::from_bytes(&[0; WIRE_LEN]),
            Err(NoteError::Malformed)
        );
        let mut short = vec![VERSION];
        short.resize(WIRE_LEN - 1, 0);
        assert_eq!(
            NoteCiphertext::from_bytes(&short),
            Err(NoteError::Malformed)
        );
        let mut bad_version = [0u8; WIRE_LEN];
        bad_version[0] = 2;
        assert_eq!(
            NoteCiphertext::from_bytes(&bad_version),
            Err(NoteError::Malformed)
        );
    }

    #[test]
    fn authenticated_plaintext_version_is_checked() {
        let ss = secret(6);
        let mut note = opening(1);
        note.plain[0] = 9;
        let ct = seal(&ss, &note, b"aad").expect("seal");
        assert!(matches!(open(&ss, &ct, b"aad"), Err(NoteError::Malformed)));
    }

    #[test]
    fn trial_open_round_trip_and_wrong_recipient() {
        let recipient = DecapsulationKey::generate();
        let other = DecapsulationKey::generate();
        let (kem, ss) = recipient.encapsulation_key().encapsulate();
        let aad = kem.as_bytes().as_slice();
        let ct = seal(&ss, &opening(42), aad).expect("seal");
        let got = trial_open(&recipient, &kem, &ct, aad).expect("trial");
        assert_eq!(got.value(), 42);
        assert!(matches!(
            trial_open(&other, &kem, &ct, aad),
            Err(NoteError::Rejected)
        ));
    }

    #[test]
    fn output_aad_binds_the_commitment() {
        let ss = secret(7);
        let cm = [0xABu8; 32];
        let kem = [0x11u8; 16];
        let aad = output_aad(&kem, &cm, b"scs-testnet-1", 3);
        assert_eq!(*aad.last().expect("version"), VERSION);
        let ct = seal(&ss, &opening(8), &aad).expect("seal");
        assert!(open(&ss, &ct, &aad).is_ok());
        let other = output_aad(&kem, &[0xCD; 32], b"scs-testnet-1", 3);
        assert!(matches!(open(&ss, &ct, &other), Err(NoteError::Rejected)));
        let moved = output_aad(&kem, &cm, b"scs-testnet-1", 4);
        assert!(matches!(open(&ss, &ct, &moved), Err(NoteError::Rejected)));
    }

    #[test]
    fn kdf_is_pinned() {
        // SHAKE256 over the documented encoding, ikm = 32 bytes of 0x11,
        // computed with Python's hashlib.shake_256. Recompute only with a
        // deliberate bump of KDF_DOMAIN or KDF_INFO.
        let key = note_aead_key(&secret(0x11));
        assert_eq!(
            hex(key.as_slice()),
            "1da3e8efadc6e2d3656a506be8da2ec43adce6dbc5b840ef8583010519e1f504"
        );
    }
}
