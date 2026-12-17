//! Trial decryption of incoming notes.
//!
//! A wallet finds its notes by decapsulating each output's ML-KEM-768
//! ciphertext and opening the note AEAD. ADR 0010 leaves the KDF, the AEAD
//! and the note format unspecified. The bytes this module accepts are the
//! provisional format in [`scs_crypto::pq::note`], pending Finnian's
//! decision. There is no view key: the decapsulation key stays in this
//! wallet.
//!
//! **Testnet only. Not audited.**

use scs_crypto::pq::ml_kem;
use scs_crypto::pq::note::{self, NoteCiphertext, NoteError, NoteOpening};

use crate::keys::WalletKeys;
use crate::WalletError;

impl WalletKeys {
    /// Trial-decrypt one output addressed to the receive key at `index`.
    ///
    /// `kem_ciphertext` is the 1,088-byte ML-KEM ciphertext. `note_wire` is
    /// the provisional note ciphertext. The associated data is the ML-KEM
    /// ciphertext, so the note is bound to that encapsulation.
    ///
    /// `Ok(None)` means the output is not for this key: a foreign
    /// encapsulation (implicit rejection) and a bad AEAD tag look the same.
    ///
    /// # Errors
    ///
    /// [`WalletError::Malformed`] when either byte string is not the
    /// provisional version-1 encoding.
    pub fn scan_output(
        &self,
        index: u32,
        kem_ciphertext: &[u8],
        note_wire: &[u8],
    ) -> Result<Option<NoteOpening>, WalletError> {
        let kem = ml_kem::Ciphertext::from_bytes(kem_ciphertext)
            .map_err(|_| WalletError::Malformed("ml-kem ciphertext"))?;
        let note = NoteCiphertext::from_bytes(note_wire)
            .map_err(|_| WalletError::Malformed("note ciphertext"))?;
        let key = self.receive_key(index);
        match note::trial_open(&key, &kem, &note, kem.as_bytes()) {
            Ok(opening) => Ok(Some(opening)),
            Err(NoteError::Rejected) => Ok(None),
            // `Malformed`, and any later variant: the wire opened or it did
            // not. A new variant must not be reported as a successful scan.
            Err(_) => Err(WalletError::Malformed("note plaintext")),
        }
    }

    /// Trial-decrypt one output addressed to the spend-seed incoming key.
    ///
    /// **PROVISIONAL, pending Finnian's decision on B-N7.** The key is
    /// [`Self::incoming_key`], from [`Self::spend_material`]. It is not
    /// [`Self::scan_output`]. A note sealed to the indexed receive key does
    /// not open here, and a note sealed to this key does not open there.
    ///
    /// `Ok(None)` means the output is not for this key.
    ///
    /// # Errors
    ///
    /// [`WalletError::Malformed`] when either byte string is not the
    /// provisional version-1 encoding.
    pub fn scan_incoming(
        &self,
        kem_ciphertext: &[u8],
        note_wire: &[u8],
    ) -> Result<Option<NoteOpening>, WalletError> {
        let kem = ml_kem::Ciphertext::from_bytes(kem_ciphertext)
            .map_err(|_| WalletError::Malformed("ml-kem ciphertext"))?;
        let note = NoteCiphertext::from_bytes(note_wire)
            .map_err(|_| WalletError::Malformed("note ciphertext"))?;
        let key = self.incoming_key();
        match note::trial_open(&key, &kem, &note, kem.as_bytes()) {
            Ok(opening) => Ok(Some(opening)),
            Err(NoteError::Rejected) => Ok(None),
            Err(_) => Err(WalletError::Malformed("note plaintext")),
        }
    }
}

#[cfg(test)]
mod tests {
    use scs_crypto::pq::ml_kem::DecapsulationKey;
    use scs_crypto::pq::note::{self, NoteOpening};
    use zeroize::Zeroizing;

    use crate::keys::WalletKeys;
    use crate::seed::MasterSeed;
    use crate::WalletError;

    fn wallet(byte: u8) -> WalletKeys {
        WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([byte; 32])))
    }

    #[test]
    fn scan_opens_our_note_and_skips_a_foreign_one() {
        let ours = wallet(1);
        let ek = ours.receive_key(0).encapsulation_key().clone();
        let (kem, ss) = ek.encapsulate();
        let opening = NoteOpening::new(99, &[3; 32], &[4; 32]);
        let ct = note::seal(&ss, &opening, kem.as_bytes()).expect("seal");
        let got = ours
            .scan_output(0, kem.as_bytes(), ct.as_bytes())
            .expect("scan")
            .expect("ours");
        assert_eq!(got.value(), 99);
        assert_eq!(got.rho(), &[3; 32]);
        assert_eq!(got.rcm(), &[4; 32]);

        let foreign = wallet(2);
        assert!(foreign
            .scan_output(0, kem.as_bytes(), ct.as_bytes())
            .expect("scan")
            .is_none());
        // A different receive index is a different key.
        assert!(ours
            .scan_output(1, kem.as_bytes(), ct.as_bytes())
            .expect("scan")
            .is_none());
    }

    #[test]
    fn scan_rejects_a_truncated_payload() {
        let ours = wallet(3);
        let kem = DecapsulationKey::generate();
        let (ct, _) = kem.encapsulation_key().encapsulate();
        let err = ours
            .scan_output(0, ct.as_bytes(), &[1, 2, 3])
            .expect_err("short");
        assert_eq!(err, WalletError::Malformed("note ciphertext"));
        let err = ours
            .scan_output(0, &[0; 10], &[0; note::WIRE_LEN])
            .expect_err("kem");
        assert_eq!(err, WalletError::Malformed("ml-kem ciphertext"));
    }

    #[test]
    fn scan_incoming_uses_the_spend_seed_and_not_the_receive_key() {
        let ours = wallet(4);
        let ek = ours.incoming_key().encapsulation_key().clone();
        let (kem, ss) = ek.encapsulate();
        let opening = NoteOpening::new(42, &[7; 32], &[8; 32]);
        let ct = note::seal(&ss, &opening, kem.as_bytes()).expect("seal");
        let got = ours
            .scan_incoming(kem.as_bytes(), ct.as_bytes())
            .expect("scan")
            .expect("ours");
        assert_eq!(got.value(), 42);
        assert_eq!(got.rho(), &[7; 32]);
        assert_eq!(got.rcm(), &[8; 32]);
        assert!(ours
            .scan_output(0, kem.as_bytes(), ct.as_bytes())
            .expect("receive key")
            .is_none());
        let foreign = wallet(5);
        assert!(foreign
            .scan_incoming(kem.as_bytes(), ct.as_bytes())
            .expect("foreign")
            .is_none());
    }
}
