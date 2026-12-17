//! Trial decryption of incoming notes.
//!
//! A wallet finds its notes by decapsulating each output's ML-KEM-768
//! ciphertext and opening the note AEAD. The key is the spend-seed incoming
//! key. **PROVISIONAL, pending Finnian's decision on B-N7.** ADR 0010 leaves
//! the KDF, the AEAD and the note format unspecified. The bytes this module
//! accepts are the provisional format in [`scs_crypto::pq::note`].
//!
//! A malformed output, a note for someone else, and an opening that does not
//! recompute to the output's commitment are skipped. Scanning does not abort
//! the rest of the outputs.
//!
//! **Testnet only. Not audited.**

use scs_crypto::pq::circuit_hash::{self, note_commitment};
use scs_crypto::pq::ml_kem;
use scs_crypto::pq::note::{self, NoteCiphertext, NoteOpening};
use scs_crypto::pq::spend::decode_canonical;
use scs_emission::network::TESTNET_NETWORK_ID;

use crate::keys::WalletKeys;

/// One shielded output a wallet might scan.
pub struct ScanOutput<'a> {
    /// The 1,088-byte ML-KEM ciphertext.
    pub kem_ciphertext: &'a [u8],
    /// The provisional note ciphertext.
    pub note_wire: &'a [u8],
    /// The output's note commitment.
    pub commitment: &'a [u8; 32],
}

impl WalletKeys {
    /// Trial-decrypt one output for this wallet's receive key.
    ///
    /// `None` means skip the output: it is not ours, it is malformed, the
    /// associated data does not match, or the opening does not recompute to
    /// `commitment`.
    #[must_use]
    pub fn scan_output(
        &self,
        kem_ciphertext: &[u8],
        note_wire: &[u8],
        commitment: &[u8; 32],
    ) -> Option<NoteOpening> {
        let kem = ml_kem::Ciphertext::from_bytes(kem_ciphertext).ok()?;
        let note = NoteCiphertext::from_bytes(note_wire).ok()?;
        let key = self.receive_key(0);
        let pk = circuit_hash::owner_key(self.spend_material().sk());
        open_output(&key, &pk, &kem, &note, commitment)
    }

    /// Scan several outputs. A bad output is skipped. Later outputs are
    /// still scanned.
    ///
    /// Each hit is the output's index in `outputs` and the opening. The
    /// receive key and the owner key are derived once for the whole call.
    #[must_use]
    pub fn scan_outputs(&self, outputs: &[ScanOutput<'_>]) -> Vec<(usize, NoteOpening)> {
        let key = self.receive_key(0);
        let pk = circuit_hash::owner_key(self.spend_material().sk());
        outputs
            .iter()
            .enumerate()
            .filter_map(|(index, output)| {
                let kem = ml_kem::Ciphertext::from_bytes(output.kem_ciphertext).ok()?;
                let note = NoteCiphertext::from_bytes(output.note_wire).ok()?;
                open_output(&key, &pk, &kem, &note, output.commitment)
                    .map(|opening| (index, opening))
            })
            .collect()
    }
}

fn open_output(
    key: &ml_kem::DecapsulationKey,
    pk: &[u32; circuit_hash::DIGEST],
    kem: &ml_kem::Ciphertext,
    note: &NoteCiphertext,
    commitment: &[u8; 32],
) -> Option<NoteOpening> {
    let aad = note::note_aad(
        kem,
        commitment,
        TESTNET_NETWORK_ID.as_bytes(),
        note::VERSION,
    )
    .ok()?;
    let opening = note::trial_open(key, kem, note, &aad).ok()?;
    if opening_matches(pk, &opening, commitment) {
        Some(opening)
    } else {
        None
    }
}

fn opening_matches(
    pk: &[u32; circuit_hash::DIGEST],
    opening: &NoteOpening,
    commitment: &[u8; 32],
) -> bool {
    let Some(rho) = decode_canonical(opening.rho()) else {
        return false;
    };
    let Some(rcm) = decode_canonical(opening.rcm()) else {
        return false;
    };
    match note_commitment(pk, opening.value(), &rho, &rcm) {
        Some(got) => got == *commitment,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use scs_crypto::pq::circuit_hash::{self, note_commitment};
    use scs_crypto::pq::note::{self, NoteOpening};
    use scs_crypto::pq::spend::decode_canonical;
    use scs_emission::network::TESTNET_NETWORK_ID;
    use zeroize::Zeroizing;

    use super::ScanOutput;
    use crate::keys::WalletKeys;
    use crate::seed::MasterSeed;

    fn wallet(byte: u8) -> WalletKeys {
        WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([byte; 32])))
    }

    fn commitment(wallet: &WalletKeys, value: u128, rho: &[u8; 32], rcm: &[u8; 32]) -> [u8; 32] {
        let pk = circuit_hash::owner_key(wallet.spend_material().sk());
        note_commitment(
            &pk,
            value,
            &decode_canonical(rho).expect("rho"),
            &decode_canonical(rcm).expect("rcm"),
        )
        .expect("commitment")
    }

    fn seal_for(
        wallet: &WalletKeys,
        value: u128,
        commitment: &[u8; 32],
        network: &[u8],
        version: u8,
    ) -> (Vec<u8>, Vec<u8>) {
        let ek = wallet.receive_key(0).encapsulation_key().clone();
        let (kem, shared) = ek.encapsulate();
        let opening = NoteOpening::new(value, &[3; 32], &[4; 32]);
        let aad = note::note_aad(&kem, commitment, network, version).expect("network id");
        let ct = note::seal(&shared, &opening, &aad).expect("seal");
        (kem.as_bytes().to_vec(), ct.as_bytes().to_vec())
    }

    #[test]
    fn scan_opens_our_note_and_skips_a_foreign_one() {
        let ours = wallet(1);
        let cm = commitment(&ours, 99, &[3; 32], &[4; 32]);
        let (kem, note) = seal_for(&ours, 99, &cm, TESTNET_NETWORK_ID.as_bytes(), note::VERSION);
        let got = ours.scan_output(&kem, &note, &cm).expect("ours");
        assert_eq!(got.value(), 99);
        assert_eq!(got.rho(), &[3; 32]);
        assert_eq!(got.rcm(), &[4; 32]);
        assert!(wallet(2).scan_output(&kem, &note, &cm).is_none());
    }

    #[test]
    fn a_reused_ciphertext_does_not_open_another_commitment() {
        let ours = wallet(1);
        let cm = commitment(&ours, 99, &[3; 32], &[4; 32]);
        let (kem, note) = seal_for(&ours, 99, &cm, TESTNET_NETWORK_ID.as_bytes(), note::VERSION);
        let other = commitment(&ours, 100, &[3; 32], &[4; 32]);
        assert_ne!(cm, other);
        assert!(ours.scan_output(&kem, &note, &other).is_none());
    }

    #[test]
    fn an_opening_that_does_not_match_its_commitment_is_skipped() {
        let ours = wallet(4);
        let real = commitment(&ours, 99, &[3; 32], &[4; 32]);
        let (kem, note) = seal_for(
            &ours,
            7,
            &real,
            TESTNET_NETWORK_ID.as_bytes(),
            note::VERSION,
        );
        assert!(ours.scan_output(&kem, &note, &real).is_none());
    }

    #[test]
    fn the_wrong_network_or_version_is_skipped() {
        let ours = wallet(5);
        let cm = commitment(&ours, 99, &[3; 32], &[4; 32]);
        let (kem, note) = seal_for(&ours, 99, &cm, b"scs-other-net", note::VERSION);
        assert!(ours.scan_output(&kem, &note, &cm).is_none());
        let (kem, note) = seal_for(&ours, 99, &cm, TESTNET_NETWORK_ID.as_bytes(), 9);
        assert!(ours.scan_output(&kem, &note, &cm).is_none());
    }

    #[test]
    fn a_malformed_output_is_skipped_and_the_next_note_is_kept() {
        let ours = wallet(6);
        let cm = commitment(&ours, 99, &[3; 32], &[4; 32]);
        let (kem, note) = seal_for(&ours, 99, &cm, TESTNET_NETWORK_ID.as_bytes(), note::VERSION);
        let junk_kem = [1u8, 2, 3];
        let junk_note = [9u8, 9, 9];
        let found = ours.scan_outputs(&[
            ScanOutput {
                kem_ciphertext: &junk_kem,
                note_wire: &junk_note,
                commitment: &cm,
            },
            ScanOutput {
                kem_ciphertext: &kem,
                note_wire: &note,
                commitment: &cm,
            },
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, 1);
        assert_eq!(found[0].1.value(), 99);
        assert!(ours.scan_output(&junk_kem, &junk_note, &cm).is_none());
    }
}
