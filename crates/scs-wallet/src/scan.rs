//! Trial decryption of incoming notes.
//!
//! A wallet finds its notes by decapsulating each output's ML-KEM-768
//! ciphertext and opening the note AEAD under that output's commitment,
//! network id and index. A bad output is skipped. ADR 0010 leaves the KDF,
//! the AEAD and the note format unspecified. The bytes this module accepts
//! are the provisional format in [`scs_crypto::pq::note`], pending Finnian's
//! decision. There is no view key: the decapsulation key stays in this
//! wallet.
//!
//! **Testnet only. Not audited.**

use scs_crypto::pq::ml_kem;
use scs_crypto::pq::note::{self, NoteCiphertext, NoteOpening};

use crate::keys::WalletKeys;

impl WalletKeys {
    /// Trial-decrypt one output addressed to the receive key at `index`.
    ///
    /// `cm` is the output's note commitment. `network_id` is the chain id
    /// (`scs-testnet-1` on this testnet). `output_index` is the output's
    /// position in its transaction. `kem_ciphertext` is the 1,088-byte
    /// ML-KEM ciphertext. `note_wire` is the provisional note ciphertext.
    ///
    /// The associated data is [`note::output_aad`]: the encapsulation, `cm`,
    /// the network id, the output index and the wire version. A ciphertext
    /// sealed for a different output does not open here.
    ///
    /// `None` means this scan skips the output. A foreign encapsulation, a
    /// bad tag, a wrong commitment, and a wire or plaintext that is not
    /// version 1 all look the same to the caller. One crafted output must
    /// not abort a scan of the rest of the chain.
    ///
    /// This does not recompute `cm` from the opening. The plaintext is
    /// authenticated against the `cm` bytes, not shown to be an opening of
    /// them. That check needs Poseidon2-KoalaBear, which is not in this
    /// crate. Do not credit a balance from the opening alone.
    #[must_use]
    pub fn scan_output(
        &self,
        index: u32,
        cm: &[u8; 32],
        network_id: &[u8],
        output_index: u32,
        kem_ciphertext: &[u8],
        note_wire: &[u8],
    ) -> Option<NoteOpening> {
        let kem = ml_kem::Ciphertext::from_bytes(kem_ciphertext).ok()?;
        let note = NoteCiphertext::from_bytes(note_wire).ok()?;
        let key = self.receive_key(index);
        let aad = note::output_aad(kem.as_bytes(), cm, network_id, output_index);
        note::trial_open(&key, &kem, &note, &aad).ok()
    }
}

#[cfg(test)]
mod tests {
    use scs_crypto::pq::ml_kem::DecapsulationKey;
    use scs_crypto::pq::note::{self, NoteOpening};
    use zeroize::Zeroizing;

    use scs_emission::network::TESTNET_NETWORK_ID;

    use crate::keys::WalletKeys;
    use crate::seed::MasterSeed;

    const CM: [u8; 32] = [0xAB; 32];

    fn wallet(byte: u8) -> WalletKeys {
        WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([byte; 32])))
    }

    fn seal_for(ek_owner: &WalletKeys, cm: &[u8; 32], index: u32) -> (Vec<u8>, Vec<u8>) {
        let ek = ek_owner.receive_key(0).encapsulation_key().clone();
        let (kem, ss) = ek.encapsulate();
        let opening = NoteOpening::new(99, &[3; 32], &[4; 32]);
        let aad = note::output_aad(kem.as_bytes(), cm, TESTNET_NETWORK_ID.as_bytes(), index);
        let ct = note::seal(&ss, &opening, &aad).expect("seal");
        (kem.as_bytes().to_vec(), ct.as_bytes().to_vec())
    }

    #[test]
    fn scan_opens_our_note_and_skips_a_foreign_one() {
        let ours = wallet(1);
        let (kem, ct) = seal_for(&ours, &CM, 0);
        let got = ours
            .scan_output(0, &CM, TESTNET_NETWORK_ID.as_bytes(), 0, &kem, &ct)
            .expect("ours");
        assert_eq!(got.value(), 99);
        assert_eq!(got.rho(), &[3; 32]);
        assert_eq!(got.rcm(), &[4; 32]);

        let foreign = wallet(2);
        assert!(foreign
            .scan_output(0, &CM, TESTNET_NETWORK_ID.as_bytes(), 0, &kem, &ct)
            .is_none());
        // A different receive index is a different key.
        assert!(ours
            .scan_output(1, &CM, TESTNET_NETWORK_ID.as_bytes(), 0, &kem, &ct)
            .is_none());
    }

    #[test]
    fn scan_skips_a_ciphertext_rebound_to_another_output() {
        let ours = wallet(4);
        let (kem, ct) = seal_for(&ours, &CM, 0);
        let net = TESTNET_NETWORK_ID.as_bytes();
        assert!(ours
            .scan_output(0, &[0xCD; 32], net, 0, &kem, &ct)
            .is_none());
        assert!(ours.scan_output(0, &CM, net, 1, &kem, &ct).is_none());
        assert!(ours
            .scan_output(0, &CM, b"other-net", 0, &kem, &ct)
            .is_none());
    }

    #[test]
    fn scan_skips_a_truncated_or_unknown_payload() {
        let ours = wallet(3);
        let kem = DecapsulationKey::generate();
        let (ct, _) = kem.encapsulation_key().encapsulate();
        let net = TESTNET_NETWORK_ID.as_bytes();
        assert!(ours
            .scan_output(0, &CM, net, 0, ct.as_bytes(), &[1, 2, 3])
            .is_none());
        assert!(ours
            .scan_output(0, &CM, net, 0, &[0; 10], &[0; note::WIRE_LEN])
            .is_none());
        let mut bad_version = [0u8; note::WIRE_LEN];
        bad_version[0] = 2;
        assert!(ours
            .scan_output(0, &CM, net, 0, ct.as_bytes(), &bad_version)
            .is_none());
    }
}
