//! Encrypted note decoding and wallet trial decryption on arbitrary bytes.
//!
//! Untrusted input: every output on chain is trial-decrypted by every
//! wallet. Two modes, picked by the first byte:
//! - raw: arbitrary KEM ciphertext, note wire bytes, commitment and AAD go to
//!   `NoteCiphertext::from_bytes`, `note::open`, `note::trial_open`,
//!   `WalletKeys::scan_output` and `scan_outputs`. None may panic.
//! - tamper: a genuine note for the fixed test wallet is XORed with the input.
//!   The wallet must find it exactly when nothing changed: any flipped bit in
//!   the KEM ciphertext, the note, or the commitment must make the scan skip it.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use scs_crypto::pq::circuit_hash::{note_commitment, owner_key};
use scs_crypto::pq::ml_kem;
use scs_crypto::pq::note::{self, NoteCiphertext, NoteOpening};
use scs_crypto::pq::spend::decode_canonical;
use scs_emission::network::TESTNET_NETWORK_ID;
use scs_wallet::{MasterSeed, ScanOutput, WalletKeys};
use zeroize::Zeroizing;

const VALUE: u128 = 99;

struct Fixed {
    wallet: WalletKeys,
    /// kem ciphertext || note wire bytes || commitment
    genuine: Vec<u8>,
    shared: ml_kem::SharedSecret,
}

fn fixed() -> &'static Fixed {
    static FIXED: OnceLock<Fixed> = OnceLock::new();
    FIXED.get_or_init(|| {
        let wallet = WalletKeys::new(MasterSeed::from_bytes(Zeroizing::new([7u8; 32])));
        let pk = owner_key(wallet.spend_material().sk());
        let rho = [3u8; 32];
        let rcm = [4u8; 32];
        let cm = note_commitment(
            &pk,
            VALUE,
            &decode_canonical(&rho).expect("rho"),
            &decode_canonical(&rcm).expect("rcm"),
        )
        .expect("commitment");
        let ek = wallet.receive_key(0).encapsulation_key().clone();
        let (kem, shared) = ek.encapsulate();
        let aad = note::note_aad(&kem, &cm, TESTNET_NETWORK_ID.as_bytes(), note::VERSION)
            .expect("network id");
        let opening = NoteOpening::new(VALUE, &rho, &rcm);
        let ct =
            note::seal_with_nonce(&shared, &opening, &aad, &[9u8; note::NONCE_LEN]).expect("seal");
        let mut genuine = Vec::new();
        genuine.extend_from_slice(kem.as_bytes());
        genuine.extend_from_slice(ct.as_bytes());
        genuine.extend_from_slice(&cm);
        assert!(wallet
            .scan_output(kem.as_bytes(), ct.as_bytes(), &cm)
            .is_some());
        Fixed {
            wallet,
            genuine,
            shared,
        }
    })
}

const KEM: usize = ml_kem::CIPHERTEXT_LEN;
const WIRE: usize = note::WIRE_LEN;

fn split(g: &[u8]) -> (&[u8], &[u8], [u8; 32]) {
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&g[KEM + WIRE..KEM + WIRE + 32]);
    (&g[..KEM], &g[KEM..KEM + WIRE], cm)
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let f = fixed();
    if mode & 1 == 0 {
        // Tamper mode.
        let mut bytes = f.genuine.clone();
        let mut changed = false;
        for (b, m) in bytes.iter_mut().zip(rest) {
            *b ^= m;
            changed |= *m != 0;
        }
        let (kem, wire, cm) = split(&bytes);
        let got = f.wallet.scan_output(kem, wire, &cm);
        if changed {
            assert!(
                got.is_none(),
                "a tampered note was accepted by the wallet scan"
            );
        } else {
            let opening = got.expect("the genuine note opens");
            assert_eq!(opening.value(), VALUE);
        }
        let many = f.wallet.scan_outputs(&[ScanOutput {
            kem_ciphertext: kem,
            note_wire: wire,
            commitment: &cm,
        }]);
        assert_eq!(many.len(), usize::from(!changed));
        return;
    }

    // Raw mode: [kem_len lo][kem_len hi][wire_len][rest...]
    if rest.len() < 3 {
        return;
    }
    let kem_len = usize::from(u16::from_le_bytes([rest[0], rest[1]])) % (KEM + 8);
    let wire_len = usize::from(rest[2]) % (WIRE + 8);
    let body = &rest[3..];
    let mut buf = body.to_vec();
    if buf.len() < kem_len + wire_len + 32 {
        buf.resize(kem_len + wire_len + 32, 0);
    }
    let kem = &buf[..kem_len];
    let wire = &buf[kem_len..kem_len + wire_len];
    let mut cm = [0u8; 32];
    cm.copy_from_slice(&buf[kem_len + wire_len..kem_len + wire_len + 32]);
    let aad = &buf[kem_len + wire_len + 32..];

    let ct = NoteCiphertext::from_bytes(wire);
    if let Ok(ct) = &ct {
        assert_eq!(wire.len(), WIRE);
        assert_eq!(&ct.as_bytes()[..], wire);
        let _ = note::open(&f.shared, ct, aad);
        if let Ok(k) = ml_kem::Ciphertext::from_bytes(kem) {
            let _ = note::trial_open(&f.wallet.receive_key(0), &k, ct, aad);
        }
    }
    let _ = f.wallet.scan_output(kem, wire, &cm);
    let outputs = [
        ScanOutput {
            kem_ciphertext: kem,
            note_wire: wire,
            commitment: &cm,
        },
        ScanOutput {
            kem_ciphertext: wire,
            note_wire: kem,
            commitment: &cm,
        },
    ];
    let found = f.wallet.scan_outputs(&outputs);
    assert!(found.iter().all(|(i, _)| *i < outputs.len()));
});
