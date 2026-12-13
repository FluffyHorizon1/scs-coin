use scs_crypto::hash::blake2b_256;
use scs_emission::{Atomic, Schedule};

use super::{
    leaf, txid, witness_id, CoinbaseOutput, CoinbaseTx, Extra, Reader, TxError, TxType,
    EXTRA_VALUE_CAP, VERSION,
};
use crate::supply::{SupplyError, SupplyLedger};

/// Bytes `seed, seed + 1, …`, so that a field read from the wrong place, or
/// backwards, does not match.
fn counting<const N: usize>(seed: u8) -> [u8; N] {
    core::array::from_fn(|index| seed.wrapping_add(index as u8))
}

/// `0xa0, 0xa1, …, 0xbe`, then `0x0f`: a scalar below the group order `l`,
/// which is a little over `2^252`.
fn blinding() -> [u8; 32] {
    let mut bytes = counting(0xa0);
    bytes[31] = 0x0f;
    bytes
}

/// The group order `l`, little-endian.
const ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Offset of the blinding in every coinbase.
const BLINDING_AT: usize = EXTRA_AT - 32;

fn output(amount: u128) -> CoinbaseOutput {
    CoinbaseOutput {
        one_time_key: counting(0x10),
        commitment: counting(0x40),
        view_tag: 0x7f,
        enc_amount: counting(0x80),
        public_amount: Atomic::new(amount),
        blinding: blinding(),
    }
}

fn key_only() -> Extra {
    Extra {
        tx_public_key: Some(counting(0xc0)),
        ..Extra::default()
    }
}

fn every_coinbase_field() -> Extra {
    Extra {
        tx_public_key: Some(counting(0xc0)),
        additional_public_keys: vec![counting(0xe0), counting(0x01)],
        encrypted_payment_id: Some(counting(0x21)),
        burn_tag: None,
    }
}

/// A coinbase with only the fields it must have.
fn minimal() -> CoinbaseTx {
    CoinbaseTx::new(7, output(1), key_only()).expect("coinbase")
}

/// A coinbase with every field a coinbase can have.
fn full() -> CoinbaseTx {
    CoinbaseTx::new(
        0x0807_0605_0403_0201,
        output(0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201),
        every_coinbase_field(),
    )
    .expect("coinbase")
}

/// Offset of the extra count in every coinbase.
const EXTRA_AT: usize = 166;

/// A coinbase's bytes up to its extra fields, then `extras` as given.
fn with_raw_extras(count: u32, extras: &[u8]) -> Vec<u8> {
    let mut bytes = minimal().encode();
    bytes.truncate(EXTRA_AT);
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.extend_from_slice(extras);
    bytes
}

/// A coinbase with these extra fields, each written with its true length.
fn with_extras(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut raw = Vec::new();
    for (tag, value) in fields {
        raw.push(*tag);
        raw.extend_from_slice(&u16::try_from(value.len()).expect("short").to_le_bytes());
        raw.extend_from_slice(value);
    }
    with_raw_extras(u32::try_from(fields.len()).expect("few"), &raw)
}

/// The value of tag 0x02 with `count` keys.
fn additional_keys(count: u8) -> Vec<u8> {
    let mut value = vec![count];
    value.extend(std::iter::repeat_n(0x5a, 32 * usize::from(count)));
    value
}

fn changed(at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut out = minimal().encode();
    out[at..at + bytes.len()].copy_from_slice(bytes);
    out
}

#[test]
fn the_encoding_is_the_layout_in_the_spec() {
    let tx = full();
    let mut expected = Vec::new();
    expected.extend_from_slice(&[1, 0]); // version 1, little-endian
    expected.push(1); // coinbase
    expected.extend_from_slice(&[0; 16]); // fee
    expected.extend_from_slice(&[1, 0, 0, 0]); // one input
    expected.push(3); // the coinbase input
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // height
    expected.extend_from_slice(&[1, 0, 0, 0]); // one output
    expected.push(2); // the coinbase stealth output
    expected.extend_from_slice(&counting::<32>(0x10)); // one-time key
    expected.extend_from_slice(&counting::<32>(0x40)); // commitment
    expected.push(0x7f); // view tag
    expected.extend_from_slice(&counting::<16>(0x80)); // encrypted amount
    expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]); // public amount
    expected.extend_from_slice(&blinding());
    assert_eq!(expected.len(), EXTRA_AT);
    expected.extend_from_slice(&[3, 0, 0, 0]); // three extra fields
    expected.extend_from_slice(&[0x01, 32, 0]);
    expected.extend_from_slice(&counting::<32>(0xc0));
    expected.extend_from_slice(&[0x02, 65, 0, 2]);
    expected.extend_from_slice(&counting::<32>(0xe0));
    expected.extend_from_slice(&counting::<32>(0x01));
    expected.extend_from_slice(&[0x10, 8, 0]);
    expected.extend_from_slice(&counting::<8>(0x21));
    assert_eq!(tx.encode(), expected);
    assert_eq!(CoinbaseTx::decode(&expected), Ok(tx));
}

#[test]
fn decoding_and_encoding_give_back_the_same() {
    for tx in [minimal(), full()] {
        let bytes = tx.encode();
        let decoded = CoinbaseTx::decode(&bytes).expect("decode");
        assert_eq!(decoded, tx);
        assert_eq!(decoded.encode(), bytes);
        assert_eq!(decoded.height(), tx.height());
        assert_eq!(decoded.output(), tx.output());
        assert_eq!(decoded.extra(), tx.extra());
    }
    assert_eq!(minimal().encode().len(), EXTRA_AT + 4 + 3 + 32);
}

#[test]
fn every_shorter_prefix_is_truncated() {
    for tx in [minimal(), full()] {
        let bytes = tx.encode();
        for len in 0..bytes.len() {
            assert_eq!(
                CoinbaseTx::decode(&bytes[..len]),
                Err(TxError::Truncated),
                "{len} bytes"
            );
        }
    }
}

#[test]
fn bytes_after_the_transaction_are_refused() {
    for tx in [minimal(), full()] {
        for left in 1..=3usize {
            let mut bytes = tx.encode();
            bytes.extend(std::iter::repeat_n(0, left));
            assert_eq!(
                CoinbaseTx::decode(&bytes),
                Err(TxError::TrailingBytes { left })
            );
        }
    }
}

#[test]
fn a_changed_byte_is_refused_or_reads_as_a_different_coinbase() {
    // If two byte strings decoded to the same coinbase, one of them would
    // not come back from encoding. So every accepted change must encode back
    // to itself.
    for tx in [minimal(), full()] {
        let bytes = tx.encode();
        let mut accepted = 0;
        for at in 0..bytes.len() {
            for value in 0..=u8::MAX {
                if value == bytes[at] {
                    continue;
                }
                let mut changed = bytes.clone();
                changed[at] = value;
                if let Ok(decoded) = CoinbaseTx::decode(&changed) {
                    assert_eq!(decoded.encode(), changed, "byte {at} set to {value}");
                    assert_ne!(decoded, tx);
                    accepted += 1;
                }
            }
        }
        // The height, the output's bytes and amount, and the extra values
        // may be anything: 8 + 32 + 32 + 1 + 16 + 16 bytes in every
        // coinbase, and 31 of the blinding's, 255 changes each, plus the
        // extra values. The blinding's last byte, `0x0f`, keeps the scalar
        // below the group order only while it stays below `0x10`: 15
        // changes.
        let free_bytes = 136 + tx.extra().value_len()
            - usize::from(!tx.extra().additional_public_keys.is_empty());
        assert_eq!(accepted, free_bytes * 255 + 15);
    }
}

#[test]
fn a_byte_added_or_taken_out_is_refused() {
    // The fields before the extras take 166 bytes whatever they hold. The
    // extras of a coinbase take 39 bytes, 50, 43 + 32k or 54 + 32k, for k
    // additional keys. So no coinbase is one byte longer or shorter than
    // these two, and every byte added or taken out has to be refused,
    // however the fields after it then read.
    for tx in [minimal(), full()] {
        let bytes = tx.encode();
        for at in 0..=bytes.len() {
            for value in 0..=u8::MAX {
                let mut longer = bytes.clone();
                longer.insert(at, value);
                assert!(
                    CoinbaseTx::decode(&longer).is_err(),
                    "{value:#04x} added at {at}"
                );
            }
            if at < bytes.len() {
                let mut shorter = bytes.clone();
                shorter.remove(at);
                assert!(CoinbaseTx::decode(&shorter).is_err(), "byte {at} taken out");
            }
        }
    }
}

#[test]
fn random_bytes_are_refused_without_a_panic() {
    // SplitMix64, so the run is the same every time.
    let mut state = 0x5c5c_0151_u64;
    let mut next = move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let valid = full().encode();
    let mut accepted = 0;
    for round in 0..30_000 {
        let bytes: Vec<u8> = match round % 3 {
            // Anything at all.
            0 => (0..next() % 300).map(|_| next() as u8).collect(),
            // The right version and type, then anything.
            1 => {
                let mut bytes = vec![1, 0, 1];
                bytes.extend((0..next() % 300).map(|_| next() as u8));
                bytes
            }
            // A valid coinbase with a few bytes changed, perhaps cut short.
            _ => {
                let mut bytes = valid.clone();
                for _ in 0..=next() % 4 {
                    let at = (next() % bytes.len() as u64) as usize;
                    bytes[at] = next() as u8;
                }
                if next() % 4 == 0 {
                    bytes.truncate((next() % (bytes.len() as u64 + 1)) as usize);
                }
                bytes
            }
        };
        if let Ok(tx) = CoinbaseTx::decode(&bytes) {
            assert_eq!(tx.encode(), bytes);
            accepted += 1;
        }
    }
    // Changes to the free bytes of a valid coinbase are accepted.
    assert!(accepted > 1_000, "{accepted}");
}

#[test]
fn a_version_other_than_one_is_refused() {
    assert_eq!(VERSION, 1);
    for (bytes, version) in [
        ([0, 0], 0),
        ([2, 0], 2),
        ([0, 1], 256),
        ([0xff, 0xff], u16::MAX),
    ] {
        assert_eq!(
            CoinbaseTx::decode(&changed(0, &bytes)),
            Err(TxError::UnsupportedVersion(version))
        );
    }
}

#[test]
fn only_the_coinbase_type_is_decoded() {
    assert_eq!(
        CoinbaseTx::decode(&changed(2, &[0])),
        Err(TxError::Unsupported(TxType::Standard))
    );
    assert_eq!(
        CoinbaseTx::decode(&changed(2, &[2])),
        Err(TxError::Unsupported(TxType::Burn))
    );
    for byte in [3, 4, 0x80, u8::MAX] {
        assert_eq!(
            CoinbaseTx::decode(&changed(2, &[byte])),
            Err(TxError::UnknownTxType(byte))
        );
    }
    for tx_type in [TxType::Standard, TxType::Coinbase, TxType::Burn] {
        assert_eq!(TxType::from_byte(tx_type.to_byte()), Some(tx_type));
    }
    assert_eq!(TxType::Coinbase.to_byte(), 1);
    assert_eq!(TxType::from_byte(3), None);
}

#[test]
fn a_coinbase_fee_is_refused() {
    assert_eq!(
        CoinbaseTx::decode(&changed(3, &[1])),
        Err(TxError::CoinbaseFee(1))
    );
    assert_eq!(
        CoinbaseTx::decode(&changed(18, &[0x80])),
        Err(TxError::CoinbaseFee(1 << 127))
    );
}

#[test]
fn a_coinbase_has_one_coinbase_input_and_one_coinbase_output() {
    for count in [0u32, 2, u32::MAX] {
        assert_eq!(
            CoinbaseTx::decode(&changed(19, &count.to_le_bytes())),
            Err(TxError::CoinbaseInputCount(count))
        );
        assert_eq!(
            CoinbaseTx::decode(&changed(32, &count.to_le_bytes())),
            Err(TxError::CoinbaseOutputCount(count))
        );
    }
    // Type 1 is a ring input, 2 an FCMP++ input, 4 a swap spend.
    for input_type in [0, 1, 2, 4, u8::MAX] {
        assert_eq!(
            CoinbaseTx::decode(&changed(23, &[input_type])),
            Err(TxError::CoinbaseInputType(input_type))
        );
    }
    // Type 1 is a standard output, 3 a burn, 4 a swap lock.
    for output_type in [0, 1, 3, 4, u8::MAX] {
        assert_eq!(
            CoinbaseTx::decode(&changed(36, &[output_type])),
            Err(TxError::CoinbaseOutputType(output_type))
        );
    }
}

#[test]
fn the_blinding_is_a_canonical_scalar() {
    // `l - 1` is the largest canonical scalar.
    let mut largest = ORDER;
    largest[0] -= 1;
    let tx = CoinbaseTx::decode(&changed(BLINDING_AT, &largest)).expect("below the order");
    assert_eq!(tx.output().blinding, largest);
    assert!(CoinbaseTx::decode(&changed(BLINDING_AT, &[0; 32])).is_ok());
    // `l`, `l + 1`, the top bit and all ones stand for smaller scalars.
    let mut above = ORDER;
    above[0] += 1;
    let mut top_bit = [0; 32];
    top_bit[31] = 0x80;
    for blinding in [ORDER, above, top_bit, [0xff; 32]] {
        let bytes = changed(BLINDING_AT, &blinding);
        assert_eq!(
            CoinbaseTx::decode(&bytes),
            Err(TxError::NonCanonicalBlinding)
        );
        // After the output type, and before the extra fields.
        let mut wrong_type = bytes.clone();
        wrong_type[36] = 1;
        assert_eq!(
            CoinbaseTx::decode(&wrong_type),
            Err(TxError::CoinbaseOutputType(1))
        );
        assert_eq!(
            CoinbaseTx::decode(&bytes[..EXTRA_AT]),
            Err(TxError::NonCanonicalBlinding)
        );
        // The same when a coinbase is built from its fields, before `extra`.
        let mut fields = output(1);
        fields.blinding = blinding;
        assert_eq!(
            CoinbaseTx::new(7, fields, key_only()),
            Err(TxError::NonCanonicalBlinding)
        );
        assert_eq!(
            CoinbaseTx::new(7, fields, Extra::default()),
            Err(TxError::NonCanonicalBlinding)
        );
    }
}

#[test]
fn extra_tags_are_the_four_of_version_one() {
    for tag in [0x00, 0x03, 0x0f, 0x11, 0x1f, 0x21, 0x2f, 0x31, 0xff] {
        assert_eq!(
            CoinbaseTx::decode(&with_extras(&[(tag, vec![0; 32])])),
            Err(TxError::UnknownExtraTag(tag))
        );
    }
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[(0x01, vec![0; 32]), (0x20, vec![0; 32])])),
        Err(TxError::SwapHintInVersion1)
    );
}

#[test]
fn extra_tags_are_unique_and_ascending() {
    let key = (0x01, vec![0; 32]);
    let id = (0x10, vec![0; 8]);
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[id.clone(), key.clone()])),
        Err(TxError::ExtraTagOrder {
            previous: 0x10,
            tag: 0x01,
        })
    );
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[key.clone(), key.clone()])),
        Err(TxError::ExtraTagOrder {
            previous: 0x01,
            tag: 0x01,
        })
    );
    assert!(CoinbaseTx::decode(&with_extras(&[key, id])).is_ok());
}

#[test]
fn each_extra_value_has_its_tags_length() {
    let cases: [(u8, Vec<u8>); 10] = [
        (0x01, vec![0; 31]),
        (0x01, vec![0; 33]),
        (0x01, vec![]),
        (0x10, vec![0; 7]),
        (0x10, vec![0; 9]),
        (0x30, vec![0; 31]),
        // Tag 0x02: a count byte and then 32 bytes for each of at least one
        // key. A count of zero and no keys would read as no tag at all.
        (0x02, vec![0]),
        (0x02, vec![1]),
        (0x02, vec![1; 32]),
        (0x02, vec![1; 34]),
    ];
    for (tag, value) in cases {
        let len = u16::try_from(value.len()).expect("short");
        let mut fields = Vec::new();
        if tag != 0x01 {
            fields.push((0x01, vec![0; 32]));
        }
        fields.push((tag, value));
        assert_eq!(
            CoinbaseTx::decode(&with_extras(&fields)),
            Err(TxError::ExtraLength { tag, len }),
            "tag {tag:#04x}, {len} bytes"
        );
    }
    // The length is checked against the tag before the value is read, so a
    // wrong length is reported as one even when the bytes run out or the
    // length is over the cap.
    let mut raw = vec![0x01, 33, 0];
    raw.extend_from_slice(&[0; 32]);
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(1, &raw)),
        Err(TxError::ExtraLength { tag: 0x01, len: 33 })
    );
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(1, &[0x01, 0xff, 0xff])),
        Err(TxError::ExtraLength {
            tag: 0x01,
            len: 0xffff,
        })
    );
}

#[test]
fn the_key_count_agrees_with_the_value() {
    // The count byte of tag 0x02 has to agree with the keys the length
    // holds: no zero count, and no count of more or fewer keys than there
    // are.
    let mut keys = additional_keys(2);
    for count in [0, 1, 3, u8::MAX] {
        keys[0] = count;
        assert_eq!(
            CoinbaseTx::decode(&with_extras(&[(0x01, vec![0; 32]), (0x02, keys.clone())])),
            Err(TxError::ExtraKeyCount { count, keys: 2 })
        );
    }
    // The count is read after the length, the cap and the value, so those
    // faults come first.
    keys[0] = 3;
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[
            (0x01, vec![0; 32]),
            (0x02, keys[..64].to_vec()),
        ])),
        Err(TxError::ExtraLength { tag: 0x02, len: 64 })
    );
    let mut raw = vec![0x01, 32, 0];
    raw.extend_from_slice(&[0; 32]);
    raw.extend_from_slice(&[0x02, 65, 0]);
    raw.extend_from_slice(&keys[..40]);
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(2, &raw)),
        Err(TxError::Truncated)
    );
}

#[test]
fn the_extra_codec_reads_back_every_tag_it_writes() {
    // A coinbase cannot carry the burn tag, but the extra fields are read
    // and written the same way for every type, so check all four here.
    let extra = Extra {
        burn_tag: Some(counting(0x61)),
        ..every_coinbase_field()
    };
    let mut bytes = Vec::new();
    extra.encode_into(&mut bytes);
    assert_eq!(bytes.len(), extra.encoded_len());
    let mut reader = Reader::new(&bytes);
    assert_eq!(Extra::decode(&mut reader), Ok(extra));
    assert_eq!(reader.finish(), Ok(()));
    // Four fields, and the burn tag is the last of them.
    assert_eq!(bytes[..4], 4u32.to_le_bytes());
    let burn = &bytes[bytes.len() - 35..];
    assert_eq!(burn[..3], [0x30, 32, 0]);
    assert_eq!(burn[3..], counting::<32>(0x61));
}

#[test]
fn extra_values_stay_under_the_cap() {
    assert_eq!(EXTRA_VALUE_CAP, 1024);
    let key = (0x01, vec![0; 32]);
    // The largest a coinbase can carry: 32 + 961 + 8 bytes.
    let largest = with_extras(&[key.clone(), (0x02, additional_keys(30)), (0x10, vec![0; 8])]);
    let tx = CoinbaseTx::decode(&largest).expect("under the cap");
    assert_eq!(tx.extra().value_len(), 1_001);
    assert_eq!(tx.encode(), largest);
    // One key more is 32 + 993 bytes.
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[key.clone(), (0x02, additional_keys(31))])),
        Err(TxError::ExtraTooLarge {
            len: 1_025,
            cap: 1_024,
        })
    );
    // The cap is checked from the length, before the value is read.
    let mut raw = vec![0x01, 32, 0];
    raw.extend_from_slice(&[0; 32]);
    raw.extend_from_slice(&[0x02, 0xe1, 0xff]);
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(2, &raw)),
        Err(TxError::ExtraTooLarge {
            len: 32 + 0xffe1,
            cap: 1_024,
        })
    );
}

#[test]
fn a_coinbase_carries_a_transaction_key_and_no_burn_tag() {
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[])),
        Err(TxError::MissingTxPublicKey)
    );
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[
            (0x02, additional_keys(1)),
            (0x10, vec![0; 8])
        ])),
        Err(TxError::MissingTxPublicKey)
    );
    assert_eq!(
        CoinbaseTx::decode(&with_extras(&[(0x01, vec![0; 32]), (0x30, vec![0; 32])])),
        Err(TxError::BurnTagNotAllowed)
    );
    // The same rules when a coinbase is built from its fields.
    assert_eq!(
        CoinbaseTx::new(1, output(1), Extra::default()),
        Err(TxError::MissingTxPublicKey)
    );
    let burn = Extra {
        burn_tag: Some([0; 32]),
        ..key_only()
    };
    assert_eq!(
        CoinbaseTx::new(1, output(1), burn),
        Err(TxError::BurnTagNotAllowed)
    );
    let too_many = Extra {
        additional_public_keys: vec![[0; 32]; 31],
        ..key_only()
    };
    assert_eq!(
        CoinbaseTx::new(1, output(1), too_many),
        Err(TxError::ExtraTooLarge {
            len: 1_025,
            cap: 1_024,
        })
    );
    // Far more keys than a count byte holds are over the cap too.
    let far_too_many = Extra {
        additional_public_keys: vec![[0; 32]; 300],
        ..key_only()
    };
    assert_eq!(
        CoinbaseTx::new(1, output(1), far_too_many),
        Err(TxError::ExtraTooLarge {
            len: 32 + 1 + 32 * 300,
            cap: 1_024,
        })
    );
}

#[test]
fn a_large_count_runs_out_of_bytes() {
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(u32::MAX, &[])),
        Err(TxError::Truncated)
    );
    let mut raw = vec![0x01, 32, 0];
    raw.extend_from_slice(&[0; 32]);
    assert_eq!(
        CoinbaseTx::decode(&with_raw_extras(u32::MAX, &raw)),
        Err(TxError::Truncated)
    );
}

#[test]
fn the_ids_hash_what_section_11_says() {
    let tx = full();
    let mut preimage = b"scs-coin/txid/v1\x00".to_vec();
    preimage.extend_from_slice(&tx.encode());
    assert_eq!(tx.txid(), blake2b_256(&preimage));
    assert_eq!(txid(&tx.encode()), tx.txid());

    // The empty witness. The value is from Python's hashlib.
    let empty = "bbba53539bb21c17c8cb48eddc89c15f22c7c0fa5bf25914c23147af7472cbb6";
    let hex: String = tx
        .witness_id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(hex, empty);
    assert_eq!(witness_id(&[]), tx.witness_id());
    assert_ne!(witness_id(&[0]), tx.witness_id());

    let mut preimage = b"scs-coin/leaf/v1\x00".to_vec();
    preimage.extend_from_slice(&tx.txid());
    preimage.extend_from_slice(&tx.witness_id());
    assert_eq!(tx.leaf(), blake2b_256(&preimage));
    assert_eq!(leaf(&tx.txid(), &tx.witness_id()), tx.leaf());
    // The leaf binds the order of the two ids.
    assert_ne!(leaf(&tx.witness_id(), &tx.txid()), tx.leaf());
}

#[test]
fn every_field_is_under_the_txid() {
    let base = full();
    let mut output = *base.output();
    let mut others = vec![
        CoinbaseTx::new(base.height() + 1, output, base.extra().clone()),
        CoinbaseTx::new(base.height(), output, key_only()),
    ];
    output.view_tag ^= 1;
    others.push(CoinbaseTx::new(base.height(), output, base.extra().clone()));
    output = *base.output();
    output.public_amount = Atomic::new(output.public_amount.get() + 1);
    others.push(CoinbaseTx::new(base.height(), output, base.extra().clone()));
    output = *base.output();
    output.blinding[0] ^= 1;
    others.push(CoinbaseTx::new(base.height(), output, base.extra().clone()));
    for other in others {
        let other = other.expect("coinbase");
        assert_ne!(other.txid(), base.txid());
        assert_ne!(other.leaf(), base.leaf());
    }
}

#[test]
fn a_coinbase_hands_its_height_and_amount_to_the_supply_ledger() {
    let schedule = Schedule::proposed();
    let mut ledger = SupplyLedger::new();
    let premine = schedule
        .expected_coinbase(0, Atomic::ZERO)
        .expect("pre-mine");
    let genesis = CoinbaseTx::new(0, output(premine.get()), key_only()).expect("genesis");
    let decoded = CoinbaseTx::decode(&genesis.encode()).expect("decode");
    ledger
        .apply(
            decoded
                .block_supply(0, Atomic::ZERO, Atomic::ZERO)
                .expect("height 0"),
        )
        .expect("genesis supply");

    // Block 1 pays the subsidy and the block's fees.
    let fees = Atomic::new(5);
    let amount = schedule.expected_coinbase(1, fees).expect("block 1");
    let one = CoinbaseTx::new(1, output(amount.get()), key_only()).expect("coinbase");
    let supply = one.block_supply(1, fees, Atomic::new(3)).expect("height 1");
    assert_eq!(supply.height, 1);
    assert_eq!(supply.coinbase, amount);
    assert_eq!(supply.fees, fees);
    assert_eq!(supply.burned, Atomic::new(3));

    // The coinbase input carries the block's height. Another height is
    // refused before any ledger sees it, whichever block it would fit.
    let two = CoinbaseTx::new(2, output(amount.get()), key_only()).expect("coinbase");
    assert_eq!(
        two.block_supply(1, fees, Atomic::ZERO),
        Err(TxError::CoinbaseHeight {
            expected: 1,
            actual: 2,
        })
    );
    assert_eq!(
        one.block_supply(2, fees, Atomic::ZERO),
        Err(TxError::CoinbaseHeight {
            expected: 2,
            actual: 1,
        })
    );

    // One atomic unit over is refused, and so is block 2 before block 1.
    // Neither changes the ledger.
    let before = ledger.clone();
    let over = CoinbaseTx::new(1, output(amount.get() + 1), key_only()).expect("coinbase");
    let over = over.block_supply(1, fees, Atomic::ZERO).expect("height 1");
    assert!(matches!(ledger.apply(over), Err(SupplyError::Emission(_))));
    let early = two.block_supply(2, fees, Atomic::ZERO).expect("height 2");
    assert_eq!(
        ledger.apply(early),
        Err(SupplyError::HeightOutOfOrder {
            expected: 1,
            actual: 2,
        })
    );
    assert_eq!(ledger, before);
    ledger.apply(supply).expect("block 1 supply");
    assert_eq!(ledger.tip_height(), Some(1));
}

#[test]
fn errors_have_messages() {
    use std::error::Error as _;
    let errors = [
        TxError::Truncated,
        TxError::TrailingBytes { left: 1 },
        TxError::UnsupportedVersion(2),
        TxError::UnknownTxType(3),
        TxError::Unsupported(TxType::Standard),
        TxError::Unsupported(TxType::Burn),
        TxError::Unsupported(TxType::Coinbase),
        TxError::CoinbaseFee(1),
        TxError::CoinbaseInputCount(2),
        TxError::CoinbaseInputType(1),
        TxError::CoinbaseOutputCount(2),
        TxError::CoinbaseOutputType(1),
        TxError::NonCanonicalBlinding,
        TxError::UnknownExtraTag(3),
        TxError::SwapHintInVersion1,
        TxError::ExtraTagOrder {
            previous: 0x10,
            tag: 0x01,
        },
        TxError::ExtraLength { tag: 1, len: 31 },
        TxError::ExtraKeyCount { count: 3, keys: 2 },
        TxError::ExtraTooLarge {
            len: 1_025,
            cap: 1_024,
        },
        TxError::MissingTxPublicKey,
        TxError::BurnTagNotAllowed,
        TxError::CoinbaseHeight {
            expected: 1,
            actual: 2,
        },
    ];
    let mut messages: Vec<String> = errors.iter().map(ToString::to_string).collect();
    for (error, message) in errors.iter().zip(&messages) {
        assert!(error.source().is_none());
        assert!(!message.is_empty());
        assert!(
            message.starts_with(|first: char| !first.is_uppercase()),
            "{message}"
        );
    }
    assert_eq!(messages[4], "standard transactions cannot be checked yet");
    assert_eq!(messages[5], "burn transactions cannot be checked yet");
    assert_eq!(
        messages[12],
        "the coinbase blinding is not below the group order"
    );
    assert_eq!(messages[13], "extra tag 0x03 does not exist in version 1");
    assert_eq!(
        messages[17],
        "extra tag 0x02 counts 3 keys, but its value holds 2"
    );
    assert_eq!(
        messages[21],
        "the coinbase input carries height 2, not the block's height 1"
    );
    messages.sort();
    messages.dedup();
    assert_eq!(messages.len(), errors.len());
}
