//! 16-byte encrypted amount field.
//!
//! The wire rule is in the transaction spec: a little-endian `u128` XORed
//! with a 16-byte mask. Monero's post-Bulletproofs `ecdhInfo.amount` is the
//! same shape at 8 bytes. The real mask is a domain-separated hash of the
//! shared secret (`scs-coin/amount/v1`). This module does not compute that
//! hash, does not run ECDH, and does not derive a mask. The caller passes
//! the mask. Tests use a fixed placeholder.

use crate::Amount;

/// Byte length of `enc_amount` on the wire.
pub const ENCRYPTED_AMOUNT_LEN: usize = 16;

/// Little-endian `amount` XORed with `mask`.
///
/// `mask` is not checked. A real derivation belongs to the transaction spec
/// and is not implemented here.
#[must_use]
pub fn encode_encrypted_amount(
    amount: Amount,
    mask: &[u8; ENCRYPTED_AMOUNT_LEN],
) -> [u8; ENCRYPTED_AMOUNT_LEN] {
    let mut bytes = amount.atomic().to_le_bytes();
    for (byte, mask_byte) in bytes.iter_mut().zip(mask) {
        *byte ^= *mask_byte;
    }
    bytes
}

/// Inverse of [`encode_encrypted_amount`].
///
/// XOR is its own inverse, so the same mask recovers the little-endian amount.
#[must_use]
pub fn decode_encrypted_amount(
    encoded: &[u8; ENCRYPTED_AMOUNT_LEN],
    mask: &[u8; ENCRYPTED_AMOUNT_LEN],
) -> Amount {
    let mut bytes = *encoded;
    for (byte, mask_byte) in bytes.iter_mut().zip(mask) {
        *byte ^= *mask_byte;
    }
    Amount::from_atomic(u128::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use crate::amount::{Amount, ATOMIC_PER_COIN};
    use crate::encrypted_amount::{decode_encrypted_amount, encode_encrypted_amount};

    /// 16 ASCII bytes. A fixture, not a key and not a hash.
    const PLACEHOLDER_MASK: [u8; 16] = *b"NOT-A-ECDH-MASK!";

    const COINS_18_000_000: u128 = 18_000_000 * ATOMIC_PER_COIN;

    const BOUNDARIES: &[u128] = &[
        0,
        1,
        u64::MAX as u128,
        1 << 64,
        (1 << 64) + 1,
        u128::MAX,
        COINS_18_000_000,
    ];

    #[test]
    fn encrypted_amount_round_trips_at_limb_boundaries() {
        assert_eq!(PLACEHOLDER_MASK.len(), 16);
        assert!(PLACEHOLDER_MASK.iter().any(|byte| *byte != 0));

        for &atomic in BOUNDARIES {
            let amount = Amount::from_atomic(atomic);
            let clear = atomic.to_le_bytes();
            let mut expected = clear;
            for (byte, mask_byte) in expected.iter_mut().zip(PLACEHOLDER_MASK) {
                *byte ^= mask_byte;
            }

            let encoded = encode_encrypted_amount(amount, &PLACEHOLDER_MASK);
            assert_eq!(encoded.len(), 16);
            assert_eq!(encoded, expected, "masked little-endian {atomic}");
            assert_eq!(
                decode_encrypted_amount(&encoded, &PLACEHOLDER_MASK),
                amount,
                "round-trip {atomic}"
            );
        }

        let two_64 = (1u128 << 64).to_le_bytes();
        assert_eq!(two_64[8], 1);
        assert!(two_64[..8].iter().all(|byte| *byte == 0));
        assert!(two_64[9..].iter().all(|byte| *byte == 0));

        let max_low = (u64::MAX as u128).to_le_bytes();
        assert!(max_low[..8].iter().all(|byte| *byte == 0xff));
        assert!(max_low[8..].iter().all(|byte| *byte == 0));

        let coins = Amount::from_coins(18_000_000).expect("18_000_000 coins");
        assert_eq!(coins.atomic().to_le_bytes(), COINS_18_000_000.to_le_bytes());

        let wrong = [0u8; 16];
        let encoded = encode_encrypted_amount(Amount::from_atomic(1), &PLACEHOLDER_MASK);
        assert_ne!(
            decode_encrypted_amount(&encoded, &wrong),
            Amount::from_atomic(1)
        );
    }
}
