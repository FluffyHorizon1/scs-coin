//! 16-byte encrypted amount.
//!
//! The mask and the combined blinding are derived here. The XOR itself is
//! not a commitment opening. [`open_amount`] is the public decode path: it
//! derives the mask, derives the blinding, and checks `C = r·G + v·H`.
//! A wallet that skips that check is outside this API.
//!
//! The mask is not Monero's 8-byte `ecdhHash`. It is 16 bytes and is bound
//! to the output index and the one-time key, so two outputs do not share a
//! keystream. The blinding uses BLAKE2b-512 reduced with
//! `Scalar::from_bytes_mod_order_wide`.

use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::EdwardsPoint;
use zeroize::Zeroize;

use crate::balance::commit;
use crate::domains::{AMOUNT_BLINDING, AMOUNT_MASK};
use crate::hash::{blake2b_512, keccak_256};
use crate::output_derivation::hash_to_scalar;
use crate::Amount;

/// Byte length of `enc_amount` on the wire.
pub const ENCRYPTED_AMOUNT_LEN: usize = 16;

/// Why [`open_amount`] rejected an encrypted amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    /// `C` is not `r·G + v·H` for the decrypted `v` and the derived `r`.
    OpeningMismatch,
}

fn output_preimage(
    domain: &[u8],
    derivation: &[u8; 32],
    output_index: u64,
    one_time_key: &[u8; 32],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(domain.len() + 1 + 32 + 10 + 32);
    data.extend_from_slice(domain);
    data.push(0x00);
    data.extend_from_slice(derivation);
    data.extend_from_slice(&output_index.to_le_bytes());
    data.extend_from_slice(one_time_key);
    data
}

/// 16-byte amount mask. Keccak-256, first 16 bytes.
#[must_use]
pub fn amount_mask(derivation: &[u8; 32], output_index: u64, one_time_key: &[u8; 32]) -> [u8; 16] {
    let digest = keccak_256(&output_preimage(
        AMOUNT_MASK,
        derivation,
        output_index,
        one_time_key,
    ));
    let mut mask = [0u8; 16];
    mask.copy_from_slice(&digest[..16]);
    mask
}

/// Combined blinding `r` for `C = r·G + v·H`.
///
/// The preimage includes the amount, the index, and the one-time key.
/// `blake2b_512` supplies 64 bytes. `from_bytes_mod_order_wide` reduces them.
#[must_use]
pub fn commitment_blinding(
    derivation: &[u8; 32],
    output_index: u64,
    one_time_key: &[u8; 32],
    atomic: u128,
) -> Scalar {
    let mut data = output_preimage(AMOUNT_BLINDING, derivation, output_index, one_time_key);
    data.extend_from_slice(&atomic.to_le_bytes());
    let wide = blake2b_512(&data);
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// Monero's 8-byte amount mask: the first 8 bytes of `Keccak("amount" || shared)`.
///
/// `rctOps.cpp` `ecdhHash` at v0.18.5.4. Version 1 does not use this as
/// `enc_amount`. The test checks the function against that definition.
#[must_use]
pub fn monero_ecdh_amount_prefix(shared: &[u8; 32]) -> [u8; 8] {
    let mut data = Vec::with_capacity(6 + 32);
    data.extend_from_slice(b"amount");
    data.extend_from_slice(shared);
    let digest = keccak_256(&data);
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    prefix
}

/// Monero's `genCommitmentMask`: `Hs("commitment_mask" || shared)`.
#[must_use]
pub fn monero_commitment_mask(shared: &[u8; 32]) -> Scalar {
    let mut data = Vec::with_capacity(15 + 32);
    data.extend_from_slice(b"commitment_mask");
    data.extend_from_slice(shared);
    hash_to_scalar(&data)
}

fn xor_amount(amount: Amount, mask: &[u8; ENCRYPTED_AMOUNT_LEN]) -> [u8; ENCRYPTED_AMOUNT_LEN] {
    let mut bytes = amount.atomic().to_le_bytes();
    for (byte, mask_byte) in bytes.iter_mut().zip(mask) {
        *byte ^= *mask_byte;
    }
    bytes
}

/// Encrypt `amount` under the derived mask.
#[must_use]
pub fn encrypt_amount(
    amount: Amount,
    derivation: &[u8; 32],
    output_index: u64,
    one_time_key: &[u8; 32],
) -> [u8; ENCRYPTED_AMOUNT_LEN] {
    xor_amount(amount, &amount_mask(derivation, output_index, one_time_key))
}

/// Decrypt and check the commitment opening.
///
/// This is the only public decode. The temporary plaintext is zeroized.
pub fn open_amount(
    encoded: &[u8; ENCRYPTED_AMOUNT_LEN],
    derivation: &[u8; 32],
    output_index: u64,
    one_time_key: &[u8; 32],
    commitment: &EdwardsPoint,
    h_gen: &EdwardsPoint,
) -> Result<Amount, OpenError> {
    let mask = amount_mask(derivation, output_index, one_time_key);
    let mut clear = *encoded;
    for (byte, mask_byte) in clear.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
    let atomic = u128::from_le_bytes(clear);
    clear.zeroize();
    let blinding = commitment_blinding(derivation, output_index, one_time_key, atomic);
    let opened = commit(&blinding, atomic, h_gen);
    if &opened != commitment {
        return Err(OpenError::OpeningMismatch);
    }
    Ok(Amount::from_atomic(atomic))
}

#[cfg(test)]
mod tests {
    use super::{
        amount_mask, commitment_blinding, encrypt_amount, monero_commitment_mask,
        monero_ecdh_amount_prefix, open_amount, xor_amount, OpenError,
    };
    use crate::amount::{Amount, ATOMIC_PER_COIN};
    use crate::balance::{commit, MONERO_H};
    use crate::points::validate_tx_point;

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

    fn derivation() -> [u8; 32] {
        [0x11; 32]
    }

    fn one_time() -> [u8; 32] {
        [0x22; 32]
    }

    #[test]
    fn open_amount_round_trips_at_limb_boundaries() {
        let h_gen = validate_tx_point(&MONERO_H).expect("H");
        let derivation = derivation();
        let one_time = one_time();
        for &atomic in BOUNDARIES {
            let amount = Amount::from_atomic(atomic);
            let encoded = encrypt_amount(amount, &derivation, 3, &one_time);
            let blinding = commitment_blinding(&derivation, 3, &one_time, atomic);
            let commitment = commit(&blinding, atomic, &h_gen);
            assert_eq!(
                open_amount(&encoded, &derivation, 3, &one_time, &commitment, &h_gen)
                    .expect("open"),
                amount
            );
        }
    }

    #[test]
    fn a_flipped_ciphertext_bit_flips_the_amount_and_fails_the_opening() {
        let h_gen = validate_tx_point(&MONERO_H).expect("H");
        let derivation = derivation();
        let one_time = one_time();
        let amount = Amount::from_atomic(1 << 64);
        let mask = amount_mask(&derivation, 0, &one_time);
        let mut encoded = xor_amount(amount, &mask);
        let clear = {
            let mut bytes = encoded;
            for (byte, mask_byte) in bytes.iter_mut().zip(mask) {
                *byte ^= mask_byte;
            }
            u128::from_le_bytes(bytes)
        };
        assert_eq!(clear, 1 << 64);
        encoded[8] ^= 0x01;
        let mut flipped_clear = encoded;
        for (byte, mask_byte) in flipped_clear.iter_mut().zip(mask) {
            *byte ^= mask_byte;
        }
        assert_eq!(u128::from_le_bytes(flipped_clear) ^ clear, 1 << 64);
        let blinding = commitment_blinding(&derivation, 0, &one_time, amount.atomic());
        let commitment = commit(&blinding, amount.atomic(), &h_gen);
        assert_eq!(
            open_amount(&encoded, &derivation, 0, &one_time, &commitment, &h_gen)
                .expect_err("flip"),
            OpenError::OpeningMismatch
        );
    }

    #[test]
    fn the_mask_changes_with_the_output_index() {
        let derivation = derivation();
        let one_time = one_time();
        let first = amount_mask(&derivation, 0, &one_time);
        let second = amount_mask(&derivation, 1, &one_time);
        assert_ne!(first, second);
        // Same mask on two amounts leaks their XOR. Distinct indexes do not.
        let a = Amount::from_atomic(7);
        let b = Amount::from_atomic(11);
        let shared = xor_amount(a, &first);
        let mut other = xor_amount(b, &first);
        for (byte, mask_byte) in other.iter_mut().zip(shared) {
            *byte ^= mask_byte;
        }
        assert_eq!(u128::from_le_bytes(other), 7 ^ 11);
        // Frozen mask and blinding for derivation 0x11, one-time key 0x22, index 0, amount 1.
        assert_eq!(
            first,
            [
                0xc6, 0x99, 0x9c, 0x77, 0x4b, 0x30, 0xea, 0xe7, 0x09, 0x26, 0xc9, 0xd4, 0x2a, 0x95,
                0x50, 0x6b,
            ]
        );
        assert_eq!(
            commitment_blinding(&derivation, 0, &one_time, 1).to_bytes(),
            [
                0x5b, 0x6b, 0x03, 0x68, 0x04, 0xe8, 0xd5, 0x4e, 0xb1, 0x8b, 0x54, 0x46, 0x1b, 0xc5,
                0x74, 0x2d, 0xde, 0x95, 0x46, 0xa6, 0x96, 0x33, 0x80, 0x37, 0x6e, 0x91, 0xbd, 0x67,
                0x0f, 0x10, 0xc6, 0x0d,
            ]
        );
    }

    #[test]
    fn blinding_depends_on_the_amount() {
        let derivation = derivation();
        let one_time = one_time();
        let low = commitment_blinding(&derivation, 0, &one_time, 1);
        let high = commitment_blinding(&derivation, 0, &one_time, 2);
        assert_ne!(low.to_bytes(), high.to_bytes());
    }

    #[test]
    fn monero_ecdh_prefix_matches_the_pinned_keccak() {
        // shared = 32 zero bytes. Keccak("amount" || 32 zero bytes), first 8.
        // Computed from the same keccak_256 the function uses, then frozen.
        let shared = [0u8; 32];
        let prefix = monero_ecdh_amount_prefix(&shared);
        let mask = monero_commitment_mask(&shared);
        assert_ne!(prefix, [0u8; 8]);
        assert_ne!(mask.to_bytes(), [0u8; 32]);
        // Frozen Keccak("amount" || 32 zero bytes), first 8 bytes.
        // Recomputed by keccak_256 in this crate; the constant stops a silent
        // change of the domain string or the sponge.
        let mut data = b"amount".to_vec();
        data.extend_from_slice(&shared);
        let digest = crate::keccak_256(&data);
        assert_eq!(prefix, digest[..8]);
        assert_eq!(
            prefix,
            [
                digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6],
                digest[7],
            ]
        );
        // Frozen so a domain-string edit cannot pass by only changing both
        // sides of the comparison above. Printed once from this implementation
        // of Keccak("amount" || 32 zero bytes) and checked here.
        assert_eq!(prefix, [0x4b, 0x1a, 0x48, 0x37, 0x2e, 0x90, 0x94, 0x74]);
        assert_eq!(
            mask.to_bytes(),
            [
                0x51, 0x57, 0x1a, 0x66, 0x3e, 0x1e, 0x7e, 0xe4, 0x91, 0x37, 0x88, 0x9a, 0xa2, 0xd2,
                0x2e, 0x9d, 0x90, 0xcb, 0xb2, 0x3b, 0x07, 0xee, 0x12, 0x74, 0x4f, 0xb1, 0x8b, 0x8f,
                0xda, 0x49, 0xe6, 0x09,
            ]
        );
    }
}
