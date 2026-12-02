//! Domain strings used by version-1 derivations.
//!
//! Monero's own salts are listed because version 1 calls those functions.
//! SCS strings are separate. A test rejects duplicates.

/// Monero view-tag salt. Eight bytes, no NUL. `crypto.cpp` `derive_view_tag`.
pub const MONERO_VIEW_TAG: &[u8] = b"view_tag";

/// Monero amount-mask prefix. Six bytes. `rctOps.cpp` `ecdhHash`.
pub const MONERO_AMOUNT: &[u8] = b"amount";

/// Monero commitment-mask prefix. Fifteen bytes. `rctOps.cpp` `genCommitmentMask`.
pub const MONERO_COMMITMENT_MASK: &[u8] = b"commitment_mask";

/// Monero subaddress prefix, including the C string's trailing NUL.
/// `cryptonote_config.h` `HASH_KEY_SUBADDRESS`.
pub const MONERO_SUBADDRESS: &[u8] = b"SubAddr\0";

/// SCS 16-byte amount mask. Not Monero's 8-byte `ecdhInfo` mask.
pub const AMOUNT_MASK: &[u8] = b"scs-coin/amount/v1";

/// SCS combined commitment blinding. 64-byte reduction.
pub const AMOUNT_BLINDING: &[u8] = b"scs-coin/amount-blinding/v1";

/// Transaction id. BLAKE2b-256, see the transaction spec.
pub const TXID: &[u8] = b"scs-coin/txid/v1";

/// Witness id. Block leaf only. Not the CLSAG message.
pub const WITNESS: &[u8] = b"scs-coin/witness/v1";

/// Hash of the range-proof blob inside the CLSAG message.
pub const RANGE_PROOF: &[u8] = b"scs-coin/range-proof/v1";

/// CLSAG message: txid concatenated with the range-proof binding.
pub const CLSAG_MSG: &[u8] = b"scs-coin/clsag-msg/v1";

/// Block-leaf id.
pub const LEAF: &[u8] = b"scs-coin/leaf/v1";

/// Burn hash-to-point domain. The point itself is not computed here.
pub const BURN: &[u8] = b"scs-coin/burn/v1";

/// Prefix inside [`crate::domain_separated_sha3_256`].
pub const SHA3_FRAME: &[u8] = b"scs-coin/domain-sep/v1";

/// Every domain string this crate treats as reserved.
pub const ALL: &[&[u8]] = &[
    MONERO_VIEW_TAG,
    MONERO_AMOUNT,
    MONERO_COMMITMENT_MASK,
    MONERO_SUBADDRESS,
    AMOUNT_MASK,
    AMOUNT_BLINDING,
    TXID,
    WITNESS,
    RANGE_PROOF,
    CLSAG_MSG,
    LEAF,
    BURN,
    SHA3_FRAME,
];

#[cfg(test)]
mod tests {
    use super::ALL;

    #[test]
    fn domain_strings_are_unique() {
        for (i, left) in ALL.iter().enumerate() {
            for right in ALL.iter().skip(i + 1) {
                assert_ne!(
                    left,
                    right,
                    "duplicate domain {}",
                    String::from_utf8_lossy(left)
                );
            }
        }
    }
}
