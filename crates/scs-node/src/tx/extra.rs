//! The `extra` fields of a version-1 transaction (`docs/specs/tx-format.md`
//! §12).
//!
//! ```text
//! extras = extra_count:u32 || extra × extra_count
//! extra  = tag:u8 || len:u16 || value:bytes[len]
//! ```
//!
//! Tags are unique and in ascending order. Version 1 defines four of them.
//! Tag `0x20` is reserved for a later version and is refused, like any tag
//! that is not defined.

use super::{Reader, TxError};

/// The largest total of value bytes across a transaction's extra fields.
///
/// This is the specification's **proposal** (§5, §12), which #5 is to
/// confirm or replace. It bounds `extra` so that a witness cannot be carried
/// in it and spam has a limit.
pub const EXTRA_VALUE_CAP: usize = 1024;

const TX_PUBLIC_KEY: u8 = 0x01;
const ADDITIONAL_PUBLIC_KEYS: u8 = 0x02;
const ENCRYPTED_PAYMENT_ID: u8 = 0x10;
const SWAP_ADAPTOR_HINT: u8 = 0x20;
const BURN_TAG: u8 = 0x30;

// A value's length is a `u16` and the number of additional keys is a `u8`.
// The cap keeps both in range, so encoding a checked `Extra` is exact.
const _: () = assert!(EXTRA_VALUE_CAP <= u16::MAX as usize);
const _: () = assert!(EXTRA_VALUE_CAP < 1 + 32 * 256);

/// The extra fields of a transaction, one per tag.
///
/// A field that is `None`, or an empty list, is a tag the transaction does
/// not carry. The encoding lists the tags that are set in ascending order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Extra {
    /// Tag `0x01`, the transaction public key. Required on standard and
    /// coinbase transactions.
    pub tx_public_key: Option<[u8; 32]>,
    /// Tag `0x02`, additional transaction public keys. The tag always
    /// carries at least one key, so an empty list means it is absent.
    pub additional_public_keys: Vec<[u8; 32]>,
    /// Tag `0x10`, an encrypted payment id.
    pub encrypted_payment_id: Option<[u8; 8]>,
    /// Tag `0x30`, the burn tag. Required on a burn and allowed nowhere
    /// else.
    pub burn_tag: Option<[u8; 32]>,
}

impl Extra {
    /// Total bytes of the values that are set: what the cap bounds.
    #[must_use]
    pub fn value_len(&self) -> usize {
        let mut len = 0usize;
        if self.tx_public_key.is_some() {
            len += 32;
        }
        if !self.additional_public_keys.is_empty() {
            // One count byte, then the keys.
            len = len.saturating_add(
                self.additional_public_keys
                    .len()
                    .saturating_mul(32)
                    .saturating_add(1),
            );
        }
        if self.encrypted_payment_id.is_some() {
            len = len.saturating_add(8);
        }
        if self.burn_tag.is_some() {
            len = len.saturating_add(32);
        }
        len
    }

    /// Number of tags that are set.
    fn tag_count(&self) -> u32 {
        u32::from(self.tx_public_key.is_some())
            + u32::from(!self.additional_public_keys.is_empty())
            + u32::from(self.encrypted_payment_id.is_some())
            + u32::from(self.burn_tag.is_some())
    }

    /// Length of the encoding, count included.
    pub(super) fn encoded_len(&self) -> usize {
        // The count, then a tag byte and a `u16` length for each field.
        4 + 3 * self.tag_count() as usize + self.value_len()
    }

    /// Check the cap and the fields a coinbase must and must not carry.
    pub(super) fn check_coinbase(&self) -> Result<(), TxError> {
        let len = self.value_len();
        if len > EXTRA_VALUE_CAP {
            return Err(TxError::ExtraTooLarge {
                len,
                cap: EXTRA_VALUE_CAP,
            });
        }
        if self.tx_public_key.is_none() {
            return Err(TxError::MissingTxPublicKey);
        }
        if self.burn_tag.is_some() {
            return Err(TxError::BurnTagNotAllowed);
        }
        Ok(())
    }

    /// Append the encoding to `out`.
    ///
    /// Only for a value that has passed [`Self::check_coinbase`] or
    /// [`Self::decode`]: the cap is what keeps the lengths in range.
    pub(super) fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.tag_count().to_le_bytes());
        if let Some(key) = &self.tx_public_key {
            push_field(out, TX_PUBLIC_KEY, 32);
            out.extend_from_slice(key);
        }
        if !self.additional_public_keys.is_empty() {
            let keys = self.additional_public_keys.len();
            push_field(out, ADDITIONAL_PUBLIC_KEYS, 1 + 32 * keys);
            // Under the cap there are at most 31 keys.
            out.push(keys as u8);
            for key in &self.additional_public_keys {
                out.extend_from_slice(key);
            }
        }
        if let Some(id) = &self.encrypted_payment_id {
            push_field(out, ENCRYPTED_PAYMENT_ID, 8);
            out.extend_from_slice(id);
        }
        if let Some(tag) = &self.burn_tag {
            push_field(out, BURN_TAG, 32);
            out.extend_from_slice(tag);
        }
    }

    /// Read the extra fields.
    ///
    /// For each field, in this order: the tag is one version 1 defines, it
    /// comes after the tag before it, the length fits the tag, the total
    /// stays within the cap, the value is there, and for tag `0x02` the count
    /// byte agrees with the length. Which tags the transaction's type
    /// requires or forbids is not checked here.
    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, TxError> {
        let count = reader.u32()?;
        let mut extra = Self::default();
        let mut previous: Option<u8> = None;
        let mut total = 0usize;
        // Each field is at least three bytes and at most four tags can pass
        // the order check, so a large count runs out of bytes, not memory.
        for _ in 0..count {
            let tag = reader.u8()?;
            let fixed_len = match tag {
                TX_PUBLIC_KEY | BURN_TAG => Some(32),
                ENCRYPTED_PAYMENT_ID => Some(8),
                ADDITIONAL_PUBLIC_KEYS => None,
                SWAP_ADAPTOR_HINT => return Err(TxError::SwapHintInVersion1),
                _ => return Err(TxError::UnknownExtraTag(tag)),
            };
            if let Some(previous) = previous {
                if tag <= previous {
                    return Err(TxError::ExtraTagOrder { previous, tag });
                }
            }
            previous = Some(tag);
            let len = reader.u16()?;
            let fits = match fixed_len {
                Some(fixed) => usize::from(len) == fixed,
                // A count byte, then 32 bytes for each of at least one key.
                None => len > 1 && (len - 1) % 32 == 0,
            };
            if !fits {
                return Err(TxError::ExtraLength { tag, len });
            }
            total += usize::from(len);
            if total > EXTRA_VALUE_CAP {
                return Err(TxError::ExtraTooLarge {
                    len: total,
                    cap: EXTRA_VALUE_CAP,
                });
            }
            let value = reader.take(usize::from(len))?;
            let wrong_length = TxError::ExtraLength { tag, len };
            match tag {
                TX_PUBLIC_KEY => {
                    extra.tx_public_key = Some(value.try_into().map_err(|_| wrong_length)?);
                }
                ENCRYPTED_PAYMENT_ID => {
                    extra.encrypted_payment_id = Some(value.try_into().map_err(|_| wrong_length)?);
                }
                BURN_TAG => {
                    extra.burn_tag = Some(value.try_into().map_err(|_| wrong_length)?);
                }
                _ => {
                    // Tag 0x02. The length fits whole keys, checked above,
                    // and the count byte must agree with it.
                    let (&count, rest) = value.split_first().ok_or(wrong_length)?;
                    let (keys, left_over) = rest.as_chunks::<32>();
                    if !left_over.is_empty() {
                        return Err(wrong_length);
                    }
                    if keys.len() != usize::from(count) {
                        return Err(TxError::ExtraKeyCount {
                            count,
                            keys: keys.len(),
                        });
                    }
                    extra.additional_public_keys = keys.to_vec();
                }
            }
        }
        Ok(extra)
    }
}

/// Append a field's tag and value length.
fn push_field(out: &mut Vec<u8>, tag: u8, len: usize) {
    out.push(tag);
    // Under the cap, which is under 2^16.
    out.extend_from_slice(&(len as u16).to_le_bytes());
}
