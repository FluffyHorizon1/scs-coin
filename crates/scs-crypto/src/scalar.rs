//! Scalars as they appear in a transaction.
//!
//! A scalar is a little-endian integer modulo the group order
//! `l = 2^252 + 27742317777372353535851937790883648493`. Ed25519's
//! prime-order subgroup and Ristretto255 have the same order, so this check
//! does not depend on which group encoding the wrapper exposes (#2).

use curve25519_dalek::scalar::Scalar;

/// Whether `bytes` is the canonical encoding of a scalar: a little-endian
/// integer below `l`.
///
/// A value at or above `l` stands for the same scalar as that value minus
/// `l`, so it is a second encoding of that scalar. This is
/// `Scalar::from_canonical_bytes` from `curve25519-dalek`.
#[must_use]
pub fn is_canonical(bytes: &[u8; 32]) -> bool {
    Scalar::from_canonical_bytes(*bytes).is_some().into()
}

#[cfg(test)]
mod tests {
    use super::is_canonical;
    use curve25519_dalek::scalar::Scalar;

    /// `l`, little-endian.
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// `bytes` read as a little-endian integer, plus `add`.
    fn plus(bytes: [u8; 32], add: i16) -> [u8; 32] {
        let mut out = bytes;
        let mut carry = add;
        for byte in &mut out {
            let sum = i16::from(*byte) + carry;
            *byte = sum.rem_euclid(256) as u8;
            carry = sum.div_euclid(256);
        }
        assert_eq!(carry, 0, "stays in 32 bytes");
        out
    }

    #[test]
    fn the_constant_is_the_group_order() {
        // The library reduces it to zero, and it is not zero and below
        // `2^253`, which is below `2l`. The only such multiple of `l` is `l`.
        assert_eq!(Scalar::from_bytes_mod_order(ORDER), Scalar::ZERO);
        assert_ne!(ORDER, [0; 32]);
        assert!(ORDER[31] < 0x20);
    }

    #[test]
    fn values_below_the_order_are_canonical() {
        assert!(is_canonical(&[0; 32]));
        assert!(is_canonical(&plus([0; 32], 1)));
        assert!(is_canonical(&plus(ORDER, -1)));
        let mut two_to_252 = [0; 32];
        two_to_252[31] = 0x10;
        assert!(is_canonical(&two_to_252));
    }

    #[test]
    fn the_order_and_above_are_not() {
        assert!(!is_canonical(&ORDER));
        assert!(!is_canonical(&plus(ORDER, 1)));
        let mut top_bit = [0; 32];
        top_bit[31] = 0x80;
        assert!(!is_canonical(&top_bit));
        assert!(!is_canonical(&[0xff; 32]));
    }

    #[test]
    fn a_value_at_or_above_the_order_is_a_second_encoding() {
        // Reduced, `l + 5` is the scalar 5: the same scalar as five.
        let five = plus([0; 32], 5);
        assert_eq!(
            Scalar::from_bytes_mod_order(plus(ORDER, 5)),
            Scalar::from_bytes_mod_order(five)
        );
        assert!(is_canonical(&five));
        assert!(!is_canonical(&plus(ORDER, 5)));
    }
}
