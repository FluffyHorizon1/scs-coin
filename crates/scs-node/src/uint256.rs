//! Unsigned 256-bit integers for public consensus values.
//!
//! A proof-of-work target is a 256-bit number. The standard library stops at
//! `u128`, so this module carries the few operations the difficulty rule
//! needs: ordering, bit length, shifts, and multiplication by a 64-bit
//! factor. It is plain integer arithmetic on 64-bit limbs.
//!
//! It is not cryptography. Every value it handles is public, nothing here is
//! constant-time, and a secret must not be stored in a [`U256`].

use core::cmp::Ordering;
use core::fmt;
use core::ops::Shr;
use core::str::FromStr;

/// Number of 64-bit limbs in a [`U256`].
const LIMBS: usize = 4;

/// An unsigned 256-bit integer.
///
/// Limbs are stored least significant first. Byte and hex encodings are
/// big-endian, the way a target is written down.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct U256([u64; LIMBS]);

impl U256 {
    /// Zero.
    pub const ZERO: Self = Self([0; LIMBS]);

    /// One.
    pub const ONE: Self = Self([1, 0, 0, 0]);

    /// `2^256 - 1`, every bit set.
    pub const MAX: Self = Self([u64::MAX; LIMBS]);

    /// Bit width of the type.
    pub const BITS: u32 = 256;

    /// The value of a `u64`.
    #[must_use]
    pub const fn from_u64(value: u64) -> Self {
        Self([value, 0, 0, 0])
    }

    /// The value of a `u128`.
    #[must_use]
    pub const fn from_u128(value: u128) -> Self {
        Self([value as u64, (value >> 64) as u64, 0, 0])
    }

    /// Read 32 big-endian bytes.
    #[must_use]
    pub fn from_be_bytes(bytes: [u8; 32]) -> Self {
        let mut limbs = [0u64; LIMBS];
        let (words, _) = bytes.as_chunks::<8>();
        for (limb, word) in limbs.iter_mut().rev().zip(words) {
            *limb = u64::from_be_bytes(*word);
        }
        Self(limbs)
    }

    /// Write 32 big-endian bytes.
    #[must_use]
    pub fn to_be_bytes(self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        let (words, _) = bytes.as_chunks_mut::<8>();
        for (word, limb) in words.iter_mut().zip(self.0.iter().rev()) {
            *word = limb.to_be_bytes();
        }
        bytes
    }

    /// Parse exactly 64 hexadecimal digits, most significant first.
    ///
    /// There is no `0x` prefix and no shorter form. Upper and lower case are
    /// both accepted.
    pub fn from_hex(text: &str) -> Result<Self, ParseU256Error> {
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return Err(ParseU256Error::Length(digits.len()));
        }
        let mut bytes = [0u8; 32];
        let (pairs, _) = digits.as_chunks::<2>();
        for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
            let high = hex_digit(*high).ok_or(ParseU256Error::Digit)?;
            let low = hex_digit(*low).ok_or(ParseU256Error::Digit)?;
            *byte = (high << 4) | low;
        }
        Ok(Self::from_be_bytes(bytes))
    }

    /// Whether the value is zero.
    #[must_use]
    pub fn is_zero(self) -> bool {
        self.0 == [0; LIMBS]
    }

    /// Number of bits needed to write the value. Zero has length 0.
    #[must_use]
    pub fn bit_len(self) -> u32 {
        bit_len(&self.0)
    }

    /// `self + rhs`, or `None` when the sum does not fit in 256 bits.
    #[must_use]
    pub fn checked_add(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; LIMBS];
        let mut carry = 0u64;
        for (slot, (left, right)) in out.iter_mut().zip(self.0.iter().zip(rhs.0)) {
            let (sum, overflow) = left.overflowing_add(right);
            let (sum, overflow_carry) = sum.overflowing_add(carry);
            *slot = sum;
            carry = u64::from(overflow) + u64::from(overflow_carry);
        }
        if carry == 0 {
            Some(Self(out))
        } else {
            None
        }
    }

    /// `self - rhs`, or `None` when `rhs` is greater than `self`.
    #[must_use]
    pub fn checked_sub(self, rhs: Self) -> Option<Self> {
        let mut out = [0u64; LIMBS];
        let mut borrow = 0u64;
        for (slot, (left, right)) in out.iter_mut().zip(self.0.iter().zip(rhs.0)) {
            let (diff, overflow) = left.overflowing_sub(right);
            let (diff, overflow_borrow) = diff.overflowing_sub(borrow);
            *slot = diff;
            borrow = u64::from(overflow) + u64::from(overflow_borrow);
        }
        if borrow == 0 {
            Some(Self(out))
        } else {
            None
        }
    }

    /// `self * 2^shift`, or `None` when a set bit would leave the 256 bits.
    #[must_use]
    pub fn checked_shl(self, shift: u32) -> Option<Self> {
        if self.is_zero() {
            return Some(self);
        }
        let room = Self::BITS - self.bit_len();
        if shift > room {
            return None;
        }
        Some(Self(shl(&self.0, shift)))
    }

    /// The limbs, least significant first.
    pub(crate) const fn limbs(&self) -> &[u64; LIMBS] {
        &self.0
    }

    /// A value from limbs, least significant first.
    pub(crate) const fn from_limbs(limbs: [u64; LIMBS]) -> Self {
        Self(limbs)
    }

    /// `floor(2^256 / self)`.
    ///
    /// `None` when `self` is zero, or when the quotient does not fit in 256
    /// bits (`self` is 1, so the quotient is `2^256`).
    ///
    /// This is the division in the provisional block-work formula
    /// `floor(2^256 / (target + 1))`. **PROVISIONAL B-N18, PQC M2-2.**
    #[must_use]
    pub fn floor_div_pow2_256(self) -> Option<Self> {
        if self.is_zero() || self == Self::ONE {
            return None;
        }
        let div = self.0;
        let mut rem = [0u64; 5];
        let mut quot = [0u64; LIMBS];
        for bit in (0..=256).rev() {
            rem_shl(&mut rem);
            if bit == 256 {
                rem[0] |= 1;
            }
            if rem_ge(&rem, &div) {
                rem_sub(&mut rem, &div);
                if bit == 256 {
                    return None;
                }
                let index = (bit / 64) as usize;
                quot[index] |= 1u64 << (bit % 64);
            }
        }
        Some(Self(quot))
    }
}

/// Shift a 5-limb little-endian remainder left by one bit.
fn rem_shl(rem: &mut [u64; 5]) {
    let mut carry = 0u64;
    for limb in rem.iter_mut() {
        let next = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next;
    }
}

fn rem_ge(rem: &[u64; 5], div: &[u64; 4]) -> bool {
    if rem[4] != 0 {
        return true;
    }
    for index in (0..4).rev() {
        if rem[index] != div[index] {
            return rem[index] > div[index];
        }
    }
    true
}

fn rem_sub(rem: &mut [u64; 5], div: &[u64; 4]) {
    let mut borrow = 0u64;
    for index in 0..4 {
        let (diff, borrowed) = rem[index].overflowing_sub(div[index]);
        let (diff, borrowed_carry) = diff.overflowing_sub(borrow);
        rem[index] = diff;
        borrow = u64::from(borrowed) + u64::from(borrowed_carry);
    }
    rem[4] = rem[4].wrapping_sub(borrow);
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        // Most significant limb first.
        self.0.iter().rev().cmp(other.0.iter().rev())
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `floor(self / 2^shift)`. A shift of 256 or more gives zero.
impl Shr<u32> for U256 {
    type Output = Self;

    fn shr(self, shift: u32) -> Self {
        Self(shr(&self.0, shift))
    }
}

impl From<u64> for U256 {
    fn from(value: u64) -> Self {
        Self::from_u64(value)
    }
}

impl From<u128> for U256 {
    fn from(value: u128) -> Self {
        Self::from_u128(value)
    }
}

impl FromStr for U256 {
    type Err = ParseU256Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::from_hex(text)
    }
}

/// 64 lower-case hexadecimal digits, leading zeros included. Width, fill,
/// alignment, `0`, and `#` (for a `0x` prefix) work as they do for the
/// built-in integers.
impl fmt::LowerHex for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut digits = String::with_capacity(64);
        for limb in self.0.iter().rev() {
            fmt::Write::write_fmt(&mut digits, format_args!("{limb:016x}"))?;
        }
        f.pad_integral(true, "0x", &digits)
    }
}

/// 64 lower-case hexadecimal digits, the form [`U256::from_hex`] reads,
/// with the same options as [`fmt::LowerHex`].
impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(self, f)
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("U256")
            .field(&format_args!("0x{self:x}"))
            .finish()
    }
}

/// Why a string is not a [`U256`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseU256Error {
    /// The string is not 64 bytes long. The value is the length found.
    Length(usize),
    /// A character is not a hexadecimal digit.
    Digit,
}

impl fmt::Display for ParseU256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Length(found) => {
                write!(f, "a 256-bit value is 64 hex digits, found {found} bytes")
            }
            Self::Digit => write!(f, "a 256-bit value holds hex digits only"),
        }
    }
}

impl std::error::Error for ParseU256Error {}

fn hex_digit(character: u8) -> Option<u8> {
    match character {
        b'0'..=b'9' => Some(character - b'0'),
        b'a'..=b'f' => Some(character - b'a' + 10),
        b'A'..=b'F' => Some(character - b'A' + 10),
        _ => None,
    }
}

/// Bit length of a little-endian limb array.
pub(crate) fn bit_len<const N: usize>(limbs: &[u64; N]) -> u32 {
    limbs
        .iter()
        .enumerate()
        .rev()
        .find(|(_, limb)| **limb != 0)
        .map_or(0, |(index, limb)| {
            index as u32 * u64::BITS + (u64::BITS - limb.leading_zeros())
        })
}

/// `limbs * 2^shift`, keeping the low `64 * N` bits.
///
/// Bits shifted past the top limb are dropped. A caller that must not lose
/// them checks [`bit_len`] first.
pub(crate) fn shl<const N: usize>(limbs: &[u64; N], shift: u32) -> [u64; N] {
    let limb_shift = (shift / u64::BITS) as usize;
    let bit_shift = shift % u64::BITS;
    let mut out = [0u64; N];
    for (index, slot) in out.iter_mut().enumerate().skip(limb_shift) {
        let source = index - limb_shift;
        let mut value = limbs[source] << bit_shift;
        if bit_shift != 0 && source > 0 {
            value |= limbs[source - 1] >> (u64::BITS - bit_shift);
        }
        *slot = value;
    }
    out
}

/// `floor(limbs / 2^shift)`.
pub(crate) fn shr<const N: usize>(limbs: &[u64; N], shift: u32) -> [u64; N] {
    let limb_shift = (shift / u64::BITS) as usize;
    let bit_shift = shift % u64::BITS;
    let mut out = [0u64; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let Some(source) = index.checked_add(limb_shift).filter(|source| *source < N) else {
            break;
        };
        let mut value = limbs[source] >> bit_shift;
        if bit_shift != 0 && source + 1 < N {
            value |= limbs[source + 1] << (u64::BITS - bit_shift);
        }
        *slot = value;
    }
    out
}

/// `limbs * factor` as the low `64 * N` bits and the limb carried out above them.
pub(crate) fn mul_u64<const N: usize>(limbs: &[u64; N], factor: u64) -> ([u64; N], u64) {
    let mut out = [0u64; N];
    let mut carry = 0u64;
    for (slot, limb) in out.iter_mut().zip(limbs) {
        // (2^64 - 1)^2 + (2^64 - 1) is below 2^128, so this cannot overflow.
        let product = u128::from(*limb) * u128::from(factor) + u128::from(carry);
        *slot = product as u64;
        carry = (product >> 64) as u64;
    }
    (out, carry)
}

#[cfg(test)]
mod tests {
    use super::{bit_len, mul_u64, shl, shr, ParseU256Error, U256};

    /// SplitMix64. Fixed seeds keep these tests reproducible.
    struct Generator(u64);

    impl Generator {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        /// A `u128` with a random bit length, so short and long values both appear.
        fn sized_u128(&mut self) -> u128 {
            let value = (u128::from(self.next()) << 64) | u128::from(self.next());
            value >> (self.next() % 128)
        }
    }

    fn two_limbs(value: u128) -> [u64; 2] {
        [value as u64, (value >> 64) as u64]
    }

    fn from_two_limbs(limbs: [u64; 2]) -> u128 {
        u128::from(limbs[0]) | (u128::from(limbs[1]) << 64)
    }

    const ALL_ONES: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    #[test]
    fn floor_div_pow2_256_matches_small_cases() {
        assert!(U256::ZERO.floor_div_pow2_256().is_none());
        assert!(U256::ONE.floor_div_pow2_256().is_none());
        assert_eq!(
            U256::from_u64(2).floor_div_pow2_256(),
            U256::ONE.checked_shl(255)
        );
        assert_eq!(U256::from_u64(3).floor_div_pow2_256().unwrap().0[0] & 1, 1);
        // 2^256 / (2^256 - 1) = 1.
        assert_eq!(U256::MAX.floor_div_pow2_256(), Some(U256::ONE));
        // floor(2^8 / 3) = 85, and the same recurrence holds one limb up:
        // floor(2^256 / 3) = (2^256 - 1) / 3, which is 256/2 ones in hex.
        let third = U256::from_u64(3).floor_div_pow2_256().expect("3");
        assert_eq!(
            third.to_string(),
            "5555555555555555555555555555555555555555555555555555555555555555"
        );
    }

    #[test]
    fn constants_are_what_they_say() {
        assert!(U256::ZERO.is_zero());
        assert!(!U256::ONE.is_zero());
        assert_eq!(U256::ONE, U256::from_u64(1));
        assert_eq!(U256::MAX.to_string(), ALL_ONES);
        assert_eq!(U256::MAX.bit_len(), 256);
        assert_eq!(U256::ZERO.bit_len(), 0);
        assert_eq!(U256::ONE.bit_len(), 1);
    }

    #[test]
    fn bytes_are_big_endian_and_round_trip() {
        let mut bytes = [0u8; 32];
        bytes[31] = 0x2a;
        assert_eq!(U256::from_be_bytes(bytes), U256::from_u64(0x2a));
        bytes[0] = 0x80;
        let value = U256::from_be_bytes(bytes);
        assert_eq!(value.bit_len(), 256);
        assert_eq!(value.to_be_bytes(), bytes);

        let mut generator = Generator(1);
        for _ in 0..200 {
            let mut random = [0u8; 32];
            for word in random.as_chunks_mut::<8>().0 {
                *word = generator.next().to_be_bytes();
            }
            assert_eq!(U256::from_be_bytes(random).to_be_bytes(), random);
        }
    }

    #[test]
    fn hex_round_trips_and_rejects_other_shapes() {
        let text = "00000000ffff0000000000000000000000000000000000000000000000000001";
        let value = U256::from_hex(text).expect("64 digits");
        assert_eq!(value.to_string(), text);
        assert_eq!(text.parse::<U256>().expect("FromStr"), value);
        assert_eq!(U256::from_hex(&text.to_uppercase()).expect("upper"), value);
        assert_eq!(format!("{value:?}"), format!("U256(0x{text})"));

        assert_eq!(U256::from_hex(""), Err(ParseU256Error::Length(0)));
        assert_eq!(U256::from_hex(&text[1..]), Err(ParseU256Error::Length(63)));
        assert_eq!(
            U256::from_hex(&format!("{text}0")),
            Err(ParseU256Error::Length(65))
        );
        assert_eq!(
            U256::from_hex(&format!("0x{}", &text[2..])),
            Err(ParseU256Error::Digit)
        );
        assert_eq!(
            U256::from_hex(&format!("+{}", &text[1..])),
            Err(ParseU256Error::Digit)
        );
        // 64 bytes, but not 64 ASCII digits.
        assert_eq!(U256::from_hex(&"é".repeat(32)), Err(ParseU256Error::Digit));

        // Every letter in upper case reads as the same digit in lower case.
        let upper = "ABCDEF0123456789".repeat(4);
        let read = U256::from_hex(&upper).expect("upper case");
        assert_eq!(read.to_string(), upper.to_lowercase());

        assert_eq!(
            ParseU256Error::Length(63).to_string(),
            "a 256-bit value is 64 hex digits, found 63 bytes"
        );
        assert_eq!(
            ParseU256Error::Digit.to_string(),
            "a 256-bit value holds hex digits only"
        );
    }

    #[test]
    fn formatting_takes_width_fill_and_the_prefix_flag() {
        let digits = format!("{}1", "0".repeat(63));
        let one = U256::ONE;
        assert_eq!(format!("{one:x}"), digits);
        assert_eq!(format!("{one}"), digits);
        assert_eq!(format!("{one:#x}"), format!("0x{digits}"));
        assert_eq!(format!("{one:>70}"), format!("      {digits}"));
        assert_eq!(format!("{one:*<66x}"), format!("{digits}**"));
        assert_eq!(format!("{one:#068x}"), format!("0x00{digits}"));
        assert_eq!(format!("{one:?}"), format!("U256(0x{digits})"));
        assert_eq!(format!("{one:#?}"), format!("U256(\n    0x{digits},\n)"));
    }

    #[test]
    fn characters_next_to_the_hex_digits_are_refused() {
        // In ASCII, '/' and ':' sit either side of '0'..='9', '@' and 'G'
        // either side of 'A'..='F', and '`' and 'g' either side of 'a'..='f'.
        for outside in ['/', ':', '@', 'G', '`', 'g'] {
            for position in [0, 63] {
                let mut text = "0".repeat(64);
                text.replace_range(position..=position, &outside.to_string());
                assert_eq!(
                    U256::from_hex(&text),
                    Err(ParseU256Error::Digit),
                    "{outside:?} at {position}"
                );
            }
        }
        for inside in ['0', '9', 'A', 'F', 'a', 'f'] {
            let text = format!("{}{inside}", "0".repeat(63));
            assert!(U256::from_hex(&text).is_ok(), "{inside:?}");
        }
    }

    #[test]
    fn small_values_match_u128() {
        let mut generator = Generator(2);
        for _ in 0..2_000 {
            let left = generator.sized_u128();
            let right = generator.sized_u128();
            let (a, b) = (U256::from_u128(left), U256::from_u128(right));
            assert_eq!(a.cmp(&b), left.cmp(&right));
            assert_eq!(a == b, left == right);
            assert_eq!(a.bit_len(), u128::BITS - left.leading_zeros());
            assert_eq!(U256::from(left), a);
        }
        assert_eq!(U256::from(7u64), U256::from_u128(7));
    }

    #[test]
    fn ordering_reads_the_most_significant_limb_first() {
        let low = U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0]);
        let high = U256::from_limbs([0, 0, 0, 1]);
        assert!(high > low);
        assert!(U256::MAX > high);
        assert!(U256::ZERO < U256::ONE);
        // The second limb outweighs the first.
        let larger = U256::from_limbs([5, 9, 0, 0]);
        let smaller = U256::from_limbs([9, 5, 0, 0]);
        assert!(larger > smaller);
    }

    #[test]
    fn limb_shifts_match_u128() {
        let mut generator = Generator(3);
        for _ in 0..4_000 {
            let value = generator.sized_u128();
            let shift = (generator.next() % 140) as u32;
            let expected_shr = if shift >= 128 { 0 } else { value >> shift };
            let expected_shl = if shift >= 128 { 0 } else { value << shift };
            let limbs = two_limbs(value);
            assert_eq!(from_two_limbs(shr(&limbs, shift)), expected_shr);
            assert_eq!(from_two_limbs(shl(&limbs, shift)), expected_shl);
            assert_eq!(bit_len(&limbs), u128::BITS - value.leading_zeros());
        }
    }

    #[test]
    fn shifts_cross_every_limb_boundary() {
        for shift in 0..=255u32 {
            let bit = U256::ONE.checked_shl(shift).expect("one bit fits");
            assert_eq!(bit.bit_len(), shift + 1);
            assert_eq!(bit >> shift, U256::ONE);
            assert!((bit >> (shift + 1)).is_zero());
            assert_eq!((U256::MAX >> shift).bit_len(), 256 - shift);
        }
        assert_eq!(U256::ONE.checked_shl(256), None);
        assert!((U256::MAX >> 256).is_zero());
        assert!((U256::MAX >> u32::MAX).is_zero());
        assert_eq!(U256::MAX >> 0, U256::MAX);
    }

    #[test]
    fn checked_add_and_sub_match_u128_and_refuse_overflow() {
        assert_eq!(
            U256::from_u128(40).checked_add(U256::from_u128(2)),
            Some(U256::from_u128(42))
        );
        assert_eq!(
            U256::from_u128(40).checked_sub(U256::from_u128(2)),
            Some(U256::from_u128(38))
        );
        assert_eq!(U256::MAX.checked_add(U256::ONE), None);
        assert_eq!(U256::ZERO.checked_sub(U256::ONE), None);
        let big = U256::from_limbs([0, 0, 0, 1]);
        assert_eq!(
            big.checked_sub(U256::ONE),
            Some(U256::from_limbs([u64::MAX, u64::MAX, u64::MAX, 0]))
        );
    }

    #[test]
    fn checked_shl_refuses_to_drop_a_bit() {
        assert_eq!(U256::MAX.checked_shl(0), Some(U256::MAX));
        assert_eq!(U256::MAX.checked_shl(1), None);
        assert_eq!(U256::ZERO.checked_shl(10_000), Some(U256::ZERO));
        let three = U256::from_u64(3);
        let top = three.checked_shl(254).expect("two bits fit below 2^256");
        assert_eq!(top.bit_len(), 256);
        assert_eq!(top >> 254, three);
        assert_eq!(three.checked_shl(255), None);
    }

    #[test]
    fn multiplication_matches_u128() {
        let mut generator = Generator(4);
        for _ in 0..4_000 {
            let limb = generator.next() >> (generator.next() % 64);
            let factor = generator.next() >> (generator.next() % 64);
            let expected = u128::from(limb) * u128::from(factor);
            let (low, carry) = mul_u64(&[limb], factor);
            assert_eq!(u128::from(low[0]) | (u128::from(carry) << 64), expected);
        }
        let (low, carry) = mul_u64(&[u64::MAX], u64::MAX);
        assert_eq!(low, [1]);
        assert_eq!(carry, u64::MAX - 1);
    }

    #[test]
    fn multiplying_by_a_power_of_two_is_a_shift() {
        let mut generator = Generator(5);
        for _ in 0..2_000 {
            let limbs = [
                generator.next(),
                generator.next(),
                generator.next(),
                generator.next() >> 1,
            ];
            let power = (generator.next() % 63) as u32;
            let (low, carry) = mul_u64(&limbs, 1u64 << power);
            let wide = [low[0], low[1], low[2], low[3], carry];
            let source = [limbs[0], limbs[1], limbs[2], limbs[3], 0];
            assert_eq!(wide, shl(&source, power));
            assert_eq!(shr(&wide, power), source);
        }
    }

    #[test]
    fn multiplication_carries_through_every_limb() {
        // (2^256 - 1) * (2^64 - 1) = 2^320 - 2^256 - 2^64 + 1.
        let (low, carry) = mul_u64(U256::MAX.limbs(), u64::MAX);
        assert_eq!(low, [1, u64::MAX, u64::MAX, u64::MAX]);
        assert_eq!(carry, u64::MAX - 1);
        let (zero, none) = mul_u64(U256::MAX.limbs(), 0);
        assert_eq!(zero, [0; 4]);
        assert_eq!(none, 0);
        let (same, none) = mul_u64(U256::MAX.limbs(), 1);
        assert_eq!(U256::from_limbs(same), U256::MAX);
        assert_eq!(none, 0);
    }
}
