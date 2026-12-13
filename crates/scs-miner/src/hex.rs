//! Lower-case hexadecimal for blobs, hashes, and targets. Public values only.

use std::fmt;

/// A hex string that could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HexError {
    /// The string has an odd number of digits.
    OddLength,
    /// A character at this byte index is not `0-9`, `a-f`, or `A-F`.
    InvalidDigit(usize),
    /// The decoded value has the wrong number of bytes.
    WrongLength { expected: usize, found: usize },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OddLength => write!(f, "hex has an odd number of digits"),
            Self::InvalidDigit(i) => write!(f, "character {i} is not a hex digit"),
            Self::WrongLength { expected, found } => {
                write!(f, "expected {expected} bytes of hex, found {found}")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// Encodes bytes as lower-case hex.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    out
}

fn digit(c: u8, index: usize) -> Result<u8, HexError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(HexError::InvalidDigit(index)),
    }
}

/// Decodes hex of either case. No prefix and no separators are accepted.
pub fn decode(text: &str) -> Result<Vec<u8>, HexError> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(HexError::OddLength);
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for (i, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = digit(pair[0], 2 * i)?;
        let lo = digit(pair[1], 2 * i + 1)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodes exactly 32 bytes.
pub fn decode_32(text: &str) -> Result<[u8; 32], HexError> {
    let bytes = decode(text)?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| HexError::WrongLength {
        expected: 32,
        found: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_byte() {
        let all: Vec<u8> = (0..=255).collect();
        let text = encode(&all);
        assert_eq!(text.len(), 512);
        assert_eq!(decode(&text).unwrap(), all);
        assert_eq!(decode(&text.to_uppercase()).unwrap(), all);
    }

    #[test]
    fn refuses_bad_input() {
        assert_eq!(decode("abc"), Err(HexError::OddLength));
        assert_eq!(decode("0g"), Err(HexError::InvalidDigit(1)));
        assert_eq!(decode("0x00"), Err(HexError::InvalidDigit(1)));
        assert_eq!(decode(" 0"), Err(HexError::InvalidDigit(0)));
        assert_eq!(
            decode_32("00"),
            Err(HexError::WrongLength {
                expected: 32,
                found: 1
            })
        );
    }

    #[test]
    fn empty_is_empty() {
        assert_eq!(decode("").unwrap(), Vec::<u8>::new());
        assert_eq!(encode(&[]), "");
    }
}
