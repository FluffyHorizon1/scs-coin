//! Whether a proof-of-work hash meets a target.
//!
//! RandomX itself is in `scs-miner`. This module does not hash. It reads a
//! 32-byte hash as a 256-bit number and compares it with a target.
//!
//! Which byte order is consensus is still open (`docs/mining.md`, decision
//! 2). Callers name [`HashOrder`]. There is no default, and a hash equal to
//! the target meets it.

use crate::uint256::U256;

/// How a 32-byte hash is read as an integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashOrder {
    /// Little-endian. Monero and Bitcoin read a proof-of-work hash this way.
    LittleEndian,
    /// Big-endian.
    BigEndian,
}

impl HashOrder {
    /// The job-file name of this order.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LittleEndian => "le-at-most",
            Self::BigEndian => "be-at-most",
        }
    }
}

/// `hash` as an integer under `order`.
#[must_use]
pub fn hash_as_uint(hash: &[u8; 32], order: HashOrder) -> U256 {
    match order {
        HashOrder::BigEndian => U256::from_be_bytes(*hash),
        HashOrder::LittleEndian => {
            let mut be = *hash;
            be.reverse();
            U256::from_be_bytes(be)
        }
    }
}

/// Whether `hash` is at most `target` when read under `order`.
#[must_use]
pub fn meets_target(hash: &[u8; 32], target: U256, order: HashOrder) -> bool {
    hash_as_uint(hash, order) <= target
}

#[cfg(test)]
mod tests {
    use super::{hash_as_uint, meets_target, HashOrder};
    use crate::U256;

    fn hash_with_last(byte: u8) -> [u8; 32] {
        let mut hash = [0u8; 32];
        hash[31] = byte;
        hash
    }

    #[test]
    fn equal_meets_and_one_above_does_not() {
        let hash = hash_with_last(1);
        let target = U256::from_be_bytes(hash);
        assert!(meets_target(&hash, target, HashOrder::BigEndian));
        let above = {
            let mut h = hash;
            h[31] = 2;
            h
        };
        assert!(!meets_target(&above, target, HashOrder::BigEndian));
        let below = [0u8; 32];
        assert!(meets_target(&below, target, HashOrder::BigEndian));
    }

    #[test]
    fn little_endian_reads_the_other_end() {
        let mut hash = [0u8; 32];
        hash[0] = 1;
        assert_eq!(
            hash_as_uint(&hash, HashOrder::LittleEndian),
            U256::from_u64(1)
        );
        assert_ne!(hash_as_uint(&hash, HashOrder::BigEndian), U256::from_u64(1));
        assert!(meets_target(
            &hash,
            U256::from_u64(1),
            HashOrder::LittleEndian
        ));
        assert!(!meets_target(
            &hash,
            U256::from_u64(1),
            HashOrder::BigEndian
        ));
    }

    #[test]
    fn names_match_the_job_file() {
        assert_eq!(HashOrder::LittleEndian.as_str(), "le-at-most");
        assert_eq!(HashOrder::BigEndian.as_str(), "be-at-most");
    }
}
