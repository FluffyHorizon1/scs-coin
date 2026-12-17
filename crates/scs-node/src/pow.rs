//! Whether a proof-of-work hash meets a target.
//!
//! RandomX itself is in `scs-miner`. This module does not hash and does not
//! link RandomX. [`HeaderHasher`] is the seam: the devnet chain asks the
//! caller to recompute a header hash, and `scs-miner` implements that with
//! RandomX. This module reads a 32-byte hash as a little-endian 256-bit
//! integer, which is the consensus byte order, and compares it with a
//! target. A hash equal to the target meets it.
//!
//! The other reading, big-endian, is not a consensus option. A hash that
//! meets a target only when read big-endian is rejected.
//!
//! **PROVISIONAL, pending Finnian's decision on B-N5.** Little-endian is
//! the comparison this testnet uses until that decision. RandomX key
//! rotation is also Finnian's call and is not implemented here.

use crate::uint256::U256;

/// Something that hashes a header.
///
/// The devnet binary's implementation uses RandomX. Tests use a fixed hash
/// so they do not build a RandomX cache. `scs-node` does not link RandomX.
pub trait HeaderHasher {
    /// Hash an encoded header. The chain calls this only after the cheap
    /// header checks have passed.
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String>;
}

/// A [`HeaderHasher`] owned behind a trait object.
///
/// `scs-p2p` stores the devnet hasher this way. RandomX still lives in
/// `scs-miner`, which builds the object. This crate does not link it.
pub struct BoxedHasher {
    inner: Box<dyn HeaderHasher + Send>,
}

impl BoxedHasher {
    /// Wrap `inner`.
    #[must_use]
    pub fn new(inner: Box<dyn HeaderHasher + Send>) -> Self {
        Self { inner }
    }
}

impl HeaderHasher for BoxedHasher {
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String> {
        self.inner.hash_header(header)
    }
}

/// Consensus byte order of a proof-of-work hash: little-endian.
///
/// Monero and Bitcoin read a proof-of-work hash this way. The name is the
/// job-file rule `le-at-most`.
pub const HASH_ORDER: &str = "le-at-most";

/// `hash` as a little-endian integer, the consensus reading.
#[must_use]
pub fn hash_as_uint(hash: &[u8; 32]) -> U256 {
    let mut be = *hash;
    be.reverse();
    U256::from_be_bytes(be)
}

/// Whether `hash` is at most `target` under [`HASH_ORDER`].
#[must_use]
pub fn meets_target(hash: &[u8; 32], target: U256) -> bool {
    hash_as_uint(hash) <= target
}

#[cfg(test)]
mod tests {
    use super::{hash_as_uint, meets_target, HASH_ORDER};
    use crate::U256;

    #[test]
    fn equal_meets_and_one_above_does_not() {
        let mut hash = [0u8; 32];
        hash[0] = 1;
        let target = hash_as_uint(&hash);
        assert!(meets_target(&hash, target));
        hash[0] = 2;
        assert!(!meets_target(&hash, target));
        assert!(meets_target(&[0u8; 32], target));
    }

    #[test]
    fn the_order_is_little_endian() {
        let mut hash = [0u8; 32];
        hash[0] = 1;
        assert_eq!(hash_as_uint(&hash), U256::from_u64(1));
        assert_eq!(HASH_ORDER, "le-at-most");
    }

    #[test]
    fn a_hash_valid_only_under_the_other_order_is_rejected() {
        // Last byte 1 is the integer 1 when read big-endian, and 2^248
        // when read little-endian. A target of 1 accepts it only under
        // the other order.
        let mut hash = [0u8; 32];
        hash[31] = 1;
        assert!(!meets_target(&hash, U256::from_u64(1)));
        let mut little = [0u8; 32];
        little[0] = 1;
        assert!(meets_target(&little, U256::from_u64(1)));
    }
}
