//! CLSAG membership proofs.
//!
//! Not wired up. `monero-clsag` 0.1.0, `monero-bulletproofs` 0.1.0, and
//! `monero-ed25519` 0.1.0 are MIT, and a workspace that depended on them
//! passed the `cargo-deny` licence allow-list. They are not suitable to
//! depend on in this crate:
//!
//! - `monero-ed25519` 0.1.0 requires `crypto-bigint` ^0.5. That line is
//!   RUSTSEC-2026-0387 (secret-dependent branches in operations that were
//!   meant to be constant-time). The patched release is `crypto-bigint` >= 0.7.6.
//! - Those crates require `curve25519-dalek` ^4. On x86_64, 4.x is
//!   RUSTSEC-2026-0620. The patched release is `curve25519-dalek` >= 5.1.0,
//!   which the 0.1.0 crates do not accept.
//!
//! TODO: wrap `monero_clsag::Clsag::verify` when a release clears both
//! advisories. This module does not implement CLSAG.
//!
//! The message a later wrapper verifies is [`clsag_message`]: `txid` and a
//! domain-separated hash of the range-proof blob. It does not include the
//! CLSAG bytes. `witness_id` covers the whole witness and is only for the
//! block leaf.

use crate::domains::{CLSAG_MSG, RANGE_PROOF};
use crate::hash::blake2b_256;

fn domain_blake2b_256(domain: &[u8], message: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain.len() + 1 + message.len());
    input.extend_from_slice(domain);
    input.push(0x00);
    input.extend_from_slice(message);
    blake2b_256(&input)
}

/// Message hash CLSAG signs: `H("scs-coin/clsag-msg/v1" || txid || range_binding)`.
///
/// `range_binding` is `H("scs-coin/range-proof/v1" || range_proof_blob)`.
/// A burn has an empty blob. The witness, including `clsag_blob`, is not an input.
#[must_use]
pub fn clsag_message(txid: &[u8; 32], range_proof_blob: &[u8]) -> [u8; 32] {
    let range_binding = domain_blake2b_256(RANGE_PROOF, range_proof_blob);
    let mut body = [0u8; 64];
    body[..32].copy_from_slice(txid);
    body[32..].copy_from_slice(&range_binding);
    domain_blake2b_256(CLSAG_MSG, &body)
}

/// A CLSAG signature. Uninhabited until an advisory-clean release is wrapped.
#[derive(Debug)]
pub enum ClsagSignature {}

/// Why CLSAG is not available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClsagError {
    /// `monero-clsag` 0.1.0 pulls advisory-affected dependencies. See the module docs.
    DependencyAdvisories,
}

/// Placeholder for CLSAG verification.
///
/// `message_hash` is [`clsag_message`]. No signature is checked.
pub fn verify(
    _ring: &[[[u8; 32]; 2]],
    _key_image: &[u8; 32],
    _pseudo_out: &[u8; 32],
    _message_hash: &[u8; 32],
) -> Result<ClsagSignature, ClsagError> {
    Err(ClsagError::DependencyAdvisories)
}

#[cfg(test)]
mod tests {
    use super::{clsag_message, verify, ClsagError};

    #[test]
    fn clsag_stays_unwired_while_advisories_stand() {
        let point = [0u8; 32];
        let ring = [[point, point]];
        assert_eq!(
            verify(&ring, &point, &point, &point).expect_err("clsag"),
            ClsagError::DependencyAdvisories
        );
    }

    #[test]
    fn clsag_message_binds_the_range_proof_and_not_a_signature_byte() {
        let txid = [9u8; 32];
        let proof = b"range-proof-bytes";
        let message = clsag_message(&txid, proof);
        assert_ne!(message, clsag_message(&txid, b""));
        assert_ne!(message, clsag_message(&[8u8; 32], proof));
        // A signature byte is not an input. Two calls with the same proof match.
        assert_eq!(message, clsag_message(&txid, proof));
    }
}
