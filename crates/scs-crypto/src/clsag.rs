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
/// The byte layout matches the upstream verifier's inputs (a ring of
/// spend-key and commitment points, a key image, a pseudo-output, and a
/// 32-byte message hash) so a later wrapper can keep this shape. No signature
/// is checked.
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
    use super::{verify, ClsagError};

    #[test]
    fn clsag_stays_unwired_while_advisories_stand() {
        let point = [0u8; 32];
        let ring = [[point, point]];
        assert_eq!(
            verify(&ring, &point, &point, &point).expect_err("clsag"),
            ClsagError::DependencyAdvisories
        );
    }
}
