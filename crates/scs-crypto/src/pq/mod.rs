//! Post-quantum primitives named by ADR 0010.
//!
//! ADR 0010 (`docs/adr/0010-pq-transaction-model.md`) is the accepted
//! testnet design. This module follows it.
//!
//! **Testnet only. Not audited by SCS.** We make no claim of security
//! against quantum adversaries. These are typed wrappers. Every
//! algorithm is a call into a published implementation. This module does not
//! implement a lattice, a hash-based signature, or a random-number generator.
//!
//! | Module | Standard | Parameter set | Backend | ADR 0010 role |
//! | --- | --- | --- | --- | --- |
//! | [`ml_kem`] | FIPS 203 | ML-KEM-768 | `libcrux-ml-kem` | Per-output shared secret for note encryption |
//! | [`ml_dsa`] | FIPS 204 | ML-DSA-65 | `libcrux-ml-dsa` | Node identity, release signing, cold-device approval |
//! | [`slh_dsa`] | FIPS 205 | SLH-DSA-SHA2-128s | `slh-dsa` (RustCrypto) | Treasury and recovery |
//!
//! None of these is used inside the shielded pool's spend proof. ADR 0010
//! makes spend authority a statement inside the STARK, so a routine spend
//! carries no signature. FN-DSA is reserved by ADR 0010 and not linked: FIPS
//! 206 is not published.
//!
//! The note-encryption AEAD, the KDF from the ML-KEM shared secret, and the
//! note format are not specified (ADR 0010). [`note`] is a provisional
//! testnet format pending Finnian's decision. It is not that specification.
//! [`spend`] expands a wallet spend seed. [`circuit_hash`] is the prototype
//! AIR's Poseidon2 layout for `pk`, `nk` and note commitments. Those are
//! provisional, pending Finnian's decision on B-N7 and B-N6.
//!
//! # Algorithm identifiers
//!
//! ADR 0010 requires every key and signature to carry an algorithm ID and
//! assigns no numeric values. [`Algorithm`] names the algorithms. It has no
//! wire encoding on purpose. Numeric IDs wait on the transaction and key
//! format specification.
//!
//! # Randomness
//!
//! Key generation and signing draw from the operating-system CSPRNG through
//! [`getrandom::SysRng`], as [`crate::key`] does. ML-DSA and SLH-DSA signing
//! are the hedged variants of FIPS 204 and FIPS 205: fresh randomness is mixed
//! with the secret key, so a weak RNG does not leak the key.
//!
//! # Context strings
//!
//! FIPS 204 and FIPS 205 sign `(message, context)`, where the context is at
//! most 255 bytes. Callers pass a context that names the purpose, so a
//! signature made for one purpose does not verify for another. No context
//! values are assigned yet.

use getrandom::SysRng;
use rand_core::{Rng, UnwrapErr};
use zeroize::Zeroizing;

pub mod circuit_hash;
pub mod ml_dsa;
pub mod ml_kem;
pub mod note;
pub mod slh_dsa;
pub mod spend;

/// The longest context string FIPS 204 and FIPS 205 accept, in bytes.
pub const MAX_CONTEXT_LEN: usize = 255;

/// A post-quantum algorithm named by ADR 0010.
///
/// There is no numeric encoding. ADR 0010 reserves algorithm IDs and assigns
/// no values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// ML-KEM-768, FIPS 203.
    MlKem768,
    /// ML-DSA-65, FIPS 204.
    MlDsa65,
    /// SLH-DSA-SHA2-128s, FIPS 205.
    SlhDsaSha2_128s,
}

impl Algorithm {
    /// The parameter-set name as the FIPS document writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlDsa65 => "ML-DSA-65",
            Self::SlhDsaSha2_128s => "SLH-DSA-SHA2-128s",
        }
    }
}

/// Errors from the post-quantum wrappers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PqError {
    /// A byte string had the wrong length for the type.
    Length {
        /// The length the type needs.
        expected: usize,
        /// The length that was passed.
        actual: usize,
    },
    /// An ML-KEM encapsulation key failed the FIPS 203 §7.2 modulus check.
    InvalidEncapsulationKey,
    /// An ML-KEM decapsulation key failed the FIPS 203 §7.3 hash check.
    InvalidDecapsulationKey,
    /// An SLH-DSA secret key's stored public root does not match its seeds.
    InvalidSecretKey,
    /// ML-DSA was asked to sign or verify with an empty context.
    ///
    /// FIPS 204 allows an empty context. This wrapper does not: an empty
    /// context would drop the domain separation the cold-approval, node, and
    /// release strings exist to provide.
    ContextEmpty,
    /// The context string is longer than [`MAX_CONTEXT_LEN`].
    ContextTooLong,
    /// The backend failed to produce a signature.
    Signing,
    /// The signature does not verify.
    Verification,
}

impl core::fmt::Display for PqError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Length { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
            Self::InvalidEncapsulationKey => f.write_str("ML-KEM encapsulation key check failed"),
            Self::InvalidDecapsulationKey => f.write_str("ML-KEM decapsulation key check failed"),
            Self::InvalidSecretKey => f.write_str("SLH-DSA secret key is inconsistent"),
            Self::ContextEmpty => f.write_str("context string is empty"),
            Self::ContextTooLong => f.write_str("context string is longer than 255 bytes"),
            Self::Signing => f.write_str("signing failed"),
            Self::Verification => f.write_str("signature does not verify"),
        }
    }
}

impl core::error::Error for PqError {}

/// Copy `bytes` into a fixed array, or report the length mismatch.
fn to_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], PqError> {
    bytes.try_into().map_err(|_| PqError::Length {
        expected: N,
        actual: bytes.len(),
    })
}

/// Fail if `context` is longer than FIPS 204 and FIPS 205 allow.
fn check_context(context: &[u8]) -> Result<(), PqError> {
    if context.len() > MAX_CONTEXT_LEN {
        Err(PqError::ContextTooLong)
    } else {
        Ok(())
    }
}

/// `N` bytes from the operating-system CSPRNG, zeroized on drop.
fn random_bytes<const N: usize>() -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    UnwrapErr(SysRng).fill_bytes(out.as_mut());
    out
}

#[cfg(test)]
pub(crate) mod acvp;
