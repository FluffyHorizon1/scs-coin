//! Thin wrappers over audited cryptographic libraries for SCS Coin.
//!
//! This crate is private testnet and local development software. It has no
//! mainnet configuration and does not handle real funds.
//!
//! # What this crate is
//!
//! Every primitive is a call into a reviewed library. The wrapper adds types,
//! zeroizing secret containers, constant-time compares, and domain separation
//! over RustCrypto hashes. It does not implement curves, hashes, ring
//! signatures, range proofs, or random-number generators.
//!
//! Direct dependencies, licences, and audit notes are in the repository file
//! `THIRD_PARTY_LICENSES.md`.
//!
//! # Amounts
//!
//! [`Amount`] is a `u128` count of atomic units with 15 decimal places
//! (1 coin = 10^15 atomic units). A `u64` cannot hold a realistic total at
//! that scale. Checked arithmetic returns [`Option`] on overflow.
//! [`Amount::split_limbs`](Amount::split_limbs) splits one amount into two
//! 64-bit limbs. That split is integer arithmetic, not a proof.
//!
//! # Post-quantum primitives
//!
//! [`pq`] wraps ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204) and
//! SLH-DSA-SHA2-128s (FIPS 205), the algorithms ADR 0010 names for note
//! encryption, out-of-pool signing, and the treasury. Each is checked against
//! NIST ACVP vectors. None of them is a claim of security against quantum
//! adversaries: the design is unbuilt and unaudited.
//!
//! # Amount limbs
//!
//! ADR 0008 planned one aggregated 64-bit Bulletproofs+ over both limbs of
//! an [`Amount`]. ADR 0010 supersedes that plan. Amount range and balance
//! are to be proved inside the shielded-pool STARK. The `u128` limb split
//! in [`limbs`] stays as integer amount plumbing. It is not a proof and it
//! is not a consensus check.
//!
//! The uninhabited CLSAG and Bulletproofs+ placeholders have been removed.
//! This crate does not implement CLSAG, RingCT, or Bulletproofs+, and it
//! does not fork `monero-oxide`. `monero-clsag` and `monero-bulletproofs`
//! 0.1.0 are not dependencies: that release line pulls RUSTSEC-2026-0387
//! (`crypto-bigint` 0.5) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.x on
//! x86_64). `deny.toml` does not ignore either advisory.

#![forbid(unsafe_code)]

pub mod adaptor;
pub mod amount;
pub mod hash;
pub mod hash_to_point;
pub mod kdf;
pub mod key;
pub mod limbs;
pub mod pq;
pub mod scalar;

pub use amount::{Amount, ATOMIC_PER_COIN, DECIMALS};
pub use hash::{blake2b_512, domain_separated_sha3_256, sha3_256};
pub use hash_to_point::{hash_to_ristretto, ristretto_from_uniform_bytes};
pub use key::{PublicKey, SecretKey, Signature};
pub use limbs::{amounts_balance, limbs_balance, AmountLimbs, LIMB_BASE};
