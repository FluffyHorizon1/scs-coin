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
//! [`encrypted_amount`] stores the amount as 16 little-endian bytes XORed
//! with a caller-supplied mask. It does not derive that mask.
//!
//! # Range proofs and CLSAG
//!
//! The provisional range proof for an [`Amount`] is one aggregated 64-bit
//! Bulletproofs+ over both limbs (ADR 0008). [`range_proof::AmountRangeProof`]
//! is uninhabited until that prover is linked. This crate does not implement
//! Bulletproofs+ and does not fork `monero-oxide`.
//!
//! `monero-clsag` and `monero-bulletproofs` 0.1.0 are MIT, and they passed
//! the licence allow-list. They are not dependencies: that release line pulls
//! RUSTSEC-2026-0387 (`crypto-bigint` 0.5) and RUSTSEC-2026-0620
//! (`curve25519-dalek` 4.x on x86_64). [`clsag::ClsagSignature`] and
//! [`range_proof::BulletproofsPlus`] are uninhabited until a release clears
//! both advisories. See those modules.

#![forbid(unsafe_code)]

pub mod adaptor;
pub mod amount;
pub mod balance;
pub mod clsag;
pub mod domains;
pub mod encrypted_amount;
pub mod hash;
pub mod hash_to_point;
pub mod key;
pub mod key_image;
pub mod limbs;
pub mod output_derivation;
pub mod points;
pub mod range_proof;

pub use amount::{Amount, ATOMIC_PER_COIN, DECIMALS};
pub use balance::{
    commit, group_balance_holds, limb_commitments_match, split_blinding, MAX_AGGREGATED_LIMBS,
    MAX_CONFIDENTIAL_OUTPUTS, MONERO_H,
};
pub use clsag::{clsag_message, verify as verify_clsag, ClsagError, ClsagSignature};
pub use encrypted_amount::{
    amount_mask, commitment_blinding, encrypt_amount, open_amount, OpenError, ENCRYPTED_AMOUNT_LEN,
};
pub use hash::{blake2b_256, blake2b_512, domain_separated_sha3_256, keccak_256, sha3_256};
pub use hash_to_point::{hash_to_ristretto, ristretto_from_uniform_bytes};
pub use key::{PublicKey, SecretKey, Signature};
pub use key_image::{key_image, KeyImageError};
pub use limbs::{amounts_balance, limbs_balance, AmountLimbs, LIMB_BASE};
pub use output_derivation::{
    derive_public_key, derive_view_tag, hash_to_scalar, subaddress_scalar, subaddress_spend_public,
};
pub use points::{validate_tx_point, PointError};
pub use range_proof::{
    amount_range_proof, prove_bulletproofs_plus, AmountRangeProof, AmountRangeProofError,
    BulletproofsPlus, BulletproofsPlusError,
};
