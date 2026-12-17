//! SCS Coin wallet key handling.
//!
//! **Private testnet and local development only. Not audited.** There is no
//! mainnet configuration, and this crate must not hold real funds.
//!
//! What is here:
//!
//! - [`seed`]: the 32-byte master seed, and derivation of every key from it.
//! - [`keys`]: the ML-KEM-768 receive keys, ML-DSA-65 approval keys, the
//!   in-pool spend seed, its provisional expansion to `sk`, `nk` and an
//!   incoming ML-KEM seed (B-N7, not yet Finnian's decision), a cold-device
//!   approval of a 32-byte spend sighash, and a wallet fingerprint.
//! - [`keystore`]: the seed sealed under a passphrase (Argon2id and
//!   XChaCha20-Poly1305), with a strict, versioned byte format.
//! - [`fs`]: atomic, owner-only keystore files.
//! - [`backup`]: export, verify, restore and passphrase change.
//! - [`scan`]: trial decryption of a provisional note ciphertext. The indexed
//!   receive key and the spend-seed incoming key are different keys. The KDF,
//!   AEAD and note format are provisional, pending Finnian's decision (ADR
//!   0010 does not specify them). The spend-seed map is provisional, pending
//!   Finnian's decision on B-N7.
//!
//! What is not: addresses, transaction building, proving, and any network
//! or RPC code.
//!
//! # Secret handling
//!
//! - Every secret lives in a type that zeroizes on drop: the seed, derived
//!   seeds, the Argon2id key and its working memory, and decrypted payloads.
//! - No secret type is `Clone`, and every `Debug` impl prints a redacted
//!   marker.
//! - Expanded secret keys are rebuilt from the seed when needed and dropped
//!   after use. Only the 32-byte seed is ever stored, and only encrypted.
//! - A wrong passphrase and a tampered file give the same error.
//!
//! Zeroizing is best effort. It clears the buffers this crate owns. It does
//! not clear copies the compiler or the operating system made (registers,
//! moved stack frames, swap, core dumps). Run a wallet with swap encrypted
//! and core dumps off.

#![forbid(unsafe_code)]

pub mod backup;
mod error;
pub mod fs;
pub mod keys;
pub mod keystore;
mod scan;
pub mod seed;

pub use error::WalletError;
pub use keys::{verify_approval, Fingerprint, WalletKeys, COLD_APPROVAL_CONTEXT, SIGHASH_LEN};
pub use keystore::{KdfParams, Keystore, Passphrase};
pub use seed::MasterSeed;
