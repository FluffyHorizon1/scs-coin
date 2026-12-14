//! Consensus rules of the SCS Coin node that need no private-transaction
//! cryptography.
//!
//! - [`asert`]: the difficulty rule, `aserti3-2d` over full 256-bit targets.
//! - [`timestamp`]: median time past and the future-time limit.
//! - [`context`]: the chain so far, as those two rules see it.
//! - [`supply`]: the running check of coinbase amounts and issuance against
//!   the emission schedule.
//! - [`tx`]: version-1 coinbase transactions, and the transaction ids.
//! - [`uint256`]: the 256-bit integer a target is.
//! - [`pow`]: whether a 32-byte hash is at most a target. The byte order is
//!   a caller choice. RandomX itself is in `scs-miner`.
//!
//! `docs/specs/consensus-parameters.md`, `docs/specs/emission.md` and
//! `docs/specs/tx-format.md` state the rules. Arithmetic is integer only.
//!
//! This is not a node yet. There is no block format here, and standard and
//! burn transactions are refused, not checked. There is no RandomX hash
//! (that is `scs-miner`), no signature or range-proof verification, no
//! storage, and no networking. [`pow`] compares a hash with a target once
//! the caller has chosen the byte order. A header and a fork-choice rule
//! are later work.
//!
//! Private testnet and local development only.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod asert;
pub mod context;
pub mod pow;
pub mod supply;
pub mod timestamp;
pub mod tx;
pub mod uint256;

pub use asert::{Anchor, Asert, AsertError, AsertParams};
pub use context::{BlockTime, ChainContext, ContextError};
pub use pow::{meets_target, HashOrder};
pub use supply::{BlockSupply, SupplyError, SupplyLedger};
pub use timestamp::TimestampError;
pub use tx::{CoinbaseOutput, CoinbaseTx, Extra, TxError, TxType};
pub use uint256::U256;
