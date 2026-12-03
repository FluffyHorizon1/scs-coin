//! Consensus rules of the SCS Coin node that need no private-transaction
//! cryptography.
//!
//! - [`asert`]: the difficulty rule, `aserti3-2d` over full 256-bit targets.
//! - [`timestamp`]: median time past and the future-time limit.
//! - [`context`]: the chain so far, as those two rules see it.
//! - [`supply`]: the running check of coinbase amounts and issuance against
//!   the emission schedule.
//! - [`uint256`]: the 256-bit integer a target is.
//!
//! `docs/specs/consensus-parameters.md` and `docs/specs/emission.md` state
//! the rules. Arithmetic is integer only.
//!
//! This is not a node yet. There is no block or transaction format here, no
//! proof-of-work hash, no signature or range-proof verification, no storage,
//! and no networking. Those are later milestones.
//!
//! Private testnet and local development only. There is no mainnet.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod asert;
pub mod context;
pub mod supply;
pub mod timestamp;
pub mod uint256;

pub use asert::{Anchor, Asert, AsertError, AsertParams};
pub use context::{BlockTime, ChainContext, ContextError};
pub use supply::{BlockSupply, SupplyError, SupplyLedger};
pub use timestamp::TimestampError;
pub use uint256::U256;
