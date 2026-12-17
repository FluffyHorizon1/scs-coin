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
//!
//! `docs/specs/consensus-parameters.md`, `docs/specs/emission.md` and
//! `docs/specs/tx-format.md` state the rules. Arithmetic is integer only.
//!
//! This is not a node yet. There is no block format here, and standard and
//! burn transactions are refused, not checked. There is no proof-of-work
//! hash, no signature or range-proof verification, no storage, and no
//! networking. Those are later milestones.
//!
//! Private testnet and local development only. There is no mainnet.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod asert;
pub mod context;
pub mod supply;
pub mod timestamp;
pub mod tx;
pub mod uint256;

pub use asert::{Anchor, Asert, AsertError, AsertParams};
pub use context::{BlockTime, ChainContext, ContextError};
pub use supply::{BlockSupply, CoinbaseFeeRule, SupplyError, SupplyLedger};
pub use timestamp::TimestampError;
pub use tx::{CoinbaseOutput, CoinbaseTx, Extra, TxError, TxType};
pub use uint256::U256;
