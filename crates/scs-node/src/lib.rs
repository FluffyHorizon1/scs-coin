//! Consensus rules, and a single-node devnet that uses them.
//!
//! The consensus modules need no private-transaction cryptography:
//!
//! - [`asert`]: the difficulty rule, `aserti3-2d` over full 256-bit targets.
//! - [`timestamp`]: median time past and the future-time limit.
//! - [`context`]: the chain so far, as those two rules see it.
//! - [`supply`]: the running check of coinbase amounts and issuance against
//!   the emission schedule.
//! - [`tx`]: version-1 coinbase transactions, and the transaction ids.
//! - [`uint256`]: the 256-bit integer a target is.
//!
//! The devnet modules are local development only. Their layout and the
//! hash-compare rule are not settled consensus (`docs/follow-ups.md`):
//!
//! - [`header`]: a version-1 header and the hashing blob a miner grinds.
//! - [`chain`]: an in-memory chain of those headers.
//! - [`config`]: devnet configuration. The hash-compare rule has no default.
//! - [`rpc`]: a loopback HTTP server that serves a job file and takes a solved header.
//!
//! [`TargetRule`] is the miner's job-file rule, re-exported so a template and
//! a miner cannot disagree about its name. It has no default.
//!
//! Standard and burn transactions are still refused. There is no shielded
//! transfer, no persistence, and no peer-to-peer network.
//!
//! Private testnet and local development only. There is no mainnet.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod asert;
pub mod chain;
pub mod config;
pub mod context;
pub mod header;
pub mod rpc;
pub mod supply;
pub mod timestamp;
pub mod tx;
pub mod uint256;

pub use chain::{BlockTemplate, Chain, ChainError, ChainParams};
pub use config::{ConfigError, DevnetConfig};
pub use header::{BlockHeader, HeaderError, DEVNET_HEADER_VERSION, HEADER_LEN, NONCE_OFFSET};
pub use rpc::{DevnetServer, HeaderHasher, RandomXHeaderHasher};
pub use scs_miner::job::TargetRule;

pub use asert::{Anchor, Asert, AsertError, AsertParams};
pub use context::{BlockTime, ChainContext, ContextError};
pub use supply::{BlockSupply, SupplyError, SupplyLedger};
pub use timestamp::TimestampError;
pub use tx::{CoinbaseOutput, CoinbaseTx, Extra, TxError, TxType};
pub use uint256::U256;
