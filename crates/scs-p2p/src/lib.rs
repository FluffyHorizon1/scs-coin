//! Devnet peer transport.
//!
//! **Private testnet and local development only. PQC M2.** There is no
//! mainnet network. This crate does not link RandomX, `scs-miner`, or CMake.
//!
//! The session is plaintext on the private devnet. [`transport::Transport`]
//! is the seam a later post-quantum hybrid handshake would fill.
//! **PROVISIONAL B-N14 and B-N15.**
//!
//! B-N14 through B-N23 stay provisional. The constants this crate uses are
//! named in [`config`] and in `docs/adr/0012-p2p-transport.md`. **B-N18** is
//! the provisional fork choice in `scs-node`: most cumulative work, and a
//! tie keeps the first-seen tip. B-N20, B-N21, and B-N23 have no value here.
//! [`sync`] schedules headers-first initial block download.

#![forbid(unsafe_code)]

pub mod config;
pub mod frame;
pub mod msg;
pub mod node;
pub mod relay;
pub mod sync;
pub mod transport;

pub use config::{P2pConfig, P2pError};
pub use node::{Disconnect, Node, PeerView};
pub use relay::{KNOWN_CAP, POW_BUDGET, POW_REFILL_PER_SEC, REJECTED_CAP};
pub use sync::{ChainSync, SyncDrive, DOWNLOAD_PER_PEER, DOWNLOAD_WINDOW};
pub use transport::{Plaintext, Transport};
