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
//! named in [`config`] and in `docs/adr/0012-p2p-transport.md`. B-N18, B-N20,
//! B-N21, and B-N23 have no value here.

#![forbid(unsafe_code)]

pub mod config;
pub mod frame;
pub mod msg;
pub mod node;
pub mod transport;

pub use config::{P2pConfig, P2pError};
pub use node::{Disconnect, Node, PeerView};
pub use transport::{Plaintext, Transport};
