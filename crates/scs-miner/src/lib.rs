//! Mining setup for the SCS Coin private testnet.
//!
//! This crate is the `scs-miner` program and the pieces it is built from:
//!
//! - [`hardware`] reads the CPUs, memory, large pages, L3 cache, and AES
//!   support. [`plan`] turns that into a thread count and RandomX mode.
//! - [`config`] reads and writes the miner's configuration file.
//! - [`pow`] wraps RandomX (through `randomx-rs`, over tevador/RandomX) with
//!   the testnet key and checks it against RandomX's published vectors.
//! - [`job`] is a block-format-agnostic mining job: a hashing blob, the nonce
//!   position, a target, and the rule that compares a hash with the target.
//! - [`search`] runs the nonce search and the benchmark across threads.
//!
//! # What this is not
//!
//! This program does not open a network connection and pays no one. It mines
//! job files. The devnet node serves those files on localhost; fetching one
//! is a separate step (`docs/mining.md`). How a RandomX hash is compared
//! with a target is an open consensus decision, so a job has to name the
//! rule; there is no default.
//! `docs/mining.md` lists every open decision this program touches.
//!
//! Private testnet and local development only. There is no mainnet network,
//! key, or genesis, and testnet coins have no value.

#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod hardware;
pub mod hex;
pub mod job;
pub mod plan;
pub mod pow;
pub mod search;
