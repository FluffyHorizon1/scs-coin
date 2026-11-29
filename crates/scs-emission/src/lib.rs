//! Integer reference implementation of the SCS Coin emission schedule.
//!
//! Amounts are `u128` atomic units. One coin is `10^15` atomic units.
//! Arithmetic is checked and does not use floating point.
//!
//! The tail is [`params::TAIL_EMISSION_ATOMIC`]: 0.3 coins per block, decided
//! by Finnian on 29 Nov 2026 at 22:03 GMT. There is no second tail value and
//! no switch that turns the tail off.
//!
//! This crate defines the private testnet only. It has no mainnet genesis
//! and no mainnet network id.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod atomic;
pub mod genesis;
pub mod network;
pub mod params;
pub mod schedule;
pub mod vectors;

pub use atomic::Atomic;
pub use genesis::{fake_treasury_spend_key, TestnetGenesis, TreasurySpendKey};
pub use network::Network;
pub use params::TAIL_EMISSION_STATUS;
pub use schedule::{EmissionError, Schedule};
