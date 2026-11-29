//! Testnet genesis record: one public 1.6M output to a placeholder treasury key.
//!
//! The record is the M1 preimage of that output. The consensus block header
//! hash is defined with the header format, which is a later milestone.
//! This module builds the private testnet record only.

use crate::atomic::Atomic;
use crate::network::{Network, TESTNET_MAGIC};
use crate::params::PREMINE;
use crate::schedule::{EmissionError, Schedule};

/// ASCII tag at the start of [`TestnetGenesis::canonical_record`].
pub const GENESIS_RECORD_PREFIX: &[u8] = b"SCS-TESTNET-GENESIS-v1";

/// Public spend-key bytes for the treasury output.
///
/// On this testnet the bytes are a placeholder. They are not a secret, not a
/// scalar, and not an ed25519 point. A FROST group key replaces them if a
/// testnet is ever funded. Threshold and holders are undecided.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreasurySpendKey([u8; 32]);

impl TreasurySpendKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl std::fmt::Debug for TreasurySpendKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TreasurySpendKey(")?;
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        write!(f, ")")
    }
}

/// Committed placeholder. The bytes are the ASCII sentence
/// `TESTNET-PLACEHOLDER-NOT-A-KEY!!!`. They are not a secret.
pub const TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER: TreasurySpendKey =
    TreasurySpendKey(*b"TESTNET-PLACEHOLDER-NOT-A-KEY!!!");

const _: () = assert!(TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER.as_bytes().len() == 32);

/// Build a 32-byte placeholder from `label`.
///
/// The result starts with `FAKEKEY!`, copies at most 23 label bytes, and sets
/// the last byte to `0xFF`. This is a fixture, not a key-derivation function.
pub fn fake_treasury_spend_key(label: &[u8]) -> TreasurySpendKey {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(b"FAKEKEY!");
    let take = label.len().min(23);
    bytes[8..8 + take].copy_from_slice(&label[..take]);
    bytes[31] = 0xFF;
    TreasurySpendKey(bytes)
}

/// Genesis output. The amount is public cleartext.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicCoinbaseOutput {
    pub amount: Atomic,
    pub treasury_spend_key: TreasurySpendKey,
}

/// Private-testnet genesis. Height 0, public pre-mine, no PoW subsidy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TestnetGenesis {
    pub network: Network,
    pub height: u64,
    pub output: PublicCoinbaseOutput,
    pub pow_subsidy: Atomic,
}

impl TestnetGenesis {
    pub fn build(treasury_spend_key: TreasurySpendKey) -> Self {
        Self {
            network: Network::Testnet,
            height: 0,
            output: PublicCoinbaseOutput {
                amount: PREMINE,
                treasury_spend_key,
            },
            pow_subsidy: Atomic::ZERO,
        }
    }

    pub fn with_placeholder_treasury() -> Self {
        Self::build(TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER)
    }

    /// Check the record against the emission schedule at height 0.
    pub fn check_emission(self, schedule: Schedule) -> Result<(), EmissionError> {
        schedule.check_coinbase(self.height, self.output.amount, Atomic::ZERO)?;
        schedule.check_issued(self.height, self.output.amount)?;
        if self.pow_subsidy != Atomic::ZERO {
            return Err(EmissionError::CoinbaseMismatch {
                height: self.height,
                expected: Atomic::ZERO,
                actual: self.pow_subsidy,
            });
        }
        Ok(())
    }

    /// Canonical preimage. Little-endian integers, 98 bytes.
    ///
    /// ```text
    ///  0..22   ASCII "SCS-TESTNET-GENESIS-v1"
    /// 22..26   testnet magic
    /// 26..34   height, u64 le
    /// 34..50   public amount, u128 le
    /// 50..66   PoW subsidy, u128 le
    /// 66..98   treasury spend-key bytes
    /// ```
    pub fn canonical_record(self) -> Vec<u8> {
        let mut record = Vec::with_capacity(98);
        record.extend_from_slice(GENESIS_RECORD_PREFIX);
        record.extend_from_slice(&self.network.magic());
        record.extend_from_slice(&self.height.to_le_bytes());
        record.extend_from_slice(&self.output.amount.get().to_le_bytes());
        record.extend_from_slice(&self.pow_subsidy.get().to_le_bytes());
        record.extend_from_slice(&self.output.treasury_spend_key.as_bytes());
        record
    }
}

/// Layout check used by tests and by anything that re-reads a record.
pub fn record_magic_matches_testnet(record: &[u8]) -> bool {
    record.len() >= 26 && record[22..26] == TESTNET_MAGIC
}
