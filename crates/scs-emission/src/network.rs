//! Private-testnet identifiers and the difficulty parameters the consensus doc fixes.
//!
//! There is one network variant. A mainnet id, magic, or address prefix is not defined.

/// Chain identity. The only variant is the private testnet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Testnet,
}

impl Network {
    pub const fn id(self) -> &'static str {
        match self {
            Self::Testnet => TESTNET_NETWORK_ID,
        }
    }

    pub const fn magic(self) -> [u8; 4] {
        match self {
            Self::Testnet => TESTNET_MAGIC,
        }
    }
}

/// P2P and genesis domain string for the private testnet.
pub const TESTNET_NETWORK_ID: &str = "scs-testnet-1";

/// Four-byte P2P magic for the private testnet: ASCII `SCTN`.
pub const TESTNET_MAGIC: [u8; 4] = [0x53, 0x43, 0x54, 0x4E];

/// 16-bit address version tags for the private testnet.
///
/// They are wider than Monero's single-byte tags so a testnet address cannot
/// decode as a Monero address. Base58 encoding belongs to the wallet milestone.
pub const TESTNET_ADDRESS_STANDARD: u16 = 0x5311;
pub const TESTNET_ADDRESS_SUBADDRESS: u16 = 0x5312;
pub const TESTNET_ADDRESS_INTEGRATED: u16 = 0x5313;

/// Blocks before a coinbase output can be spent. It enters the tree one block earlier.
///
/// **PROVISIONAL, pending Finnian's decision.** 60 is Monero's window and
/// the figure in `docs/specs/consensus-parameters.md`.
/// `docs/specs/tx-format.md` still treats the window as unaccepted. The
/// ledger's `LedgerParams::coinbase_maturity` defaults to this constant.
/// See `docs/specs/consensus-parameters.md`.
pub const COINBASE_MATURITY_BLOCKS: u64 = 60;

/// ASERT half-life in seconds. This is the aserti3-2d value (two days of wall time).
pub const ASERT_HALF_LIFE_SECONDS: u64 = 172_800;

/// Number of prior timestamps in the median-time-past sample.
pub const MEDIAN_TIME_PAST_BLOCKS: u64 = 11;

/// Maximum timestamp lead over the node's clock, in seconds.
pub const FUTURE_TIME_LIMIT_SECONDS: u64 = 7_200;

/// Window for the LWMA fallback. ASERT is the active algorithm.
pub const LWMA_WINDOW: u64 = 60;

/// RandomX key-mode string for the private testnet.
///
/// This is a public domain separator, not a secret. There is no mainnet key.
pub const RANDOMX_TESTNET_KEY: &str = "scs-testnet-v1";

/// Easiest 256-bit PoW target, hex, for testnet iteration.
pub const TESTNET_TRIVIAL_TARGET_HEX: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

pub use crate::params::BLOCK_TIME_SECONDS;

const _: () = assert!(COINBASE_MATURITY_BLOCKS == 60);
const _: () = assert!(ASERT_HALF_LIFE_SECONDS == 2 * 24 * 60 * 60);
const _: () = assert!(FUTURE_TIME_LIMIT_SECONDS == 2 * 60 * 60);
const _: () = assert!(TESTNET_ADDRESS_STANDARD != TESTNET_ADDRESS_SUBADDRESS);
const _: () = assert!(TESTNET_ADDRESS_STANDARD != TESTNET_ADDRESS_INTEGRATED);
const _: () = assert!(TESTNET_ADDRESS_SUBADDRESS != TESTNET_ADDRESS_INTEGRATED);
