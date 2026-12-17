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
//! - [`pow`]: whether a 32-byte hash is at most a target. The hash is a
//!   little-endian integer. RandomX itself is in `scs-miner`.
//!
//! The devnet modules are local development only. Their layout is not settled
//! consensus (`docs/follow-ups.md`):
//!
//! - [`header`]: a version-1 header and the hashing blob a miner grinds.
//! - [`chain`]: an in-memory chain of those headers. Rollback goes only as
//!   far as a caller-supplied depth. **That depth is PROVISIONAL, pending
//!   Finnian's decision on B-N6.**
//! - [`shielded`]: that chain and the shielded ledger, rolled back under
//!   the same depth. A failure restores both.
//! - [`config`]: devnet configuration. The proof-of-work compare is
//!   [`pow::meets_target`] (`le-at-most`). **PROVISIONAL, pending Finnian's
//!   decision on B-N5.** There is no big-endian alternative.
//! - [`rpc`]: a loopback HTTP server that serves a header and takes a solved
//!   one. It recomputes the proof-of-work hash through [`rpc::HeaderHasher`]
//!   after the cheap checks. RandomX lives in `scs-miner`, which implements
//!   that trait. The server also checks that `Host` is a loopback name.
//!
//! Standard and burn transactions are still refused. A devnet block body may
//! carry shielded transactions (PQC M2): their nullifiers, commitments, and
//! anchors are applied with the header, and proofs are not checked.
//! **That body is PROVISIONAL B-N19.** [`store`] keeps the chain next to the
//! ledger journal. **That store is PROVISIONAL.** [`sync`] is the header
//! tree, locator, orphan pool, and reorg planner for headers-first download.
//! **Fork choice is PROVISIONAL B-N18. The reorg limit is PROVISIONAL B-N6.**
//! The peer runtime is `scs-p2p`. This crate does not link RandomX or tokio.
//!
//! Private testnet and local development only.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

pub mod asert;
pub mod bind;
pub mod body;
pub mod chain;
pub mod config;
pub mod context;
pub mod header;
pub mod pow;
pub mod rpc;
pub mod shielded;
pub mod store;
pub mod supply;
pub mod sync;
pub mod timestamp;
pub mod tx;
pub mod uint256;

pub use body::{BlockBody, BodyError, ShieldedTx, BLOCK_SIZE_CAP, MAX_TXS_PER_BLOCK};
pub use chain::{
    devnet_coinbase, devnet_params_digest, genesis_block_id, BlockTemplate, Chain, ChainError,
    ChainParams, DevnetParamsId,
};
pub use config::{ConfigError, DevnetConfig};
pub use header::{
    block_id, tx_root_v2, BlockHeader, HeaderError, DEVNET_HEADER_VERSION, HEADER_LEN,
    NONCE_OFFSET, TX_ROOT_V2_DOMAIN,
};
pub use rpc::{parse_solved_submission, spend_reply, DevnetChain, DevnetServer, HeaderHasher};
pub use scs_ledger::{Nullifier, TreeHasher};
pub use shielded::{
    rollback_together, rollback_together_with_store, DevnetState, DevnetStateError,
    ProvisionalDevnetTree,
};
pub use store::{ChainStoreError, DevnetDisk};

pub use asert::{Anchor, Asert, AsertError, AsertParams};
pub use bind::{classify_ip, devnet_p2p_may_use, AddrClass, DEFAULT_P2P_PORT};
pub use context::{BlockTime, ChainContext, ContextError};
pub use pow::{meets_target, BoxedHasher, HASH_ORDER};
pub use supply::{BlockSupply, CoinbaseFeeRule, SupplyError, SupplyLedger};
pub use sync::{
    block_work, HeaderAdmit, Ingest, OrphanPool, SyncEngine, SyncError, SyncPhase, HEADER_BATCH,
    ORPHAN_MAX_BLOCKS, ORPHAN_MAX_BYTES, ORPHAN_MAX_PER_PEER,
};
pub use timestamp::TimestampError;
pub use tx::{shielded_txid, CoinbaseOutput, CoinbaseTx, Extra, TxError, TxType};
pub use uint256::U256;
