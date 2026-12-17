//! Peer configuration.
//!
//! Defaults are **PROVISIONAL B-N14, B-N16, and B-N22**. A public address
//! is refused here and again when a socket is accepted or connected.
//! Private testnet only.

use std::net::SocketAddr;
use std::time::Duration;

use scs_emission::network::TESTNET_NETWORK_ID;
use scs_node::{devnet_p2p_may_use, DEFAULT_P2P_PORT};

/// Why a peer configuration was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pError {
    /// A bind or dial address is not allowed.
    Address(String),
    /// The listener could not be bound.
    Bind(String),
    /// The runtime could not start.
    Runtime(String),
    /// `ping_interval` is not shorter than `read_idle`.
    PingIdle,
}

impl std::fmt::Display for P2pError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(addr) => write!(f, "refusing devnet address {addr}"),
            Self::Bind(err) => write!(f, "could not bind the devnet listener: {err}"),
            Self::Runtime(err) => write!(f, "could not start the peer runtime: {err}"),
            Self::PingIdle => {
                f.write_str("ping_interval must be shorter than read_idle so a quiet peer is pinged before it is dropped")
            }
        }
    }
}

impl std::error::Error for P2pError {}

/// How one devnet node speaks to its peers.
#[derive(Clone, Debug)]
pub struct P2pConfig {
    /// Local listener. Default shape is `127.0.0.1:18340`.
    pub listen: SocketAddr,
    /// Static peers to dial.
    pub peers: Vec<SocketAddr>,
    /// RFC 1918 and IPv6 ULA, in addition to loopback. **PROVISIONAL B-N16.**
    pub allow_private_lan: bool,
    /// Simultaneous outbound connections. **PROVISIONAL.** Default 4.
    pub outbound_slots: usize,
    /// Simultaneous inbound connections. **PROVISIONAL.** Default 8.
    pub inbound_cap: usize,
    /// Tokio worker threads. **PROVISIONAL B-N14.** Default 2.
    pub workers: usize,
    /// How long the version exchange may take. Default 10s.
    pub handshake_timeout: Duration,
    /// A frame that has started must finish within this long. Default 30s.
    pub read_idle: Duration,
    /// One write. Default 10s.
    pub write_timeout: Duration,
    /// Ping period. Default 60s.
    pub ping_interval: Duration,
    /// First reconnect wait. It doubles up to 60s.
    pub reconnect_base: Duration,
    /// Genesis block id this node requires.
    pub genesis_id: [u8; 32],
    /// Tip height advertised in `Version`.
    pub best_height: u64,
    /// Provisional cumulative work, 32 big-endian bytes.
    pub best_work: [u8; 32],
    /// Process nonce. Zero asks the node to pick one.
    pub nonce: u64,
    /// [`scs_node::devnet_params_digest`]. Peers must send the same bytes.
    pub params_digest: [u8; 32],
    /// Proof-of-work hashes one peer may cause before it is disconnected.
    ///
    /// **PROVISIONAL.** Not a consensus parameter. The relay path spends one
    /// token before `HeaderHasher` and refills [`crate::POW_REFILL_PER_SEC`]
    /// tokens per second, up to this burst.
    pub pow_verify_budget: u32,
}

impl P2pConfig {
    /// Loopback listener on [`DEFAULT_P2P_PORT`] plus `index`, no peers.
    ///
    /// # Errors
    ///
    /// The port is not loopback. The default is.
    pub fn devnet(index: u16, genesis_id: [u8; 32]) -> Result<Self, P2pError> {
        let port = DEFAULT_P2P_PORT.saturating_add(index);
        let listen = SocketAddr::from(([127, 0, 0, 1], port));
        Ok(Self {
            listen,
            peers: Vec::new(),
            allow_private_lan: false,
            outbound_slots: 4,
            inbound_cap: 8,
            workers: 2,
            handshake_timeout: Duration::from_secs(10),
            read_idle: Duration::from_secs(30),
            write_timeout: Duration::from_secs(10),
            // Shorter than read_idle. A quiet honest peer must be pinged
            // before the idle deadline, or the two sides drop each other.
            ping_interval: Duration::from_secs(10),
            reconnect_base: Duration::from_secs(1),
            genesis_id,
            best_height: 0,
            best_work: [0; 32],
            nonce: 0,
            params_digest: [0; 32],
            pow_verify_budget: crate::POW_BUDGET,
        })
    }

    /// Refuse any address the devnet policy does not allow.
    ///
    /// # Errors
    ///
    /// [`P2pError::Address`] for a public address, or for a private LAN
    /// address when [`Self::allow_private_lan`] is false.
    pub fn check(&self) -> Result<(), P2pError> {
        check_addr(self.listen, self.allow_private_lan)?;
        for peer in &self.peers {
            check_addr(*peer, self.allow_private_lan)?;
        }
        if self.network_id() != TESTNET_NETWORK_ID {
            return Err(P2pError::Address(self.network_id().to_string()));
        }
        if self.ping_interval >= self.read_idle {
            return Err(P2pError::PingIdle);
        }
        Ok(())
    }

    /// The only network id this crate dials.
    #[must_use]
    pub fn network_id(&self) -> &'static str {
        TESTNET_NETWORK_ID
    }
}

pub(crate) fn check_addr(addr: SocketAddr, allow_private_lan: bool) -> Result<(), P2pError> {
    if devnet_p2p_may_use(addr.ip(), allow_private_lan) {
        Ok(())
    } else {
        Err(P2pError::Address(addr.to_string()))
    }
}
