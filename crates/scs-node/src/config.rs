//! Devnet configuration.
//!
//! Private testnet only. There is no mainnet network id and this parser
//! refuses any other network name.
//!
//! `hash_compare` must be `le-at-most` ([`crate::HASH_ORDER`]). That reading
//! is **PROVISIONAL, pending Finnian's decision on B-N5.** Omitting it, or
//! naming any other order, does not start. See `docs/follow-ups.md`.
//!
//! PQC M2-0b: a multi-node config must set `genesis_timestamp`. The process
//! clock is used only when `single_node = true`. `genesis_id` is the genesis
//! block id, so two processes with the same timestamp derive the same chain.

use core::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;

use scs_emission::network::TESTNET_NETWORK_ID;

use crate::pow::HASH_ORDER;

/// Loopback address used when a config file omits `listen`.
///
/// Operational only. A non-loopback address is refused. Not a consensus
/// parameter.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:18332";

/// A parsed devnet configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetConfig {
    listen: SocketAddr,
    genesis_timestamp: Option<u64>,
    /// Process-clock genesis is allowed only when this is set.
    single_node: bool,
    /// Optional devnet peer listener. **PROVISIONAL B-N16 / B-N22.**
    p2p_listen: Option<SocketAddr>,
    /// Static peers. **PROVISIONAL B-N17.** No address gossip.
    p2p_peers: Vec<SocketAddr>,
    /// RFC 1918 and IPv6 ULA. **PROVISIONAL B-N16.**
    allow_private_lan: bool,
    /// Chain file and ledger journal. Absent keeps the chain in memory.
    data_dir: Option<PathBuf>,
}

/// Why a configuration could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigError {
    /// `hash_compare` was omitted. There is no default.
    MissingHashCompare,
    /// A required field other than the hash-compare rule was omitted.
    Missing(&'static str),
    /// A field was present twice.
    Duplicate(&'static str),
    /// A line was not `key = value`.
    NotAKey,
    /// `network` was not the private testnet id.
    Network,
    /// `hash_compare` was not one of the two open-rule names.
    HashCompare,
    /// `genesis_timestamp` was not a non-negative integer.
    Timestamp,
    /// `single_node` was not `true` or `false`.
    SingleNode,
    /// A multi-node config omitted `genesis_timestamp`.
    MissingGenesisTimestamp,
    /// `listen` was not a loopback socket address.
    Listen,
    /// The file named a key this program does not know.
    UnknownKey,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHashCompare => f.write_str(
                "hash_compare is not set. The provisional little-endian compare is \"le-at-most\" \
                 (B-N5). There is no default. See docs/follow-ups.md",
            ),
            Self::Missing(field) => write!(f, "{field} is required"),
            Self::Duplicate(field) => write!(f, "{field} is set twice"),
            Self::NotAKey => f.write_str("a line is not 'key = value'"),
            Self::Network => write!(
                f,
                "network must be {TESTNET_NETWORK_ID:?}; this program has no mainnet"
            ),
            Self::HashCompare => {
                f.write_str("hash_compare must be \"le-at-most\"; other orders are refused")
            }
            Self::Timestamp => f.write_str("genesis_timestamp must be a non-negative integer"),
            Self::SingleNode => f.write_str("single_node must be true or false"),
            Self::MissingGenesisTimestamp => f.write_str(
                "genesis_timestamp is required unless single_node = true. \
                 Two nodes need the same timestamp to share a genesis_id (PQC M2)",
            ),
            Self::Listen => {
                f.write_str("listen must be a loopback address, for example \"127.0.0.1:18332\"")
            }
            Self::UnknownKey => {
                f.write_str("the configuration has a key this program does not know")
            }
        }
    }
}

impl std::error::Error for ConfigError {}

impl DevnetConfig {
    /// Parse a devnet config file.
    ///
    /// Blank lines and full-line `#` comments are ignored. Unknown keys are
    /// refused. `hash_compare` is required.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let mut network = None;
        let mut hash_compare = None;
        let mut listen = None;
        let mut genesis_timestamp = None;
        let mut single_node = None;
        let mut p2p_listen = None;
        let mut p2p_peers = Vec::new();
        let mut allow_private_lan = None;
        let mut data_dir = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(ConfigError::NotAKey)?;
            let key = key.trim();
            let value = value.trim();
            match key {
                "network" => assign(&mut network, "network", unquote(value)?)?,
                "hash_compare" => assign(&mut hash_compare, "hash_compare", unquote(value)?)?,
                "listen" => assign(&mut listen, "listen", unquote(value)?)?,
                "genesis_timestamp" => {
                    assign(
                        &mut genesis_timestamp,
                        "genesis_timestamp",
                        parse_timestamp(value)?,
                    )?;
                }
                "single_node" => {
                    assign(&mut single_node, "single_node", parse_bool(value)?)?;
                }
                "allow_private_lan" => {
                    assign(
                        &mut allow_private_lan,
                        "allow_private_lan",
                        parse_bool(value)?,
                    )?;
                }
                "p2p_listen" => {
                    assign(&mut p2p_listen, "p2p_listen", parse_p2p(value)?)?;
                }
                "p2p_peer" => p2p_peers.push(parse_p2p(value)?),
                "data_dir" => {
                    assign(&mut data_dir, "data_dir", PathBuf::from(unquote(value)?))?;
                }
                _ => return Err(ConfigError::UnknownKey),
            }
        }
        let network = network.ok_or(ConfigError::Missing("network"))?;
        if network != TESTNET_NETWORK_ID {
            return Err(ConfigError::Network);
        }
        let hash_compare = hash_compare.ok_or(ConfigError::MissingHashCompare)?;
        if hash_compare != HASH_ORDER {
            return Err(ConfigError::HashCompare);
        }
        let listen = match listen {
            Some(text) => parse_listen(&text)?,
            None => parse_listen(DEFAULT_LISTEN)?,
        };
        let single_node = single_node.unwrap_or(false);
        if genesis_timestamp.is_none() && !single_node {
            return Err(ConfigError::MissingGenesisTimestamp);
        }
        let allow_private_lan = allow_private_lan.unwrap_or(false);
        if let Some(addr) = p2p_listen {
            check_p2p(addr, allow_private_lan)?;
        }
        for addr in &p2p_peers {
            check_p2p(*addr, allow_private_lan)?;
        }
        if genesis_timestamp.is_none() && (p2p_listen.is_some() || !p2p_peers.is_empty()) {
            return Err(ConfigError::MissingGenesisTimestamp);
        }
        Ok(Self {
            listen,
            genesis_timestamp,
            single_node,
            p2p_listen,
            p2p_peers,
            allow_private_lan,
            data_dir,
        })
    }

    /// The compare this config acknowledged: [`HASH_ORDER`].
    #[must_use]
    pub fn hash_compare(&self) -> &'static str {
        HASH_ORDER
    }

    /// Where the RPC listens. Always a loopback address.
    #[must_use]
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Genesis timestamp from the file, if it named one.
    ///
    /// `None` is allowed only when [`Self::single_node`] is set. The process
    /// then uses its clock. That is a devnet chain identity, not a consensus
    /// constant. See `docs/follow-ups.md`.
    #[must_use]
    pub fn genesis_timestamp(&self) -> Option<u64> {
        self.genesis_timestamp
    }

    /// Whether this config may omit `genesis_timestamp` and use the process clock.
    ///
    /// Multi-node devnets leave this false and must share one timestamp.
    #[must_use]
    pub fn single_node(&self) -> bool {
        self.single_node
    }

    /// Genesis block id for the configured timestamp.
    ///
    /// `Ok(None)` when the timestamp is still the process clock
    /// (`single_node` and no timestamp). Two configs with the same timestamp
    /// return the same id. A different timestamp returns a different id.
    /// PQC M2 uses this in the devnet handshake.
    ///
    /// # Errors
    ///
    /// The devnet chain refuses the timestamp.
    /// Devnet peer listener, if the file named `p2p_listen`.
    ///
    /// **PROVISIONAL B-N16 / B-N22.** Absent means this process does not
    /// open a peer port. The RPC `GET /peers` is still served.
    #[must_use]
    pub fn p2p_listen(&self) -> Option<SocketAddr> {
        self.p2p_listen
    }

    /// Static peers from repeated `p2p_peer` lines. **PROVISIONAL B-N17.**
    #[must_use]
    pub fn p2p_peers(&self) -> &[SocketAddr] {
        &self.p2p_peers
    }

    /// Whether RFC 1918 and IPv6 ULA addresses are allowed. **PROVISIONAL B-N16.**
    #[must_use]
    pub fn allow_private_lan(&self) -> bool {
        self.allow_private_lan
    }

    /// Directory for the chain file and the ledger journal, if configured.
    #[must_use]
    pub fn data_dir(&self) -> Option<&std::path::Path> {
        self.data_dir.as_deref()
    }

    pub fn genesis_id(&self) -> Result<Option<[u8; 32]>, crate::ChainError> {
        self.genesis_timestamp
            .map(crate::chain::genesis_block_id)
            .transpose()
    }
}

fn assign<T>(slot: &mut Option<T>, field: &'static str, value: T) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(ConfigError::Duplicate(field));
    }
    *slot = Some(value);
    Ok(())
}

fn unquote(value: &str) -> Result<String, ConfigError> {
    let Some(rest) = value.strip_prefix('"') else {
        return Err(ConfigError::NotAKey);
    };
    let Some(inner) = rest.strip_suffix('"') else {
        return Err(ConfigError::NotAKey);
    };
    if inner.contains(['"', '\\']) {
        return Err(ConfigError::NotAKey);
    }
    Ok(inner.to_string())
}

fn parse_p2p(value: &str) -> Result<SocketAddr, ConfigError> {
    let text = if value.starts_with('"') {
        unquote(value)?
    } else {
        value.to_string()
    };
    text.parse().map_err(|_| ConfigError::Listen)
}

fn check_p2p(addr: SocketAddr, allow_private_lan: bool) -> Result<(), ConfigError> {
    if crate::devnet_p2p_may_use(addr.ip(), allow_private_lan) {
        Ok(())
    } else {
        Err(ConfigError::Listen)
    }
}

fn parse_bool(value: &str) -> Result<bool, ConfigError> {
    let value = if value.starts_with('"') {
        unquote(value)?
    } else {
        value.to_string()
    };
    match value.as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::SingleNode),
    }
}

fn parse_timestamp(value: &str) -> Result<u64, ConfigError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::Timestamp);
    }
    value.parse().map_err(|_| ConfigError::Timestamp)
}

fn parse_listen(value: &str) -> Result<SocketAddr, ConfigError> {
    let addr = SocketAddr::from_str(value).map_err(|_| ConfigError::Listen)?;
    if !addr.ip().is_loopback() {
        return Err(ConfigError::Listen);
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        "\
network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
listen = \"127.0.0.1:9\"
single_node = true
"
        .to_string()
    }

    #[test]
    fn parses_an_explicit_rule() {
        let cfg = DevnetConfig::parse(&sample()).unwrap();
        assert_eq!(cfg.hash_compare(), HASH_ORDER);
        assert_eq!(cfg.listen().to_string(), "127.0.0.1:9");
        assert!(cfg.single_node());
        assert_eq!(cfg.genesis_timestamp(), None);
        assert_eq!(cfg.genesis_id().unwrap(), None);
    }

    #[test]
    fn a_public_peer_address_is_refused_even_with_private_lan_allowed() {
        let text = "\
network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
single_node = true
allow_private_lan = true
p2p_listen = \"8.8.8.8:18340\"
";
        assert_eq!(DevnetConfig::parse(text), Err(ConfigError::Listen));
        let lan = "\
network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
single_node = true
allow_private_lan = true
p2p_listen = \"10.0.0.8:18340\"
p2p_peer = \"192.168.1.9:18341\"
";
        let cfg = DevnetConfig::parse(&format!("genesis_timestamp = 1700000000\n{lan}")).unwrap();
        assert_eq!(
            DevnetConfig::parse(lan),
            Err(ConfigError::MissingGenesisTimestamp)
        );
        assert!(cfg.allow_private_lan());
        assert_eq!(cfg.p2p_listen().unwrap().to_string(), "10.0.0.8:18340");
        assert_eq!(cfg.p2p_peers().len(), 1);
    }

    #[test]
    fn a_multi_node_config_must_name_genesis_timestamp() {
        let text = "\
network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
";
        assert_eq!(
            DevnetConfig::parse(text),
            Err(ConfigError::MissingGenesisTimestamp)
        );
        let mut named = text.to_string();
        named.push_str("single_node = false\n");
        assert_eq!(
            DevnetConfig::parse(&named),
            Err(ConfigError::MissingGenesisTimestamp)
        );
    }

    #[test]
    fn two_instances_with_the_same_config_share_a_genesis_id() {
        let text = "\
network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
genesis_timestamp = 1700000000
";
        let (left, right) = std::thread::scope(|scope| {
            let a = scope.spawn(|| DevnetConfig::parse(text).unwrap().genesis_id().unwrap());
            let b = scope.spawn(|| DevnetConfig::parse(text).unwrap().genesis_id().unwrap());
            (a.join().unwrap(), b.join().unwrap())
        });
        let id = left.expect("timestamp was set");
        assert_eq!(Some(id), right);
        let shifted = text.replace("1700000000", "1700000001");
        let other = DevnetConfig::parse(&shifted)
            .unwrap()
            .genesis_id()
            .unwrap()
            .unwrap();
        assert_ne!(id, other);
        assert!(!DevnetConfig::parse(text).unwrap().single_node());
    }

    #[test]
    fn hash_compare_has_no_default() {
        let text = sample().replace("hash_compare = \"le-at-most\"\n", "");
        assert_eq!(
            DevnetConfig::parse(&text),
            Err(ConfigError::MissingHashCompare)
        );
    }

    #[test]
    fn refuses_other_networks_rules_and_public_binds() {
        let base = sample();
        assert_eq!(
            DevnetConfig::parse(&base.replace("scs-testnet-1", "scs-mainnet")),
            Err(ConfigError::Network)
        );
        assert_eq!(
            DevnetConfig::parse(&base.replace("le-at-most", "be-at-most")),
            Err(ConfigError::HashCompare)
        );
        assert_eq!(
            DevnetConfig::parse(&base.replace("127.0.0.1:9", "0.0.0.0:18332")),
            Err(ConfigError::Listen)
        );
    }

    #[test]
    fn refuses_unknown_and_duplicate_keys() {
        let mut extra = sample();
        extra.push_str("payout = \"x\"\n");
        assert_eq!(DevnetConfig::parse(&extra), Err(ConfigError::UnknownKey));
        let mut twice = sample();
        twice.push_str("hash_compare = \"le-at-most\"\n");
        assert_eq!(
            DevnetConfig::parse(&twice),
            Err(ConfigError::Duplicate("hash_compare"))
        );
    }

    #[test]
    fn comments_and_an_optional_timestamp() {
        let text = "\
# a comment

network = \"scs-testnet-1\"
hash_compare = \"le-at-most\"
genesis_timestamp = 1700000000
";
        let cfg = DevnetConfig::parse(text).unwrap();
        assert_eq!(cfg.hash_compare(), HASH_ORDER);
        assert!(!cfg.single_node());
        assert_eq!(cfg.genesis_timestamp(), Some(1_700_000_000));
        assert!(cfg.genesis_id().unwrap().is_some());
        assert_eq!(cfg.listen().to_string(), DEFAULT_LISTEN);
    }

    #[test]
    fn the_sample_file_labels_its_rule_as_devnet_only() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../devnet/scs-devnet.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("devnet-only"),
            "the sample must label the B-N5 choice"
        );
        assert!(text.contains("B-N5"));
        let cfg = DevnetConfig::parse(&text).unwrap();
        assert_eq!(cfg.hash_compare(), HASH_ORDER);
        assert!(cfg.single_node(), "the sample runner is one node");
        assert!(cfg.listen().ip().is_loopback());
    }
}
