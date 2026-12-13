//! Devnet configuration.
//!
//! Private testnet only. There is no mainnet network id and this parser
//! refuses any other network name.
//!
//! The hash-compare rule has no default. B-N5 (how a RandomX output is read
//! as a number and compared with the target) is open, so a configuration that
//! omits `hash_compare` does not start. See `docs/follow-ups.md`.

use core::fmt;
use std::net::SocketAddr;
use std::str::FromStr;

use scs_emission::network::TESTNET_NETWORK_ID;
use scs_miner::job::TargetRule;

/// Loopback address used when a config file omits `listen`.
///
/// Operational only. A non-loopback address is refused. Not a consensus
/// parameter.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:18332";

/// A parsed devnet configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevnetConfig {
    hash_compare: TargetRule,
    listen: SocketAddr,
    genesis_timestamp: Option<u64>,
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
    /// `listen` was not a loopback socket address.
    Listen,
    /// The file named a key this program does not know.
    UnknownKey,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHashCompare => f.write_str(
                "hash_compare is not set. How a RandomX hash is compared with the target is an \
                 open decision (B-N5), so there is no default. Set \"le-at-most\" or \
                 \"be-at-most\". See docs/follow-ups.md",
            ),
            Self::Missing(field) => write!(f, "{field} is required"),
            Self::Duplicate(field) => write!(f, "{field} is set twice"),
            Self::NotAKey => f.write_str("a line is not 'key = value'"),
            Self::Network => write!(
                f,
                "network must be {TESTNET_NETWORK_ID:?}; this program has no mainnet"
            ),
            Self::HashCompare => {
                f.write_str("hash_compare must be \"le-at-most\" or \"be-at-most\"")
            }
            Self::Timestamp => f.write_str("genesis_timestamp must be a non-negative integer"),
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
                _ => return Err(ConfigError::UnknownKey),
            }
        }
        let network = network.ok_or(ConfigError::Missing("network"))?;
        if network != TESTNET_NETWORK_ID {
            return Err(ConfigError::Network);
        }
        let hash_compare = hash_compare.ok_or(ConfigError::MissingHashCompare)?;
        let hash_compare = TargetRule::parse(&hash_compare).ok_or(ConfigError::HashCompare)?;
        let listen = match listen {
            Some(text) => parse_listen(&text)?,
            None => parse_listen(DEFAULT_LISTEN)?,
        };
        Ok(Self {
            hash_compare,
            listen,
            genesis_timestamp,
        })
    }

    /// The compare rule this devnet was told to use.
    #[must_use]
    pub fn hash_compare(&self) -> TargetRule {
        self.hash_compare
    }

    /// Where the RPC listens. Always a loopback address.
    #[must_use]
    pub fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Genesis timestamp from the file, if it named one.
    ///
    /// `None` means the process clock at start. That is a devnet chain
    /// identity, not a consensus constant. See `docs/follow-ups.md`.
    #[must_use]
    pub fn genesis_timestamp(&self) -> Option<u64> {
        self.genesis_timestamp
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
hash_compare = \"be-at-most\"
listen = \"127.0.0.1:9\"
"
        .to_string()
    }

    #[test]
    fn parses_an_explicit_rule() {
        let cfg = DevnetConfig::parse(&sample()).unwrap();
        assert_eq!(cfg.hash_compare(), TargetRule::BigEndianAtMost);
        assert_eq!(cfg.listen().to_string(), "127.0.0.1:9");
        assert_eq!(cfg.genesis_timestamp(), None);
    }

    #[test]
    fn hash_compare_has_no_default() {
        let text = sample().replace("hash_compare = \"be-at-most\"\n", "");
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
            DevnetConfig::parse(&base.replace("be-at-most", "lt")),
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
        assert_eq!(cfg.hash_compare(), TargetRule::LittleEndianAtMost);
        assert_eq!(cfg.genesis_timestamp(), Some(1_700_000_000));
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
        assert_eq!(cfg.hash_compare(), TargetRule::LittleEndianAtMost);
        assert!(cfg.listen().ip().is_loopback());
    }
}
