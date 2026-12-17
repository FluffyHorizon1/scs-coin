//! `scs-devnet`: a single-node private-testnet devnet.
//!
//! RandomX lives in this crate. `scs-node` asks this process to recompute
//! the hash after its cheap checks, and does not link RandomX.
//!
//! It serves a block template as a job file on a loopback address, checks a
//! solved header, and appends it. The chain is in memory. There is no
//! mainnet, no peer-to-peer network, and no wallet.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use scs_ledger::{AnchorRule, BlockDelta, LedgerParams, PROVISIONAL_COINBASE_MATURITY_BLOCKS};
use scs_miner::pow::{Hasher, HasherOptions, Mode, PowError, TESTNET_KEY};
use scs_node::config::{DevnetConfig, DEFAULT_LISTEN};
use scs_node::rpc::{DevnetServer, HeaderHasher};
use scs_node::{DevnetState, ProvisionalDevnetTree, HASH_ORDER};
use scs_p2p::{Node, P2pConfig};

/// Prototype circuit depth. **PROVISIONAL, pending Finnian's decision on B-N6.**
const PROVISIONAL_TREE_DEPTH: u8 = 32;

/// How far a devnet node will roll back. **B-N6 PROVISIONAL.**
const PROVISIONAL_REORG_DEPTH: u64 = 10;

struct RandomXHeaderHasher {
    inner: Hasher,
}

impl RandomXHeaderHasher {
    fn open() -> Result<Self, PowError> {
        match Self::with_jit(true) {
            Err(PowError::Vm { .. }) => Self::with_jit(false),
            other => other,
        }
    }

    fn with_jit(jit: bool) -> Result<Self, PowError> {
        let options = HasherOptions {
            mode: Mode::Light,
            large_pages: false,
            jit,
        };
        Ok(Self {
            inner: Hasher::new(TESTNET_KEY, options)?,
        })
    }
}

impl HeaderHasher for RandomXHeaderHasher {
    fn hash_header(&mut self, header: &[u8]) -> Result<[u8; 32], String> {
        self.inner.hash(header).map_err(|err| err.to_string())
    }
}

const USAGE: &str = "\
scs-devnet: single-node devnet for the SCS Coin private testnet (scs-testnet-1).
Private testnet only. No mainnet exists and testnet coins have no value.
The chain is kept in memory and is gone when this process exits.

Usage:
  scs-devnet [--config PATH] [--hash-compare le-at-most]
             [--listen ADDR] [--genesis-timestamp SECONDS]
  scs-devnet --help
  scs-devnet --version

--hash-compare is required, on the command line or in the config file.
The provisional compare is le-at-most (B-N5). There is no other order and
no default. devnet/scs-devnet.toml records that devnet-only choice.
See docs/follow-ups.md.

--listen must be a loopback address. It defaults to 127.0.0.1:18332.
A config file must set network to scs-testnet-1. Any other name is refused.

genesis_timestamp is required unless single_node = true (PQC M2-0b).
With no config file this process is the single-node runner and uses its
clock. Two processes share a genesis_id only when they use one timestamp.";

enum RunError {
    Usage(String),
    Run(String),
}

struct Flags {
    help: bool,
    version: bool,
    config: Option<PathBuf>,
    hash_compare: Option<String>,
    listen: Option<SocketAddr>,
    genesis_timestamp: Option<u64>,
}

fn main() -> ExitCode {
    match run(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(RunError::Usage(msg)) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(RunError::Run(msg)) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run(args: impl Iterator<Item = String>) -> Result<(), RunError> {
    let flags = parse_args(args)?;
    if flags.help {
        println!("{USAGE}");
        return Ok(());
    }
    if flags.version {
        println!("scs-devnet {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let file = match &flags.config {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|err| {
                RunError::Run(format!("could not read {}: {err}", path.display()))
            })?;
            Some(DevnetConfig::parse(&text).map_err(|err| RunError::Run(err.to_string()))?)
        }
        None => None,
    };
    let hash_compare = flags
        .hash_compare
        .clone()
        .or_else(|| file.as_ref().map(|cfg| cfg.hash_compare().to_string()))
        .ok_or_else(|| {
            RunError::Usage(
                "hash_compare is not set. Pass --hash-compare or --config. B-N5 has no default"
                    .to_string(),
            )
        })?;
    let listen = match flags
        .listen
        .or_else(|| file.as_ref().map(DevnetConfig::listen))
    {
        Some(addr) => addr,
        None => DEFAULT_LISTEN.parse().map_err(|_| {
            RunError::Run("the built-in listen address is not a socket address".to_string())
        })?,
    };
    if !listen.ip().is_loopback() {
        return Err(RunError::Usage(
            "listen must be a loopback address".to_string(),
        ));
    }
    // No config file: this binary is the single-node devnet, so the process
    // clock is still the fallback. A config file may use that fallback only
    // when it sets single_node = true. PQC M2-0b.
    let single_node = file.as_ref().is_none_or(DevnetConfig::single_node);
    let genesis_timestamp = flags
        .genesis_timestamp
        .or_else(|| file.as_ref().and_then(DevnetConfig::genesis_timestamp));
    let genesis_timestamp = match genesis_timestamp {
        Some(timestamp) => timestamp,
        None if single_node => unix_now()?,
        None => {
            return Err(RunError::Usage(
                "genesis_timestamp is required unless single_node = true".to_string(),
            ));
        }
    };
    // **B-N6 PROVISIONAL.** Ten blocks, pending Finnian's decision, so two
    // racing miners do not permanently split the devnet. Not a consensus
    // constant. `ChainParams::devnet_only` still leaves the depth unnamed.
    let mut state = DevnetState::open(
        genesis_timestamp,
        ProvisionalDevnetTree,
        LedgerParams {
            tree_depth: PROVISIONAL_TREE_DEPTH,
            anchors: AnchorRule { max_age: None },
            max_reorg_depth: PROVISIONAL_REORG_DEPTH,
            coinbase_maturity: PROVISIONAL_COINBASE_MATURITY_BLOCKS,
        },
        PROVISIONAL_REORG_DEPTH,
    )
    .map_err(|err| RunError::Run(err.to_string()))?;
    state
        .apply_genesis(BlockDelta {
            height: 0,
            spends: Vec::new(),
            commitments: Vec::new(),
            coinbase: Vec::new(),
        })
        .map_err(|err| RunError::Run(err.to_string()))?;
    let height = state.chain().tip_height();
    let ledger_next = state.ledger().next_height();
    let genesis_id = hex_id(&state.chain().genesis_id());
    let peers = match file.as_ref().and_then(DevnetConfig::p2p_listen) {
        Some(p2p_listen) => {
            let mut peer_config = P2pConfig::devnet(0, state.chain().genesis_id())
                .map_err(|err| RunError::Run(err.to_string()))?;
            peer_config.listen = p2p_listen;
            peer_config.allow_private_lan =
                file.as_ref().is_some_and(DevnetConfig::allow_private_lan);
            peer_config.peers = file
                .as_ref()
                .map(|cfg| cfg.p2p_peers().to_vec())
                .unwrap_or_default();
            peer_config.best_height = height;
            peer_config.params_digest = scs_node::devnet_params_digest(&scs_node::DevnetParamsId {
                genesis_id: state.chain().genesis_id(),
                reorg_depth: PROVISIONAL_REORG_DEPTH,
                tree_depth: PROVISIONAL_TREE_DEPTH,
                coinbase_maturity: PROVISIONAL_COINBASE_MATURITY_BLOCKS,
                anchor_max_age: None,
                fee_rule: scs_node::CoinbaseFeeRule::SubsidyPlusFees,
                pow_key_id: TESTNET_KEY,
            });
            let node = Node::start(peer_config).map_err(|err| RunError::Run(err.to_string()))?;
            Some(std::sync::Arc::new(node))
        }
        None => None,
    };
    eprintln!("building the RandomX light-mode cache (256 MiB)");
    let server = match peers {
        Some(peers) => DevnetServer::start_with_ledger_and_peers(
            listen,
            state,
            || RandomXHeaderHasher::open().map_err(|err| err.to_string()),
            peers,
        ),
        None => DevnetServer::start_with_ledger(listen, state, || {
            RandomXHeaderHasher::open().map_err(|err| err.to_string())
        }),
    }
    .map_err(|err| RunError::Run(err.to_string()))?;
    println!("listening {}", server.addr());
    println!("network scs-testnet-1");
    println!("genesis_id {genesis_id}");
    println!("hash_compare {hash_compare} (devnet-only; B-N5 is open)");
    println!("tip height {height}");
    println!(
        "ledger next {ledger_next} (tree depth {PROVISIONAL_TREE_DEPTH}, reorg depth {PROVISIONAL_REORG_DEPTH}; B-N6 PROVISIONAL)"
    );
    println!("GET /template   POST /submit   GET /tip   GET /peers   GET /status");
    loop {
        thread::park();
    }
}

fn parse_args(args: impl Iterator<Item = String>) -> Result<Flags, RunError> {
    let args: Vec<String> = args.collect();
    let mut flags = Flags {
        help: false,
        version: false,
        config: None,
        hash_compare: None,
        listen: None,
        genesis_timestamp: None,
    };
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if arg == "--help" || arg == "-h" || arg == "help" {
            flags.help = true;
        } else if arg == "--version" || arg == "version" {
            flags.version = true;
        } else if let Some(value) = flag_value(&args, &mut index, arg, "--config")? {
            flags.config = Some(PathBuf::from(value));
        } else if let Some(value) = flag_value(&args, &mut index, arg, "--hash-compare")? {
            if value != HASH_ORDER {
                return Err(RunError::Usage(
                    "hash-compare must be le-at-most".to_string(),
                ));
            }
            flags.hash_compare = Some(value.to_string());
        } else if let Some(value) = flag_value(&args, &mut index, arg, "--listen")? {
            let addr = value.parse::<SocketAddr>().map_err(|_| {
                RunError::Usage("listen must be a loopback socket address".to_string())
            })?;
            if !addr.ip().is_loopback() {
                return Err(RunError::Usage(
                    "listen must be a loopback address".to_string(),
                ));
            }
            flags.listen = Some(addr);
        } else if let Some(value) = flag_value(&args, &mut index, arg, "--genesis-timestamp")? {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(RunError::Usage(
                    "genesis-timestamp must be a non-negative integer".to_string(),
                ));
            }
            let timestamp = value.parse().map_err(|_| {
                RunError::Usage("genesis-timestamp must be a non-negative integer".to_string())
            })?;
            flags.genesis_timestamp = Some(timestamp);
        } else {
            return Err(RunError::Usage(format!("unknown argument {arg}")));
        }
        index += 1;
    }
    Ok(flags)
}

/// The value of `name`, either inline (`--name=value`) or as the next argument.
///
/// Returns `Ok(None)` when `arg` is some other flag, so the caller can try
/// the next name. Advances `index` when the value is a separate argument.
fn flag_value<'a>(
    args: &'a [String],
    index: &mut usize,
    arg: &'a str,
    name: &str,
) -> Result<Option<&'a str>, RunError> {
    if arg == name {
        let value = args
            .get(*index + 1)
            .ok_or_else(|| RunError::Usage(format!("{name} needs a value")))?;
        *index += 1;
        return Ok(Some(value.as_str()));
    }
    if let Some(value) = arg
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
    {
        if value.is_empty() {
            return Err(RunError::Usage(format!("{name} needs a value")));
        }
        return Ok(Some(value));
    }
    Ok(None)
}

fn hex_id(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn unix_now() -> Result<u64, RunError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| RunError::Run("the clock is before 1970".to_string()))
}
