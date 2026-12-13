//! The miner's configuration file.
//!
//! The file holds how this machine mines: threads, RandomX mode, large pages,
//! and the JIT. It holds no keys and no consensus values. The only network
//! it accepts is the private testnet, and unknown fields are refused, so a
//! file written for another network or a later version fails loudly.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::plan::{Plan, MAX_THREADS};
use crate::pow::{HasherOptions, Mode};

/// File name inside the configuration directory.
pub const CONFIG_FILE_NAME: &str = "scs-miner.toml";

/// Directory under the home directory (or `%APPDATA%` on Windows).
pub const CONFIG_DIR_NAME: &str = ".scs-testnet";

/// A configuration file that could not be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    Toml(String),
    Network(String),
    Threads(u32),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Toml(e) => write!(f, "configuration is not valid: {e}"),
            Self::Network(n) => write!(
                f,
                "configuration names network {n:?}; this program mines {:?} only",
                scs_emission::network::TESTNET_NETWORK_ID
            ),
            Self::Threads(n) => write!(f, "threads = {n}; it must be 1 to {MAX_THREADS}"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// A checked configuration.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinerConfig {
    pub network: String,
    pub threads: u32,
    pub mode: Mode,
    pub large_pages: bool,
    pub jit: bool,
}

impl MinerConfig {
    /// A configuration from a plan, with the JIT on.
    pub fn from_plan(plan: &Plan) -> Self {
        Self {
            network: scs_emission::network::TESTNET_NETWORK_ID.to_string(),
            threads: u32::try_from(plan.threads).unwrap_or(u32::MAX),
            mode: plan.mode,
            large_pages: plan.large_pages,
            jit: true,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.network != scs_emission::network::TESTNET_NETWORK_ID {
            return Err(ConfigError::Network(self.network.clone()));
        }
        if self.threads == 0 || self.threads as usize > MAX_THREADS {
            return Err(ConfigError::Threads(self.threads));
        }
        Ok(())
    }

    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(text).map_err(|e| ConfigError::Toml(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// The file as written by `scs-miner init`, with comments.
    pub fn to_toml(&self) -> String {
        format!(
            "# scs-miner configuration. Private testnet only: no mainnet exists and\n\
             # testnet coins have no value. Written by `scs-miner init`; edit freely.\n\
             # None of these settings changes a hash. They change speed and memory.\n\
             \n\
             # The only accepted value.\n\
             network = \"{}\"\n\
             \n\
             # Hashing threads. Each light-mode thread holds 258 MiB; each fast-mode\n\
             # thread holds about 2,338 MiB (its own dataset and cache).\n\
             threads = {}\n\
             \n\
             # \"light\" or \"fast\". Compare them with `scs-miner bench --mode fast`.\n\
             mode = \"{}\"\n\
             \n\
             # Put RandomX memory in large pages. Reserve them first; see `scs-miner doctor`.\n\
             large_pages = {}\n\
             \n\
             # Compile RandomX programs. Set false where executable memory is forbidden.\n\
             jit = {}\n",
            self.network, self.threads, self.mode, self.large_pages, self.jit
        )
    }

    pub fn hasher_options(&self) -> HasherOptions {
        HasherOptions {
            mode: self.mode,
            large_pages: self.large_pages,
            jit: self.jit,
        }
    }
}

/// `~/.scs-testnet/scs-miner.toml`, or `%APPDATA%\.scs-testnet\scs-miner.toml`
/// on Windows. `None` when neither variable is set.
pub fn default_path() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA")
    } else {
        std::env::var_os("HOME")
    }?;
    if base.is_empty() {
        return None;
    }
    Some(
        PathBuf::from(base)
            .join(CONFIG_DIR_NAME)
            .join(CONFIG_FILE_NAME),
    )
}

/// Reads and checks a configuration file.
pub fn load(path: &Path) -> Result<MinerConfig, LoadError> {
    let text = std::fs::read_to_string(path).map_err(LoadError::Io)?;
    MinerConfig::from_toml(&text).map_err(LoadError::Invalid)
}

/// Why [`load`] failed.
#[derive(Debug)]
pub enum LoadError {
    Io(io::Error),
    Invalid(ConfigError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Invalid(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for LoadError {}

/// Writes `cfg` to `path`. Without `overwrite`, an existing file is left
/// alone and the call fails. The parent directory is created; on Unix a new
/// directory is readable by its owner only.
pub fn write(path: &Path, cfg: &MinerConfig, overwrite: bool) -> io::Result<()> {
    cfg.validate()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if !dir.exists() {
            std::fs::create_dir_all(dir)?;
            restrict_dir(dir)?;
        }
    }
    let mut options = OpenOptions::new();
    options.write(true);
    if overwrite {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let mut file = options.open(path)?;
    file.write_all(cfg.to_toml().as_bytes())?;
    file.sync_all()
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MinerConfig {
        MinerConfig {
            network: scs_emission::network::TESTNET_NETWORK_ID.into(),
            threads: 4,
            mode: Mode::Light,
            large_pages: false,
            jit: true,
        }
    }

    #[test]
    fn round_trips_through_the_commented_file() {
        for mode in [Mode::Light, Mode::Fast] {
            let cfg = MinerConfig {
                mode,
                large_pages: mode == Mode::Fast,
                ..sample()
            };
            assert_eq!(MinerConfig::from_toml(&cfg.to_toml()).unwrap(), cfg);
        }
    }

    #[test]
    fn refuses_other_networks() {
        let text = sample().to_toml().replace("scs-testnet-1", "scs-mainnet-1");
        assert_eq!(
            MinerConfig::from_toml(&text),
            Err(ConfigError::Network("scs-mainnet-1".into()))
        );
    }

    #[test]
    fn refuses_unknown_fields_and_bad_values() {
        let extra = format!("{}rpc = \"0.0.0.0:1\"\n", sample().to_toml());
        assert!(matches!(
            MinerConfig::from_toml(&extra),
            Err(ConfigError::Toml(_))
        ));
        let bad_mode = sample().to_toml().replace("\"light\"", "\"turbo\"");
        assert!(matches!(
            MinerConfig::from_toml(&bad_mode),
            Err(ConfigError::Toml(_))
        ));
        let zero = sample().to_toml().replace("threads = 4", "threads = 0");
        assert_eq!(MinerConfig::from_toml(&zero), Err(ConfigError::Threads(0)));
        let many = sample().to_toml().replace("threads = 4", "threads = 257");
        assert_eq!(
            MinerConfig::from_toml(&many),
            Err(ConfigError::Threads(257))
        );
    }

    #[test]
    fn write_does_not_clobber_without_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "scs-miner-config-test-{}-{}",
            std::process::id(),
            line!()
        ));
        let path = dir.join("nested").join(CONFIG_FILE_NAME);
        let _ = std::fs::remove_dir_all(&dir);

        write(&path, &sample(), false).unwrap();
        assert_eq!(load(&path).unwrap(), sample());

        let other = MinerConfig {
            threads: 2,
            ..sample()
        };
        let err = write(&path, &other, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(load(&path).unwrap(), sample());

        write(&path, &other, true).unwrap();
        assert_eq!(load(&path).unwrap(), other);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_refuses_an_invalid_config() {
        let bad = MinerConfig {
            threads: 0,
            ..sample()
        };
        let path = std::env::temp_dir().join("scs-miner-never-written.toml");
        assert_eq!(
            write(&path, &bad, true).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!path.exists());
    }
}
