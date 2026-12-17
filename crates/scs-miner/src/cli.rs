//! Command-line parsing. Hand-written to keep the dependency tree small.

use std::path::PathBuf;

use crate::pow::Mode;

pub const USAGE: &str = "\
scs-miner: mining setup for the SCS Coin private testnet (scs-testnet-1).
Private testnet only. No mainnet exists and testnet coins have no value.

Usage:
  scs-miner init     [--config PATH] [--mode light|fast] [--threads N]
                     [--large-pages on|off] [--force]
  scs-miner doctor   [--config PATH]
  scs-miner selftest [--fast]
  scs-miner bench    [--config PATH] [--mode light|fast] [--threads N] [--seconds N]
  scs-miner mine     --job FILE [--config PATH] [--threads N] [--max-seconds N]
  scs-miner help | --help
  scs-miner --version

Commands:
  init      Check this machine and write a configuration file.
            --force replaces an existing file, and is also required to write
            a thread count that does not fit in free memory. bench and mine
            still refuse to run that count.
  doctor    Report this machine and check the configuration against it.
  selftest  Check the linked RandomX against its published test vectors and
            mine a small job end to end. --fast also builds a 2 GiB dataset.
  bench     Measure the hash rate. Setup time is reported separately.
  mine      Search one job file for a nonce that meets its target.

The configuration defaults to ~/.scs-testnet/scs-miner.toml
(%APPDATA%\\.scs-testnet\\scs-miner.toml on Windows).
See docs/mining.md for the job file format and the open decisions.";

/// Default benchmark length.
pub const DEFAULT_BENCH_SECONDS: u64 = 10;

/// Longest benchmark or mining time limit accepted, one day.
pub const MAX_SECONDS: u64 = 86_400;

/// A parsed command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Init {
        config: Option<PathBuf>,
        mode: Option<Mode>,
        threads: Option<usize>,
        large_pages: Option<bool>,
        force: bool,
    },
    Doctor {
        config: Option<PathBuf>,
    },
    Selftest {
        fast: bool,
    },
    Bench {
        config: Option<PathBuf>,
        mode: Option<Mode>,
        threads: Option<usize>,
        seconds: u64,
    },
    Mine {
        job: PathBuf,
        config: Option<PathBuf>,
        threads: Option<usize>,
        max_seconds: Option<u64>,
    },
    Help,
    Version,
}

struct Args<'a> {
    rest: std::slice::Iter<'a, String>,
}

impl<'a> Args<'a> {
    /// The next option as `(name, inline value)`. `--a=b` gives `("--a", Some("b"))`.
    fn next_option(&mut self) -> Option<Result<(&'a str, Option<&'a str>), String>> {
        let arg = self.rest.next()?;
        if !arg.starts_with("--") {
            return Some(Err(format!("unexpected argument {arg:?}")));
        }
        Some(Ok(match arg.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (arg.as_str(), None),
        }))
    }

    fn value(&mut self, name: &str, inline: Option<&'a str>) -> Result<&'a str, String> {
        match inline {
            Some(v) => Ok(v),
            None => self
                .rest
                .next()
                .map(String::as_str)
                .ok_or_else(|| format!("{name} needs a value")),
        }
    }
}

fn no_value(name: &str, inline: Option<&str>) -> Result<(), String> {
    match inline {
        Some(_) => Err(format!("{name} takes no value")),
        None => Ok(()),
    }
}

fn set_once<T>(slot: &mut Option<T>, name: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} is given more than once"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_mode(text: &str) -> Result<Mode, String> {
    Mode::parse(text).ok_or_else(|| format!("--mode must be light or fast, not {text:?}"))
}

fn parse_threads(text: &str) -> Result<usize, String> {
    match text.parse::<usize>() {
        Ok(n) if (1..=crate::plan::MAX_THREADS).contains(&n) => Ok(n),
        _ => Err(format!(
            "--threads must be 1 to {}, not {text:?}",
            crate::plan::MAX_THREADS
        )),
    }
}

fn parse_seconds(name: &str, text: &str) -> Result<u64, String> {
    match text.parse::<u64>() {
        Ok(n) if (1..=MAX_SECONDS).contains(&n) => Ok(n),
        _ => Err(format!("{name} must be 1 to {MAX_SECONDS}, not {text:?}")),
    }
}

fn parse_on_off(text: &str) -> Result<bool, String> {
    match text {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("--large-pages must be on or off, not {text:?}")),
    }
}

/// Parses the arguments after the program name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Ok(Command::Help);
    };
    let mut args = Args { rest: rest.iter() };
    let mut config = None;
    let mut mode = None;
    let mut threads = None;
    let mut large_pages = None;
    let mut force = false;
    let mut fast = false;
    let mut seconds = None;
    let mut job = None;

    let command = first.as_str();
    let allowed: &[&str] = match command {
        "init" => &[
            "--config",
            "--mode",
            "--threads",
            "--large-pages",
            "--force",
        ],
        "doctor" => &["--config"],
        "selftest" => &["--fast"],
        "bench" => &["--config", "--mode", "--threads", "--seconds"],
        "mine" => &["--job", "--config", "--threads", "--max-seconds"],
        "help" | "--help" | "-h" => &[],
        "--version" | "-V" => &[],
        other => return Err(format!("unknown command {other:?}")),
    };

    while let Some(option) = args.next_option() {
        let (name, inline) = option?;
        if !allowed.contains(&name) {
            return Err(format!("{command} does not take {name}"));
        }
        match name {
            "--config" => set_once(&mut config, name, PathBuf::from(args.value(name, inline)?))?,
            "--mode" => set_once(&mut mode, name, parse_mode(args.value(name, inline)?)?)?,
            "--threads" => set_once(
                &mut threads,
                name,
                parse_threads(args.value(name, inline)?)?,
            )?,
            "--large-pages" => set_once(
                &mut large_pages,
                name,
                parse_on_off(args.value(name, inline)?)?,
            )?,
            "--seconds" | "--max-seconds" => set_once(
                &mut seconds,
                name,
                parse_seconds(name, args.value(name, inline)?)?,
            )?,
            "--job" => set_once(&mut job, name, PathBuf::from(args.value(name, inline)?))?,
            "--force" => {
                no_value(name, inline)?;
                force = true;
            }
            "--fast" => {
                no_value(name, inline)?;
                fast = true;
            }
            _ => return Err(format!("{command} does not take {name}")),
        }
    }

    Ok(match command {
        "init" => Command::Init {
            config,
            mode,
            threads,
            large_pages,
            force,
        },
        "doctor" => Command::Doctor { config },
        "selftest" => Command::Selftest { fast },
        "bench" => Command::Bench {
            config,
            mode,
            threads,
            seconds: seconds.unwrap_or(DEFAULT_BENCH_SECONDS),
        },
        "mine" => Command::Mine {
            job: job.ok_or("mine needs --job FILE")?,
            config,
            threads,
            max_seconds: seconds,
        },
        "--version" | "-V" => Command::Version,
        _ => Command::Help,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(line: &str) -> Result<Command, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&args)
    }

    #[test]
    fn no_arguments_is_help() {
        assert_eq!(p(""), Ok(Command::Help));
        assert_eq!(p("--help"), Ok(Command::Help));
        assert_eq!(p("-V"), Ok(Command::Version));
    }

    #[test]
    fn init_with_everything() {
        assert_eq!(
            p("init --config /tmp/x.toml --mode=fast --threads 3 --large-pages on --force"),
            Ok(Command::Init {
                config: Some(PathBuf::from("/tmp/x.toml")),
                mode: Some(Mode::Fast),
                threads: Some(3),
                large_pages: Some(true),
                force: true,
            })
        );
        assert_eq!(
            p("init"),
            Ok(Command::Init {
                config: None,
                mode: None,
                threads: None,
                large_pages: None,
                force: false,
            })
        );
    }

    #[test]
    fn bench_defaults_and_limits() {
        assert_eq!(
            p("bench"),
            Ok(Command::Bench {
                config: None,
                mode: None,
                threads: None,
                seconds: DEFAULT_BENCH_SECONDS,
            })
        );
        assert!(p("bench --seconds 0").is_err());
        assert!(p("bench --seconds 86401").is_err());
        assert!(p("bench --seconds -1").is_err());
    }

    #[test]
    fn mine_needs_a_job() {
        assert_eq!(p("mine"), Err("mine needs --job FILE".into()));
        assert_eq!(
            p("mine --job j.toml --max-seconds 5"),
            Ok(Command::Mine {
                job: PathBuf::from("j.toml"),
                config: None,
                threads: None,
                max_seconds: Some(5),
            })
        );
    }

    #[test]
    fn refuses_bad_input() {
        assert!(p("start").is_err());
        assert!(p("init --mode turbo").is_err());
        assert!(p("init --threads 0").is_err());
        assert!(p("init --threads 257").is_err());
        assert!(p("init --threads").is_err());
        assert!(p("init --large-pages yes").is_err());
        assert!(p("init --force=yes").is_err());
        assert!(p("init extra").is_err());
        assert!(p("doctor --mode fast").is_err());
        assert!(p("selftest --seconds 3").is_err());
        assert!(p("init --mode light --mode fast").is_err());
        assert!(p("mine --job a --job b").is_err());
        assert!(p("bench --max-seconds 3").is_err());
    }
}
