//! The `scs-miner` binary, run as a user would run it. `HOME` and `APPDATA`
//! point at a scratch directory so the real configuration is never touched.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use scs_miner::hex;
use scs_miner::job::{target_with_bits, Job, TargetRule};
use scs_miner::pow::Hasher;

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("scs-miner-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_scs-miner"))
            .args(args)
            .env("HOME", &self.0)
            .env("APPDATA", &self.0)
            .output()
            .unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn help_and_usage_errors() {
    let dir = Scratch::new("help");
    let out = dir.run(&["--help"]);
    assert!(out.status.success());
    assert!(text(&out.stdout).contains("scs-miner init"));

    let out = dir.run(&["init", "--threads", "0"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out.stderr).contains("--threads must be"));
}

#[test]
fn init_writes_once_and_doctor_reads_it() {
    let dir = Scratch::new("init");
    let cfg = dir.path("conf/scs-miner.toml");

    let out = dir.run(&["init", "--config", s(&cfg), "--threads", "2"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let written = std::fs::read_to_string(&cfg).unwrap();
    assert!(written.contains("network = \"scs-testnet-1\""));
    assert!(written.contains("threads = 2"));

    let out = dir.run(&["init", "--config", s(&cfg), "--threads", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("--force"));
    assert_eq!(std::fs::read_to_string(&cfg).unwrap(), written);

    let out = dir.run(&["init", "--config", s(&cfg), "--threads", "1", "--force"]);
    assert!(out.status.success());
    assert!(std::fs::read_to_string(&cfg)
        .unwrap()
        .contains("threads = 1"));

    let out = dir.run(&["doctor", "--config", s(&cfg)]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let report = text(&out.stdout);
    assert!(report.contains("Logical CPUs"));
    assert!(report.contains("Configuration"));
}

#[test]
fn init_uses_the_home_directory_by_default() {
    let dir = Scratch::new("default");
    let out = dir.run(&["init", "--threads", "1"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(dir.path(".scs-testnet/scs-miner.toml").exists());
    let out = dir.run(&["doctor"]);
    assert!(text(&out.stdout).contains(".scs-testnet"));
}

#[test]
fn doctor_refuses_a_mainnet_config() {
    let dir = Scratch::new("mainnet");
    let cfg = dir.path("bad.toml");
    std::fs::write(
        &cfg,
        "network = \"scs-mainnet\"\nthreads = 1\nmode = \"light\"\nlarge_pages = false\njit = true\n",
    )
    .unwrap();
    let out = dir.run(&["doctor", "--config", s(&cfg)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("names network \"scs-mainnet\""));
}

#[test]
fn mine_finds_a_nonce_that_checks() {
    let dir = Scratch::new("mine");
    let cfg = dir.path("scs-miner.toml");
    assert!(dir
        .run(&["init", "--config", s(&cfg), "--threads", "2"])
        .status
        .success());

    let job = Job::new(
        (0u8..80).collect(),
        39,
        target_with_bits(252),
        TargetRule::LittleEndianAtMost,
        0,
    )
    .unwrap();
    let job_path = dir.path("job.toml");
    std::fs::write(&job_path, job.to_toml()).unwrap();

    let out = dir.run(&["mine", "--job", s(&job_path), "--config", s(&cfg)]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("found = true"));
    let field = |name: &str| {
        stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name} = ")))
            .unwrap()
            .trim_matches('"')
            .to_string()
    };
    let nonce: u32 = field("nonce").parse().unwrap();
    let blob = hex::decode(&field("blob")).unwrap();
    let hash = hex::decode_32(&field("hash")).unwrap();
    assert_eq!(blob, job.blob_with_nonce(nonce));
    assert_eq!(Hasher::testnet_light().unwrap().hash(&blob).unwrap(), hash);
    assert!(job.meets(&hash));
}

#[test]
fn mine_needs_the_target_rule_decided() {
    let dir = Scratch::new("norule");
    let job_path = dir.path("job.toml");
    let job = Job::new(
        vec![0; 76],
        39,
        [0xff; 32],
        TargetRule::LittleEndianAtMost,
        0,
    )
    .unwrap();
    let without_rule: String = job
        .to_toml()
        .lines()
        .filter(|l| !l.starts_with("target_rule"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&job_path, without_rule).unwrap();
    let out = dir.run(&["mine", "--job", s(&job_path), "--threads", "1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("PROVISIONAL, pending Finnian's decision on B-N5"));
}

#[test]
fn mine_stops_at_the_time_limit() {
    let dir = Scratch::new("timeout");
    let job_path = dir.path("job.toml");
    let job = Job::new(vec![9; 76], 39, [0; 32], TargetRule::LittleEndianAtMost, 0).unwrap();
    std::fs::write(&job_path, job.to_toml()).unwrap();
    let out = dir.run(&[
        "mine",
        "--job",
        s(&job_path),
        "--threads",
        "1",
        "--max-seconds",
        "1",
    ]);
    assert_eq!(out.status.code(), Some(4), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("found = false"));
}
