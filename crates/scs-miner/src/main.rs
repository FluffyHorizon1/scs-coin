//! `scs-miner`: mining setup for the SCS Coin private testnet.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use scs_miner::cli::{self, Command, USAGE};
use scs_miner::config::{self, MinerConfig};
use scs_miner::hardware::{self, Probe};
use scs_miner::hex;
use scs_miner::job::{target_with_bits, Job, TargetRule};
use scs_miner::plan::{self, Plan};
use scs_miner::pow::{self, Hasher, HasherOptions, Mode};
use scs_miner::search::{self, Outcome, SearchParams};

const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_EXHAUSTED: u8 = 3;
const EXIT_TIMED_OUT: u8 = 4;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    match command {
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("scs-miner {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Init {
            config,
            mode,
            threads,
            large_pages,
            force,
        } => finish(init(config, mode, threads, large_pages, force)),
        Command::Doctor { config } => finish(doctor(config)),
        Command::Selftest { fast } => finish(selftest(fast)),
        Command::Bench {
            config,
            mode,
            threads,
            seconds,
        } => finish(bench(config, mode, threads, seconds)),
        Command::Mine {
            job,
            config,
            threads,
            max_seconds,
        } => finish(mine(&job, config, threads, max_seconds)),
    }
}

fn finish(result: Result<u8, String>) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(EXIT_ERROR)
        }
    }
}

fn banner() {
    println!(
        "SCS testnet miner ({}). Private testnet only; testnet coins have no value.\n",
        scs_emission::network::TESTNET_NETWORK_ID
    );
}

fn gib(bytes: u64) -> String {
    format!("{:.1} GiB", bytes as f64 / (1u64 << 30) as f64)
}

fn mib(bytes: u64) -> String {
    format!("{} MiB", bytes >> 20)
}

fn yes_no(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "unknown",
    }
}

fn print_machine(probe: &Probe) {
    println!("This machine");
    println!("  OS / arch       {} / {}", probe.os, probe.arch);
    println!("  Logical CPUs    {}", probe.logical_cpus);
    match probe.memory {
        Some(m) => {
            let avail = m
                .available_bytes
                .map_or(String::new(), |a| format!(", {} available", gib(a)));
            println!("  Memory          {} total{avail}", gib(m.total_bytes));
            match m.huge_page_bytes {
                Some(size) => println!(
                    "  Large pages     {} free of {} ({} each)",
                    m.huge_pages_free,
                    m.huge_pages_total,
                    mib(size)
                ),
                None => println!("  Large pages     unknown"),
            }
        }
        None => println!("  Memory          unknown"),
    }
    println!(
        "  L3 cache        {}",
        probe.l3_bytes.map_or("unknown".into(), mib)
    );
    println!("  Hardware AES    {}", yes_no(probe.aes));
    println!("  RandomX flags   {:?}", pow::base_flags(true));
    println!();
}

fn print_plan(title: &str, plan: &Plan) {
    println!("{title}");
    println!("  Mode            {}", plan.mode);
    println!("  Threads         {}", plan.threads);
    println!(
        "  Large pages     {} ({} needed)",
        pow::on_off_str(plan.large_pages),
        plan.huge_pages_needed
    );
    println!(
        "  Memory used     {}",
        gib(plan.mode.bytes_per_hasher() * plan.threads as u64)
    );
    for n in &plan.notes {
        println!("  note: {n}");
    }
    for w in &plan.warnings {
        println!("  warning: {w}");
    }
    println!();
}

/// The configuration file to use: `explicit` if given (it must load), else
/// the default path if a file is there.
fn resolve_config(explicit: Option<PathBuf>) -> Result<Option<(PathBuf, MinerConfig)>, String> {
    let (path, required) = match explicit {
        Some(p) => (p, true),
        None => match config::default_path() {
            Some(p) => (p, false),
            None => return Ok(None),
        },
    };
    if !required && !path.exists() {
        return Ok(None);
    }
    config::load(&path)
        .map(|c| Some((path.clone(), c)))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn init(
    path: Option<PathBuf>,
    mode: Option<Mode>,
    threads: Option<usize>,
    large_pages: Option<bool>,
    force: bool,
) -> Result<u8, String> {
    banner();
    let probe = hardware::probe();
    print_machine(&probe);
    let plan = plan::recommend(&probe, mode, threads, large_pages);
    print_plan("Plan", &plan);
    if plan.exceeds_memory && !force {
        let fit = plan.limits.memory.unwrap_or(0);
        return Err(format!(
            "{} {} threads do not fit in free memory ({} do). Pass --force to write this \
             configuration anyway. `scs-miner bench` and `scs-miner mine` still refuse to run it.",
            plan.threads, plan.mode, fit
        ));
    }
    let path = path
        .or_else(config::default_path)
        .ok_or("no home directory is set; pass --config PATH")?;
    let cfg = MinerConfig::from_plan(&plan);
    config::write(&path, &cfg, force).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{} already exists; pass --force to replace it",
                path.display()
            )
        } else {
            format!("{}: {e}", path.display())
        }
    })?;
    println!("Wrote {}", path.display());
    println!("Next: `scs-miner selftest`, then `scs-miner bench`.");
    Ok(0)
}

fn doctor(explicit: Option<PathBuf>) -> Result<u8, String> {
    banner();
    let probe = hardware::probe();
    print_machine(&probe);
    print_plan(
        "Recommended, light mode",
        &plan::recommend(&probe, Some(Mode::Light), None, None),
    );
    print_plan(
        "Recommended, fast mode",
        &plan::recommend(&probe, Some(Mode::Fast), None, None),
    );
    match resolve_config(explicit)? {
        Some((path, cfg)) => {
            let checked = plan::recommend(
                &probe,
                Some(cfg.mode),
                Some(cfg.threads as usize),
                Some(cfg.large_pages),
            );
            println!("Configuration {}", path.display());
            println!(
                "  network {}, {} threads, {} mode, large pages {}, jit {}",
                cfg.network,
                cfg.threads,
                cfg.mode,
                pow::on_off_str(cfg.large_pages),
                pow::on_off_str(cfg.jit)
            );
            if checked.warnings.is_empty() {
                println!("  fits this machine");
            }
            for w in &checked.warnings {
                println!("  warning: {w}");
            }
        }
        None => println!("No configuration file yet. Run `scs-miner init`."),
    }
    Ok(0)
}

/// Settings for bench and mine: the configuration if there is one, the
/// plan otherwise, with command-line overrides on top. Refuses a thread
/// count the memory cannot hold.
fn run_settings(
    explicit: Option<PathBuf>,
    mode: Option<Mode>,
    threads: Option<usize>,
) -> Result<(HasherOptions, usize), String> {
    let probe = hardware::probe();
    let (mode, threads, large_pages, jit) = match resolve_config(explicit)? {
        Some((path, cfg)) => {
            println!("Using {}", path.display());
            (
                mode.unwrap_or(cfg.mode),
                Some(threads.unwrap_or(cfg.threads as usize)),
                Some(cfg.large_pages),
                cfg.jit,
            )
        }
        None => {
            println!("No configuration file; using the plan for this machine.");
            (mode.unwrap_or(Mode::Light), threads, None, true)
        }
    };
    let plan = plan::recommend(&probe, Some(mode), threads, large_pages);
    for w in &plan.warnings {
        println!("warning: {w}");
    }
    if let Some(fit) = plan.limits.memory {
        if plan.threads > fit {
            return Err(format!(
                "{} {mode}-mode threads need {} and only {fit} fit in free memory; pass --threads {}",
                plan.threads,
                gib(mode.bytes_per_hasher() * plan.threads as u64),
                fit.max(1)
            ));
        }
    }
    Ok((
        HasherOptions {
            mode,
            large_pages: plan.large_pages,
            jit,
        },
        plan.threads,
    ))
}

fn bench(
    explicit: Option<PathBuf>,
    mode: Option<Mode>,
    threads: Option<usize>,
    seconds: u64,
) -> Result<u8, String> {
    banner();
    let (options, threads) = run_settings(explicit, mode, threads)?;
    println!(
        "Benchmark: {} thread(s), {} mode, large pages {}, jit {}, {seconds} s.",
        threads,
        options.mode,
        pow::on_off_str(options.large_pages),
        pow::on_off_str(options.jit)
    );
    if options.mode == Mode::Fast {
        println!("Building one 2,080 MiB dataset per thread first. This can take a minute.");
    }
    let params = SearchParams {
        key: pow::TESTNET_KEY.to_vec(),
        options,
        threads,
    };
    let stats = search::bench(&params, Duration::from_secs(seconds)).map_err(|e| e.to_string())?;
    println!("Setup           {:.1} s", stats.setup.as_secs_f64());
    println!(
        "Hashes          {} in {:.1} s",
        stats.hashes,
        stats.hashing.as_secs_f64()
    );
    println!("Hash rate       {:.1} H/s", stats.hashes_per_second());
    println!(
        "Per thread      {:.1} H/s",
        stats.hashes_per_second() / threads as f64
    );
    Ok(0)
}

fn mine(
    job_path: &Path,
    explicit: Option<PathBuf>,
    threads: Option<usize>,
    max_seconds: Option<u64>,
) -> Result<u8, String> {
    banner();
    let text =
        std::fs::read_to_string(job_path).map_err(|e| format!("{}: {e}", job_path.display()))?;
    let job = Job::from_toml(&text).map_err(|e| format!("{}: {e}", job_path.display()))?;
    let (options, threads) = run_settings(explicit, None, threads)?;
    eprintln!(
        "Mining {} ({}-byte blob, nonce at {}, rule {}) on {threads} thread(s), {} mode.",
        job_path.display(),
        job.blob().len(),
        job.nonce_offset(),
        job.rule(),
        options.mode
    );
    let params = SearchParams {
        key: pow::TESTNET_KEY.to_vec(),
        options,
        threads,
    };
    let (outcome, stats) = search::mine(
        &job,
        &params,
        max_seconds.map(Duration::from_secs),
        Duration::from_secs(10),
        |hashes, elapsed| {
            let rate = hashes as f64 / elapsed.as_secs_f64().max(1e-9);
            eprintln!(
                "  {hashes} hashes, {rate:.1} H/s, {:.0} s",
                elapsed.as_secs_f64()
            );
        },
    )
    .map_err(|e| e.to_string())?;
    eprintln!(
        "{} hashes in {:.1} s ({:.1} H/s), setup {:.1} s.",
        stats.hashes,
        stats.hashing.as_secs_f64(),
        stats.hashes_per_second(),
        stats.setup.as_secs_f64()
    );
    match outcome {
        Outcome::Found(solution) => {
            // Check the solution with a separate light-mode hasher before
            // reporting it.
            let checker = Hasher::new(
                pow::TESTNET_KEY,
                HasherOptions {
                    mode: Mode::Light,
                    large_pages: false,
                    jit: options.jit,
                },
            )
            .map_err(|e| e.to_string())?;
            let again = checker.hash(&solution.blob).map_err(|e| e.to_string())?;
            if again != solution.hash
                || !job.meets(&again)
                || job.blob_with_nonce(solution.nonce) != solution.blob
            {
                return Err("the solution failed its re-check; it is not reported".into());
            }
            println!("found = true");
            println!("nonce = {}", solution.nonce);
            println!(
                "nonce_bytes = \"{}\"",
                hex::encode(&solution.nonce.to_le_bytes())
            );
            println!("hash = \"{}\"", hex::encode(&solution.hash));
            println!("blob = \"{}\"", hex::encode(&solution.blob));
            Ok(0)
        }
        Outcome::Exhausted => {
            println!("found = false");
            eprintln!("Every nonce from start_nonce to 4294967295 was tried.");
            Ok(EXIT_EXHAUSTED)
        }
        Outcome::TimedOut => {
            println!("found = false");
            eprintln!("Stopped at the time limit.");
            Ok(EXIT_TIMED_OUT)
        }
    }
}

fn report(ok: bool, name: &str, detail: &str) -> bool {
    println!("  {} {name}{detail}", if ok { "PASS" } else { "FAIL" });
    ok
}

fn selftest(fast: bool) -> Result<u8, String> {
    banner();
    let mut all_ok = true;

    println!("RandomX reference vectors (tevador/RandomX tests a to e) and the testnet key");
    let mut runs = vec![(Mode::Light, true), (Mode::Light, false)];
    if fast {
        runs.push((Mode::Fast, true));
    }
    for (mode, jit) in runs {
        match pow::check_reference_vectors(mode, jit, false) {
            Ok(results) => {
                for r in results {
                    let detail = if r.passed() {
                        String::new()
                    } else {
                        format!(": expected {}, got {}", r.expected_hex, r.actual_hex)
                    };
                    all_ok &= report(r.passed(), &r.name, &detail);
                }
            }
            Err(e) => {
                all_ok &= report(false, &format!("{mode} mode, jit {jit}"), &format!(": {e}"))
            }
        }
    }
    println!();

    println!("Mining round trip (synthetic job, 2^250 - 1 target, 2 threads, light mode)");
    let checker = Hasher::testnet_light().map_err(|e| e.to_string())?;
    let blob: Vec<u8> = (0u8..76).collect();
    for rule in [TargetRule::LittleEndianAtMost, TargetRule::BigEndianAtMost] {
        let name = format!("rule {rule}");
        let job = Job::new(blob.clone(), 39, target_with_bits(250), rule, 0)
            .map_err(|e| e.to_string())?;
        let params = SearchParams {
            key: pow::TESTNET_KEY.to_vec(),
            options: HasherOptions::light(),
            threads: 2,
        };
        let result = search::mine(
            &job,
            &params,
            Some(Duration::from_secs(300)),
            Duration::from_secs(3600),
            |_, _| {},
        );
        match result {
            Ok((Outcome::Found(s), stats)) => {
                let again = checker.hash(&s.blob).map_err(|e| e.to_string())?;
                let ok =
                    again == s.hash && job.meets(&again) && job.blob_with_nonce(s.nonce) == s.blob;
                all_ok &= report(
                    ok,
                    &name,
                    &format!(": nonce {} after {} hashes", s.nonce, stats.hashes),
                );
            }
            Ok((other, _)) => all_ok &= report(false, &name, &format!(": {other:?}")),
            Err(e) => all_ok &= report(false, &name, &format!(": {e}")),
        }
    }
    println!();

    if all_ok {
        println!("All checks passed.");
        Ok(0)
    } else {
        println!("Some checks failed. Do not mine with this build.");
        Ok(EXIT_ERROR)
    }
}
