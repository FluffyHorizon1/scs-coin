//! Turns a [`Probe`] into a thread count, a RandomX mode, and a large-pages
//! setting, with the reasons and warnings to show.
//!
//! None of this is consensus. A different plan changes the hash rate, never
//! a hash.

use crate::hardware::Probe;
use crate::pow::{Mode, SCRATCHPAD_BYTES};

/// Memory left for the operating system and a node when sizing threads.
pub const SYSTEM_RESERVE_BYTES: u64 = 1 << 30;

/// Upper bound on configured threads.
pub const MAX_THREADS: usize = 256;

/// Size of a large page when the system does not say (x86-64 and most
/// aarch64 Linux kernels use 2 MiB).
pub const DEFAULT_HUGE_PAGE_BYTES: u64 = 2 * 1024 * 1024;

const MIB: u64 = 1024 * 1024;

/// What bounds the thread count in one mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub cpus: usize,
    /// One thread per 2 MiB of L3 keeps each scratchpad in cache.
    pub l3: Option<usize>,
    /// Hashers that fit in memory after [`SYSTEM_RESERVE_BYTES`].
    pub memory: Option<usize>,
}

impl Limits {
    pub fn of(probe: &Probe, mode: Mode) -> Self {
        let l3 = probe.l3_bytes.map(|b| {
            usize::try_from(b / SCRATCHPAD_BYTES)
                .unwrap_or(usize::MAX)
                .max(1)
        });
        let memory = probe.memory.map(|m| {
            let usable = m.available_bytes.unwrap_or(m.total_bytes);
            let budget = usable.saturating_sub(SYSTEM_RESERVE_BYTES);
            usize::try_from(budget / mode.bytes_per_hasher()).unwrap_or(usize::MAX)
        });
        Self {
            cpus: probe.logical_cpus.max(1),
            l3,
            memory,
        }
    }

    /// The smallest bound, at least one and at most [`MAX_THREADS`].
    pub fn threads(&self) -> usize {
        let mut n = self.cpus;
        if let Some(l3) = self.l3 {
            n = n.min(l3);
        }
        if let Some(mem) = self.memory {
            n = n.min(mem);
        }
        n.clamp(1, MAX_THREADS)
    }
}

/// A recommended configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub mode: Mode,
    pub threads: usize,
    pub large_pages: bool,
    pub limits: Limits,
    /// Large pages the plan would use, in pages of the system's size.
    pub huge_pages_needed: u64,
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
    /// The caller asked for more threads than fit in free memory.
    ///
    /// `init` will not write that configuration unless `--force` is passed.
    /// `bench` and `mine` still refuse to run it: an overcommit would build
    /// one dataset per thread.
    pub exceeds_memory: bool,
}

/// Large pages for `threads` hashers in `mode`, in pages of `page_bytes`.
pub fn huge_pages_needed(mode: Mode, threads: usize, page_bytes: u64) -> u64 {
    let bytes = mode
        .large_page_bytes_per_hasher()
        .saturating_mul(threads as u64);
    bytes.div_ceil(page_bytes.max(1))
}

/// Plans for this machine. `Some` values are what the user asked for and are
/// kept, with a warning when the machine looks too small for them.
pub fn recommend(
    probe: &Probe,
    mode: Option<Mode>,
    threads: Option<usize>,
    large_pages: Option<bool>,
) -> Plan {
    let mut notes = Vec::new();
    let mut warnings = Vec::new();

    let mode = mode.unwrap_or_else(|| {
        notes.push(
            "Light mode is the default. Fast mode builds its own 2,080 MiB dataset for every \
             thread; compare the two with `scs-miner bench --mode fast`."
                .to_string(),
        );
        Mode::Light
    });

    let limits = Limits::of(probe, mode);
    let auto = limits.threads();
    if limits.memory == Some(0) {
        warnings.push(format!(
            "There is not enough free memory for one {mode}-mode thread ({} MiB plus {} MiB kept \
             for the system).",
            mode.bytes_per_hasher() / MIB,
            SYSTEM_RESERVE_BYTES / MIB
        ));
    }
    if limits.memory.is_none() {
        notes.push(format!(
            "Memory is not readable on {}, so the thread count does not account for it.",
            probe.os
        ));
    }
    let explicit = threads.is_some();
    let threads = match threads {
        Some(asked) => {
            let asked = asked.clamp(1, MAX_THREADS);
            if asked > auto {
                warnings.push(format!(
                    "{asked} threads is more than this machine supports well in {mode} mode \
                     (CPUs {}, L3 {}, memory {}); {auto} is recommended.",
                    limits.cpus,
                    limits.l3.map_or("unknown".into(), |n| n.to_string()),
                    limits.memory.map_or("unknown".into(), |n| n.to_string()),
                ));
            }
            asked
        }
        None => auto,
    };
    let exceeds_memory = explicit && limits.memory.is_some_and(|fit| threads > fit);

    let page_bytes = probe
        .memory
        .and_then(|m| m.huge_page_bytes)
        .unwrap_or(DEFAULT_HUGE_PAGE_BYTES);
    let needed = huge_pages_needed(mode, threads, page_bytes);
    let free_pages = probe.memory.map_or(0, |m| m.huge_pages_free);
    let enough = free_pages >= needed;
    let large_pages = match large_pages {
        Some(true) => {
            if !enough {
                warnings.push(format!(
                    "Large pages are on but only {free_pages} of the {needed} needed are free. \
                     Hashers will fail to start until they are reserved."
                ));
            }
            true
        }
        Some(false) => false,
        None => enough,
    };
    if !large_pages && probe.os == "linux" {
        notes.push(format!(
            "Large pages make RandomX faster. To reserve them (needs root, until reboot): \
             sudo sysctl -w vm.nr_hugepages={needed}; then set large_pages = true."
        ));
    }

    if probe.aes == Some(false) {
        warnings.push(
            "This CPU has no hardware AES. RandomX uses software AES, which is much slower."
                .to_string(),
        );
    }
    if probe.is_root == Some(true) {
        warnings.push(
            "Running as root. Run the miner as an ordinary user; it needs no privileges."
                .to_string(),
        );
    }

    Plan {
        mode,
        threads,
        large_pages,
        limits,
        huge_pages_needed: needed,
        notes,
        warnings,
        exceeds_memory,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hardware::Memory;
    use crate::pow::{CACHE_BYTES, DATASET_BYTES};

    const GIB: u64 = 1 << 30;

    fn machine(cpus: usize, avail_gib: u64, l3_mib: Option<u64>, huge_free: u64) -> Probe {
        Probe {
            os: "linux",
            arch: "x86_64",
            logical_cpus: cpus,
            memory: Some(Memory {
                total_bytes: avail_gib * GIB,
                available_bytes: Some(avail_gib * GIB),
                huge_pages_total: huge_free,
                huge_pages_free: huge_free,
                huge_page_bytes: Some(DEFAULT_HUGE_PAGE_BYTES),
            }),
            l3_bytes: l3_mib.map(|m| m * MIB),
            aes: Some(true),
            is_root: Some(false),
        }
    }

    #[test]
    fn light_is_the_default_and_threads_take_the_smallest_limit() {
        // 16 CPUs, 16 MiB L3 (8 scratchpads), plenty of memory.
        let p = recommend(&machine(16, 32, Some(16), 0), None, None, None);
        assert_eq!(p.mode, Mode::Light);
        assert_eq!(p.threads, 8);
        assert_eq!(p.limits.l3, Some(8));
        assert!(!p.large_pages);
        assert!(p.warnings.is_empty(), "{:?}", p.warnings);
    }

    #[test]
    fn memory_limits_fast_mode() {
        // 8 GiB available: 7 GiB after the reserve, 2.3 GiB per fast hasher.
        let p = recommend(&machine(8, 8, Some(32), 0), Some(Mode::Fast), None, None);
        assert_eq!(p.limits.memory, Some(3));
        assert_eq!(p.threads, 3);
    }

    #[test]
    fn too_little_memory_warns_but_keeps_one_thread() {
        let p = recommend(&machine(4, 2, None, 0), Some(Mode::Fast), None, None);
        assert_eq!(p.limits.memory, Some(0));
        assert_eq!(p.threads, 1);
        assert!(p
            .warnings
            .iter()
            .any(|w| w.contains("not enough free memory")));
    }

    #[test]
    fn asking_for_more_threads_is_kept_with_a_warning() {
        let p = recommend(&machine(4, 32, None, 0), None, Some(12), None);
        assert_eq!(p.threads, 12);
        assert!(!p.exceeds_memory);
        assert!(p.warnings.iter().any(|w| w.contains("4 is recommended")));
        let p = recommend(&machine(4, 32, None, 0), None, Some(100_000), None);
        assert_eq!(p.threads, MAX_THREADS);
    }

    #[test]
    fn asking_for_more_threads_than_memory_is_flagged() {
        // 8 GiB available, fast mode: 3 hashers fit. Asking for 8 does not.
        let p = recommend(&machine(8, 8, Some(32), 0), Some(Mode::Fast), Some(8), None);
        assert_eq!(p.limits.memory, Some(3));
        assert_eq!(p.threads, 8);
        assert!(p.exceeds_memory);
        let auto = recommend(&machine(8, 8, Some(32), 0), Some(Mode::Fast), None, None);
        assert!(!auto.exceeds_memory);
        assert_eq!(auto.threads, 3);
    }

    #[test]
    fn large_pages_follow_what_is_reserved() {
        // 4 light threads need 4 * 128 pages.
        assert_eq!(
            huge_pages_needed(Mode::Light, 4, DEFAULT_HUGE_PAGE_BYTES),
            512
        );
        assert_eq!(
            huge_pages_needed(Mode::Fast, 1, DEFAULT_HUGE_PAGE_BYTES),
            1168
        );
        let p = recommend(&machine(4, 32, None, 512), None, None, None);
        assert!(p.large_pages);
        let p = recommend(&machine(4, 32, None, 511), None, None, None);
        assert!(!p.large_pages);
        assert!(p.notes.iter().any(|n| n.contains("vm.nr_hugepages=512")));
        let p = recommend(&machine(4, 32, None, 0), None, None, Some(true));
        assert!(p.large_pages);
        assert!(p.warnings.iter().any(|w| w.contains("0 of the 512")));
        let p = recommend(&machine(4, 32, None, 4096), None, None, Some(false));
        assert!(!p.large_pages);
    }

    #[test]
    fn warns_about_soft_aes_and_root() {
        let mut m = machine(2, 8, None, 0);
        m.aes = Some(false);
        m.is_root = Some(true);
        let p = recommend(&m, None, None, None);
        assert_eq!(p.warnings.len(), 2);
    }

    #[test]
    fn unknown_memory_uses_cpus() {
        let mut m = machine(6, 8, None, 0);
        m.memory = None;
        m.os = "windows";
        let p = recommend(&m, None, None, None);
        assert_eq!(p.threads, 6);
        assert!(p
            .notes
            .iter()
            .any(|n| n.contains("not readable on windows")));
        assert!(!p.notes.iter().any(|n| n.contains("sysctl")));
    }

    #[test]
    fn per_hasher_sizes() {
        assert_eq!(
            Mode::Light.bytes_per_hasher(),
            CACHE_BYTES + SCRATCHPAD_BYTES
        );
        assert_eq!(
            Mode::Fast.bytes_per_hasher(),
            DATASET_BYTES + CACHE_BYTES + SCRATCHPAD_BYTES
        );
    }
}
