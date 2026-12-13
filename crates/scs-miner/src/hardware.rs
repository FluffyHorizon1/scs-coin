//! What this machine has for RandomX: CPUs, memory, large pages, L3 cache,
//! and AES instructions. Read-only.
//!
//! Linux is read from `/proc` and `/sys`. macOS is read with `sysctl`. Other
//! systems report what the Rust standard library knows (the CPU count and
//! AES support), and the plan treats the rest as unknown.

use std::collections::BTreeMap;
use std::path::Path;

/// Memory figures from `/proc/meminfo` (Linux) or `sysctl` (macOS).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Memory {
    pub total_bytes: u64,
    /// Memory the kernel estimates is available without swapping.
    pub available_bytes: Option<u64>,
    pub huge_pages_total: u64,
    pub huge_pages_free: u64,
    pub huge_page_bytes: Option<u64>,
}

impl Memory {
    pub fn huge_pages_free_bytes(&self) -> u64 {
        self.huge_pages_free
            .saturating_mul(self.huge_page_bytes.unwrap_or(0))
    }
}

/// One CPU cache as `/sys/devices/system/cpu/cpu*/cache/index*` describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntry {
    pub level: u8,
    pub size_bytes: u64,
    /// The CPUs that share this cache, as the kernel lists them.
    pub shared_cpu_list: String,
}

/// A snapshot of this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    pub os: &'static str,
    pub arch: &'static str,
    pub logical_cpus: usize,
    pub memory: Option<Memory>,
    /// Total L3 across distinct caches (several on multi-chiplet CPUs).
    pub l3_bytes: Option<u64>,
    /// Hardware AES. RandomX falls back to a much slower software AES.
    pub aes: Option<bool>,
    /// Whether this process runs as root (Linux only).
    pub is_root: Option<bool>,
}

/// Parses `/proc/meminfo`. Returns `None` without a `MemTotal` line.
pub fn parse_meminfo(text: &str) -> Option<Memory> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let Some(Ok(value)) = parts.next().map(str::parse::<u64>) else {
            continue;
        };
        let scale = match parts.next() {
            Some("kB") => 1024,
            None => 1,
            Some(_) => continue,
        };
        fields.insert(key.trim().to_string(), value.saturating_mul(scale));
    }
    Some(Memory {
        total_bytes: *fields.get("MemTotal")?,
        available_bytes: fields.get("MemAvailable").copied(),
        huge_pages_total: fields.get("HugePages_Total").copied().unwrap_or(0),
        huge_pages_free: fields.get("HugePages_Free").copied().unwrap_or(0),
        huge_page_bytes: fields.get("Hugepagesize").copied(),
    })
}

/// Parses a sysfs cache size such as `32768K`, `8M`, or `1024`.
pub fn parse_cache_size(text: &str) -> Option<u64> {
    let text = text.trim();
    let (digits, scale) = match text.as_bytes().last()? {
        b'K' => (&text[..text.len() - 1], 1024),
        b'M' => (&text[..text.len() - 1], 1024 * 1024),
        b'G' => (&text[..text.len() - 1], 1024 * 1024 * 1024),
        _ => (text, 1),
    };
    digits.parse::<u64>().ok()?.checked_mul(scale)
}

/// Sums the distinct L3 caches. Two entries with the same CPU list are the
/// same cache seen from two CPUs.
pub fn total_l3_bytes(entries: &[CacheEntry]) -> Option<u64> {
    let mut distinct = BTreeMap::new();
    for e in entries.iter().filter(|e| e.level == 3) {
        distinct.insert(e.shared_cpu_list.trim().to_string(), e.size_bytes);
    }
    if distinct.is_empty() {
        None
    } else {
        Some(distinct.values().fold(0u64, |a, b| a.saturating_add(*b)))
    }
}

/// Reads the effective user id from `/proc/self/status`.
pub fn parse_effective_uid(status: &str) -> Option<u64> {
    let line = status.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn linux_cache_entries() -> Vec<CacheEntry> {
    let mut out = Vec::new();
    let Ok(cpus) = std::fs::read_dir("/sys/devices/system/cpu") else {
        return out;
    };
    for cpu in cpus.flatten() {
        let name = cpu.file_name();
        let name = name.to_string_lossy();
        let is_cpu = name
            .strip_prefix("cpu")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        if !is_cpu {
            continue;
        }
        let Ok(indexes) = std::fs::read_dir(cpu.path().join("cache")) else {
            continue;
        };
        for index in indexes.flatten() {
            let dir = index.path();
            let level = read(dir.join("level")).and_then(|s| s.trim().parse::<u8>().ok());
            let size = read(dir.join("size")).and_then(|s| parse_cache_size(&s));
            let shared = read(dir.join("shared_cpu_list"));
            if let (Some(level), Some(size_bytes), Some(shared_cpu_list)) = (level, size, shared) {
                out.push(CacheEntry {
                    level,
                    size_bytes,
                    shared_cpu_list,
                });
            }
        }
    }
    out
}

fn sysctl_u64(name: &str) -> Option<u64> {
    let out = std::process::Command::new("sysctl")
        .args(["-n", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()?.trim().parse().ok()
}

#[allow(unreachable_code)]
fn detect_aes() -> Option<bool> {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        return Some(std::arch::is_x86_feature_detected!("aes"));
    }
    #[cfg(target_arch = "aarch64")]
    {
        return Some(std::arch::is_aarch64_feature_detected!("aes"));
    }
    None
}

/// Reads this machine.
pub fn probe() -> Probe {
    let logical_cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let (memory, l3_bytes, is_root) = match std::env::consts::OS {
        "linux" => (
            read("/proc/meminfo").and_then(|t| parse_meminfo(&t)),
            total_l3_bytes(&linux_cache_entries()),
            read("/proc/self/status")
                .and_then(|t| parse_effective_uid(&t))
                .map(|uid| uid == 0),
        ),
        "macos" => (
            sysctl_u64("hw.memsize").map(|total_bytes| Memory {
                total_bytes,
                ..Memory::default()
            }),
            sysctl_u64("hw.l3cachesize").filter(|&n| n > 0),
            None,
        ),
        _ => (None, None, None),
    };
    Probe {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        logical_cpus,
        memory,
        l3_bytes,
        aes: detect_aes(),
        is_root,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:       16473600 kB\n\
        MemFree:        15473600 kB\n\
        MemAvailable:   16102400 kB\n\
        HugePages_Total:    1280\n\
        HugePages_Free:     1200\n\
        HugePages_Rsvd:        0\n\
        Hugepagesize:       2048 kB\n\
        Weird line\n";

    #[test]
    fn reads_meminfo() {
        let m = parse_meminfo(MEMINFO).unwrap();
        assert_eq!(m.total_bytes, 16_473_600 * 1024);
        assert_eq!(m.available_bytes, Some(16_102_400 * 1024));
        assert_eq!(m.huge_pages_total, 1280);
        assert_eq!(m.huge_pages_free, 1200);
        assert_eq!(m.huge_page_bytes, Some(2 * 1024 * 1024));
        assert_eq!(m.huge_pages_free_bytes(), 1200 * 2 * 1024 * 1024);
    }

    #[test]
    fn meminfo_without_total_is_unknown() {
        assert_eq!(parse_meminfo("MemFree: 1 kB\n"), None);
        assert_eq!(parse_meminfo(""), None);
    }

    #[test]
    fn meminfo_without_huge_pages_is_zero() {
        let m = parse_meminfo("MemTotal: 1024 kB\n").unwrap();
        assert_eq!(m.huge_pages_free_bytes(), 0);
        assert_eq!(m.available_bytes, None);
    }

    #[test]
    fn reads_cache_sizes() {
        assert_eq!(parse_cache_size("32768K\n"), Some(32 * 1024 * 1024));
        assert_eq!(parse_cache_size("8M"), Some(8 * 1024 * 1024));
        assert_eq!(parse_cache_size("1024"), Some(1024));
        assert_eq!(parse_cache_size("K"), None);
        assert_eq!(parse_cache_size(""), None);
        assert_eq!(parse_cache_size("x"), None);
    }

    #[test]
    fn sums_distinct_l3_caches() {
        let l3 = |cpus: &str| CacheEntry {
            level: 3,
            size_bytes: 32 << 20,
            shared_cpu_list: format!("{cpus}\n"),
        };
        let l2 = CacheEntry {
            level: 2,
            size_bytes: 1 << 20,
            shared_cpu_list: "0".into(),
        };
        // Two chiplets, each cache seen from two CPUs.
        let entries = [l3("0-7"), l3("0-7"), l3("8-15"), l3("8-15"), l2];
        assert_eq!(total_l3_bytes(&entries), Some(64 << 20));
        assert_eq!(total_l3_bytes(&entries[4..]), None);
    }

    #[test]
    fn reads_effective_uid() {
        let status = "Name:\tscs-miner\nUid:\t1000\t0\t0\t0\nGid:\t1000\n";
        assert_eq!(parse_effective_uid(status), Some(0));
        assert_eq!(parse_effective_uid("Name: x\n"), None);
    }

    #[test]
    fn probe_runs() {
        let p = probe();
        assert!(p.logical_cpus >= 1);
        assert_eq!(p.os, std::env::consts::OS);
    }
}
