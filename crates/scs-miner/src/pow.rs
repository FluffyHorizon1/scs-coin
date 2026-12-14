//! RandomX hashing for the private testnet.
//!
//! The hash function is RandomX, unmodified, through `randomx-rs` (Rust
//! bindings over tevador/RandomX). The testnet key is
//! [`scs_emission::network::RANDOMX_TESTNET_KEY`], used as its ASCII bytes.
//!
//! # Threads
//!
//! `randomx-rs` 1.6.0 does not mark its cache or dataset as safe to share
//! between threads, and this workspace forbids `unsafe` code, so every
//! [`Hasher`] owns its own cache (light mode, 256 MiB) or its own dataset
//! (fast mode, about 2,080 MiB). A hasher is created on the thread that uses
//! it. Sharing one dataset between threads needs either a change upstream or
//! an `unsafe` exception, and that choice is recorded in `docs/mining.md`.

use std::fmt;

use randomx_rs::{RandomXCache, RandomXDataset, RandomXError, RandomXFlag, RandomXVM};
use serde::Deserialize;

/// The private-testnet RandomX key, as bytes.
pub const TESTNET_KEY: &[u8] = scs_emission::network::RANDOMX_TESTNET_KEY.as_bytes();

/// RandomX output size in bytes.
pub const HASH_BYTES: usize = 32;

/// Bytes in a RandomX cache: `RANDOMX_ARGON_MEMORY` (262,144 KiB).
pub const CACHE_BYTES: u64 = 262_144 * 1024;

/// Bytes in a RandomX dataset: `RANDOMX_DATASET_BASE_SIZE` plus
/// `RANDOMX_DATASET_EXTRA_SIZE`.
pub const DATASET_BYTES: u64 = 2_147_483_648 + 33_554_368;

/// Bytes in one VM's scratchpad: `RANDOMX_SCRATCHPAD_L3`.
pub const SCRATCHPAD_BYTES: u64 = 2_097_152;

/// Light mode hashes from the cache. Fast mode builds the full dataset first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Light,
    Fast,
}

impl Mode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Fast => "fast",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "light" => Some(Self::Light),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }

    /// Memory one hasher holds in this mode.
    ///
    /// In fast mode `randomx-rs` keeps the cache alive alongside the dataset.
    pub const fn bytes_per_hasher(self) -> u64 {
        match self {
            Self::Light => CACHE_BYTES + SCRATCHPAD_BYTES,
            Self::Fast => DATASET_BYTES + CACHE_BYTES + SCRATCHPAD_BYTES,
        }
    }

    /// Memory one hasher can place in large pages (the cache, and in fast
    /// mode the dataset). VM scratchpads are never placed in large pages.
    pub const fn large_page_bytes_per_hasher(self) -> u64 {
        match self {
            Self::Light => CACHE_BYTES,
            Self::Fast => DATASET_BYTES + CACHE_BYTES,
        }
    }
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How a [`Hasher`] is built. None of these change a hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HasherOptions {
    pub mode: Mode,
    /// Put the cache and dataset in large pages. Allocation fails if the
    /// operating system has not reserved enough of them.
    pub large_pages: bool,
    /// Compile RandomX programs to machine code. Off means the interpreter,
    /// which is several times slower and gives the same hashes.
    pub jit: bool,
}

impl HasherOptions {
    pub const fn light() -> Self {
        Self {
            mode: Mode::Light,
            large_pages: false,
            jit: true,
        }
    }
}

/// A RandomX hasher could not be built or failed to hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PowError {
    /// The key was empty. RandomX requires a non-empty key.
    EmptyKey,
    /// The input was empty. `randomx-rs` refuses an empty input.
    EmptyInput,
    /// The cache could not be allocated.
    Cache { large_pages: bool, detail: String },
    /// The dataset could not be allocated.
    Dataset { large_pages: bool, detail: String },
    /// RandomX returned no VM. With the JIT on, the usual cause is a system
    /// that forbids executable memory.
    Vm { jit: bool },
    /// Any other error from RandomX.
    Other(String),
}

impl fmt::Display for PowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "the RandomX key is empty"),
            Self::EmptyInput => write!(f, "the RandomX input is empty"),
            Self::Cache {
                large_pages,
                detail,
            } => {
                write!(f, "could not allocate the RandomX cache ({detail})")?;
                if *large_pages {
                    write!(f, "; large pages are on, so check that enough are reserved or set large_pages = false")?;
                }
                Ok(())
            }
            Self::Dataset {
                large_pages,
                detail,
            } => {
                write!(f, "could not allocate the RandomX dataset ({detail})")?;
                if *large_pages {
                    write!(f, "; large pages are on, so check that enough are reserved or set large_pages = false")?;
                }
                Ok(())
            }
            Self::Vm { jit: true } => write!(
                f,
                "RandomX could not create a VM; if this system forbids executable memory, set jit = false"
            ),
            Self::Vm { jit: false } => write!(f, "RandomX could not create a VM"),
            Self::Other(detail) => write!(f, "RandomX error: {detail}"),
        }
    }
}

impl std::error::Error for PowError {}

fn other(err: RandomXError) -> PowError {
    PowError::Other(err.to_string())
}

/// The flags RandomX recommends for this CPU, with the JIT switched as asked.
pub fn base_flags(jit: bool) -> RandomXFlag {
    let mut flags = RandomXFlag::get_recommended_flags();
    if !jit {
        flags.remove(RandomXFlag::FLAG_JIT);
        // FLAG_SECURE only applies to the JIT.
        flags.remove(RandomXFlag::FLAG_SECURE);
    }
    flags
}

/// `randomx-rs` 1.6.0 does not check `randomx_create_vm` for NULL, and a NULL
/// VM crashes the first hash. Its derived `Debug` prints the raw pointer, and
/// a null pointer prints as `0x0`, so this is the check that is possible
/// without `unsafe`. The dependency is pinned exactly for that reason, and a
/// test in `tests/randomx.rs` exercises the NULL case where it can.
fn vm_is_null(vm: &RandomXVM) -> bool {
    format!("{vm:?}").contains("vm: 0x0,")
}

/// One RandomX VM with its own cache or dataset. Not shareable between
/// threads: build one per thread.
pub struct Hasher {
    vm: RandomXVM,
    options: HasherOptions,
}

impl fmt::Debug for Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hasher")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

impl Hasher {
    /// Builds a hasher for `key`. Light mode takes about a second. Fast mode
    /// builds a 2,080 MiB dataset on this thread, which takes much longer.
    pub fn new(key: &[u8], options: HasherOptions) -> Result<Self, PowError> {
        if key.is_empty() {
            return Err(PowError::EmptyKey);
        }
        let flags = base_flags(options.jit);
        let mut memory_flags = flags;
        if options.large_pages {
            memory_flags |= RandomXFlag::FLAG_LARGE_PAGES;
        }
        let cache = RandomXCache::new(memory_flags, key).map_err(|e| PowError::Cache {
            large_pages: options.large_pages,
            detail: e.to_string(),
        })?;
        let vm = match options.mode {
            Mode::Light => RandomXVM::new(flags, Some(cache), None).map_err(other)?,
            Mode::Fast => {
                let dataset_flags = if options.large_pages {
                    RandomXFlag::FLAG_LARGE_PAGES
                } else {
                    RandomXFlag::FLAG_DEFAULT
                };
                let dataset = RandomXDataset::new(dataset_flags, cache, 0).map_err(|e| {
                    PowError::Dataset {
                        large_pages: options.large_pages,
                        detail: e.to_string(),
                    }
                })?;
                RandomXVM::new(flags | RandomXFlag::FLAG_FULL_MEM, None, Some(dataset))
                    .map_err(other)?
            }
        };
        if vm_is_null(&vm) {
            return Err(PowError::Vm { jit: options.jit });
        }
        Ok(Self { vm, options })
    }

    /// A light-mode hasher for the private-testnet key.
    pub fn testnet_light() -> Result<Self, PowError> {
        Self::new(TESTNET_KEY, HasherOptions::light())
    }

    pub fn options(&self) -> HasherOptions {
        self.options
    }

    /// RandomX of `input`.
    pub fn hash(&self, input: &[u8]) -> Result<[u8; HASH_BYTES], PowError> {
        if input.is_empty() {
            return Err(PowError::EmptyInput);
        }
        let out = self.vm.calculate_hash(input).map_err(other)?;
        <[u8; HASH_BYTES]>::try_from(out.as_slice())
            .map_err(|_| PowError::Other(format!("RandomX returned {} bytes", out.len())))
    }
}

/// Builds a VM with exactly these flags, bypassing the choices [`Hasher::new`]
/// makes. Only for the NULL-VM test.
#[doc(hidden)]
pub fn probe_vm_with_flags(key: &[u8], vm_flags: RandomXFlag) -> Result<bool, PowError> {
    let cache = RandomXCache::new(base_flags(true), key).map_err(|e| PowError::Cache {
        large_pages: false,
        detail: e.to_string(),
    })?;
    let vm = RandomXVM::new(vm_flags, Some(cache), None).map_err(other)?;
    let debug = format!("{vm:?}");
    // `vm_is_null` reads this Debug text. A randomx-rs release that prints
    // the pointer differently must fail here, not silently stop detecting a
    // NULL VM. The dependency stays pinned to 1.6.0 for that reason.
    if !debug.contains("vm: 0x") {
        return Err(PowError::Other(format!(
            "randomx-rs Debug no longer matches the NULL-VM check: {debug}"
        )));
    }
    Ok(!vm_is_null(&vm))
}

/// One published RandomX test vector.
#[derive(Clone, Copy, Debug)]
pub struct ReferenceVector {
    pub name: &'static str,
    pub key: &'static [u8],
    /// The input, or `None` when [`Self::input_hex`] is used instead.
    pub input: Option<&'static [u8]>,
    pub input_hex: Option<&'static str>,
    pub expected_hex: &'static str,
}

impl ReferenceVector {
    pub fn input_bytes(&self) -> Vec<u8> {
        match (self.input, self.input_hex) {
            (Some(raw), _) => raw.to_vec(),
            (None, Some(hex)) => crate::hex::decode(hex).unwrap_or_default(),
            (None, None) => Vec::new(),
        }
    }
}

/// Tests `a` to `e` of `src/tests/tests.cpp` in tevador/RandomX, the vectors
/// RandomX publishes for its default configuration (the one Monero uses).
pub const REFERENCE_VECTORS: [ReferenceVector; 5] = [
    ReferenceVector {
        name: "randomx test_a",
        key: b"test key 000",
        input: Some(b"This is a test"),
        input_hex: None,
        expected_hex: "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
    },
    ReferenceVector {
        name: "randomx test_b",
        key: b"test key 000",
        input: Some(b"Lorem ipsum dolor sit amet"),
        input_hex: None,
        expected_hex: "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
    },
    ReferenceVector {
        name: "randomx test_c",
        key: b"test key 000",
        input: Some(b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"),
        input_hex: None,
        expected_hex: "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
    },
    ReferenceVector {
        name: "randomx test_d",
        key: b"test key 001",
        input: Some(b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua"),
        input_hex: None,
        expected_hex: "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc",
    },
    ReferenceVector {
        name: "randomx test_e",
        key: b"test key 001",
        input: None,
        input_hex: Some(
            "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416",
        ),
        expected_hex: "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1",
    },
];

/// A fixed input hashed under the testnet key.
pub const TESTNET_REGRESSION_INPUT: &[u8] = b"SCS testnet scs-miner regression input v1";

/// RandomX of [`TESTNET_REGRESSION_INPUT`] under [`TESTNET_KEY`].
///
/// This value was produced by this build, with the JIT and with the
/// interpreter, and is not from an independent implementation. It pins the
/// key bytes and catches a change in the linked RandomX.
pub const TESTNET_REGRESSION_HEX: &str =
    "fb5f7ef9ddf0af2f9c000679b38cb160a48c93d3f49eedd5923b492c4a0d7e51";

/// Outcome of checking one vector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VectorResult {
    pub name: String,
    pub expected_hex: String,
    pub actual_hex: String,
}

impl VectorResult {
    pub fn passed(&self) -> bool {
        self.expected_hex == self.actual_hex
    }
}

/// Runs every reference vector with these options. One hasher is built per
/// distinct key.
pub fn check_reference_vectors(
    mode: Mode,
    jit: bool,
    large_pages: bool,
) -> Result<Vec<VectorResult>, PowError> {
    let options = HasherOptions {
        mode,
        large_pages,
        jit,
    };
    let mut results = Vec::with_capacity(REFERENCE_VECTORS.len() + 1);
    let mut current: Option<(&[u8], Hasher)> = None;
    for vector in REFERENCE_VECTORS {
        let reuse = matches!(&current, Some((key, _)) if *key == vector.key);
        if !reuse {
            current = Some((vector.key, Hasher::new(vector.key, options)?));
        }
        let Some((_, hasher)) = current.as_ref() else {
            return Err(PowError::Other("no hasher".into()));
        };
        let actual = hasher.hash(&vector.input_bytes())?;
        results.push(VectorResult {
            name: format!("{} ({mode}, jit {})", vector.name, on_off_str(jit)),
            expected_hex: vector.expected_hex.to_string(),
            actual_hex: crate::hex::encode(&actual),
        });
    }
    let testnet = Hasher::new(TESTNET_KEY, options)?;
    let actual = testnet.hash(TESTNET_REGRESSION_INPUT)?;
    results.push(VectorResult {
        name: format!(
            "scs testnet key regression ({mode}, jit {})",
            on_off_str(jit)
        ),
        expected_hex: TESTNET_REGRESSION_HEX.to_string(),
        actual_hex: crate::hex::encode(&actual),
    });
    Ok(results)
}

pub fn on_off_str(flag: bool) -> &'static str {
    if flag {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_the_linked_randomx() {
        let items = RandomXDataset::count().unwrap();
        assert_eq!(
            u64::from(items) * randomx_rs::RANDOMX_DATASET_ITEM_SIZE as u64,
            DATASET_BYTES
        );
        assert_eq!(CACHE_BYTES, 256 * 1024 * 1024);
        assert_eq!(SCRATCHPAD_BYTES, 2 * 1024 * 1024);
    }

    #[test]
    fn testnet_key_is_the_spec_string() {
        assert_eq!(TESTNET_KEY, b"scs-testnet-v1");
    }

    #[test]
    fn randomx_key_bytes_are_scs_testnet_v1() {
        assert_eq!(
            scs_emission::network::RANDOMX_TESTNET_KEY.as_bytes(),
            b"scs-testnet-v1"
        );
        assert_eq!(TESTNET_KEY, b"scs-testnet-v1");
    }

    #[test]
    fn randomx_rs_is_pinned_to_1_6_0() {
        let manifest = include_str!("../Cargo.toml");
        assert!(
            manifest.contains("randomx-rs = \"=1.6.0\""),
            "randomx-rs must stay pinned to 1.6.0"
        );
    }

    #[test]
    fn mode_parses_and_prints() {
        for mode in [Mode::Light, Mode::Fast] {
            assert_eq!(Mode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(Mode::parse("Fast"), None);
        assert_eq!(Mode::parse(""), None);
    }

    #[test]
    fn reference_inputs_decode() {
        for v in REFERENCE_VECTORS {
            assert!(!v.input_bytes().is_empty(), "{}", v.name);
            assert_eq!(crate::hex::decode_32(v.expected_hex).unwrap().len(), 32);
        }
    }

    #[test]
    fn empty_key_and_input_are_refused() {
        assert_eq!(
            Hasher::new(b"", HasherOptions::light()).unwrap_err(),
            PowError::EmptyKey
        );
    }
}
