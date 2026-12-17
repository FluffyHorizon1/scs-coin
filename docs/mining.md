# Mining setup (private testnet)

**Private testnet only.** The network is `scs-testnet-1`. No mainnet exists, there is no mainnet RandomX key, and testnet coins have no value. Nothing here authorises a public network, a sale, or a listing.

`scs-miner` (in `crates/scs-miner`) is the mining setup program. It checks a machine, writes a configuration for it, proves the linked RandomX is correct, measures the hash rate, and mines job files. `scripts/setup-miner.sh` does all of that in one go on Linux and macOS.

## What works today, and what does not

| Works | Not yet |
|---|---|
| Hardware check: CPUs, memory, large pages, L3, hardware AES, running as root | A settled consensus block header. The devnet header is a local layout (`docs/follow-ups.md`) |
| Configuration file, testnet only, unknown fields refused | A public or Stratum RPC. The devnet speaks job files on loopback only |
| RandomX self-test against tevador/RandomX's published vectors (light, fast, JIT, interpreter) | A payout address: the wallet and ADR 0010's address format are not built |
| Benchmark in light or fast mode | Pools or Stratum |
| A block-format-agnostic job miner across threads, with every solution re-checked | A service file (systemd and similar): there is nothing long-running to supervise until a node exists |
| One-step setup script (Linux, macOS) | A Windows setup script (the program builds on Windows with CMake and Visual Studio Build Tools; untested) |

## Quick start

Build tools: Rust (the toolchain in `rust-toolchain.toml` installs itself through `rustup`), CMake, and a C++ compiler. RandomX is C++ and `randomx-rs` builds it with CMake.

```bash
scripts/setup-miner.sh                  # build, init, selftest, 10 s benchmark
scripts/setup-miner.sh --mode fast      # plan for fast mode instead
scripts/setup-miner.sh --install-dir ~/.local/bin
```

Or step by step:

```bash
cargo build --release -p scs-miner
target/release/scs-miner init           # writes ~/.scs-testnet/scs-miner.toml
target/release/scs-miner selftest       # add --fast to check fast mode too (2.5 GiB, about a minute)
target/release/scs-miner bench          # --mode fast --threads 1 to compare
target/release/scs-miner doctor         # report the machine and check the config
target/release/scs-miner mine --job job.toml
```

Run it as an ordinary user. It needs no privileges and warns when run as root. The setup script refuses root.

## Configuration

`scs-miner init` writes `~/.scs-testnet/scs-miner.toml` (`%APPDATA%\.scs-testnet\scs-miner.toml` on Windows). It does not overwrite an existing file without `--force`. On Unix a new directory is created readable by its owner only. The file holds no keys.

```toml
network = "scs-testnet-1"   # the only accepted value
threads = 4
mode = "light"              # or "fast"
large_pages = false
jit = true
```

None of these settings changes a hash. They change speed and memory.

- **Light mode** keeps a 256 MiB RandomX cache per thread. It is the default because it fits almost anywhere.
- **Fast mode** builds the 2,080 MiB RandomX dataset. Today each thread builds its own (see decision 6 below), so fast mode uses about 2.3 GiB per thread and takes about 40 seconds to start. On the 4-CPU build machine, one fast thread hashed 366 H/s and four light threads 182 H/s in total.
- **Large pages** speed RandomX up. They have to be reserved first, for example `sudo sysctl -w vm.nr_hugepages=512` for four light threads. `scs-miner doctor` prints the number for the current plan. VM scratchpads are never put in large pages (see "Safety notes").
- **jit = false** uses the RandomX interpreter, for systems that forbid executable memory. It is several times slower and gives the same hashes. The self-test checks both.

## Job files

The miner does not parse blocks. A job is opaque bytes plus where the nonce goes, as Monero's `get_block_template` hands a miner a hashing blob and a nonce position. `scs-devnet` (the `scs-miner` binary) writes these files from its devnet-only header. The layout is not settled (`docs/follow-ups.md`). A job file can still be written by hand.

```toml
version = 1
network = "scs-testnet-1"
blob = "0b0b98bea7e805..."          # hex, the bytes RandomX hashes
nonce_offset = 39                    # where the 4-byte nonce goes
target = "00ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
target_rule = "le-at-most"           # required; the consensus order
start_nonce = 0                      # optional
```

- The nonce is written as a 4-byte little-endian integer at `nonce_offset`. Threads take every n-th nonce from `start_nonce` to 4,294,967,295.
- `target` is a 256-bit number, 64 hex digits, most significant first, like `TESTNET_TRIVIAL_TARGET_HEX`.
- `target_rule` must be `le-at-most`. The hash is a little-endian 256-bit integer and must be at most the target. That is the comparison this testnet uses (`scs-node::HASH_ORDER`). **It is PROVISIONAL, pending Finnian's decision on B-N5.** `be-at-most` is refused. RandomX key rotation is also Finnian's call.

`scs-miner mine` prints `found`, `nonce`, `nonce_bytes`, `hash`, and `blob` (the blob with the nonce written in) on standard output, and progress on standard error. Before it prints a solution it hashes the blob again with a separate light-mode hasher and checks the target. Exit codes: 0 found, 1 error, 2 usage, 3 nonce space exhausted, 4 time limit (`--max-seconds`).

## Checks

- `cargo test -p scs-miner`: 63 tests. Unit tests for the configuration, job files, target rules, hardware parsing, the plan, and argument parsing. Integration tests run the five published RandomX vectors with the JIT and the interpreter, the NULL-VM guard, the mining search under both rules (each solution re-hashed by a separate hasher, and with one thread, every earlier nonce checked to miss), the end of the nonce space, the time limit, and the binary itself.
- `cargo test -p scs-miner -- --ignored` also runs the vectors in fast mode (2 GiB dataset). It passes.
- The testnet-key vector in `pow.rs` was produced by this build. The JIT and the interpreter agree on it, but it is not from an independent RandomX implementation. It pins the key bytes and catches a change in the linked RandomX.

## Safety notes

- **Testnet only.** The configuration and job files refuse any network but `scs-testnet-1`. There is no mainnet path to switch on.
- **No `unsafe` in this crate.** The workspace forbids it. RandomX is C++ behind `randomx-rs`, which uses `unsafe` internally.
- **A NULL VM is caught.** `randomx-rs` 1.6.0 does not check `randomx_create_vm` for NULL, and a NULL VM crashes the first hash. Without `unsafe`, the only visible sign is the pointer in its `Debug` output, so `pow.rs` checks that and the dependency is pinned to exactly 1.6.0. A test produces a real NULL VM (large-page scratchpad with none reserved) and checks the guard sees it. The miner also never asks for large-page scratchpads, the usual cause, so in normal use the guard is a backstop. Reporting this upstream to tari-project/randomx-rs is a follow-up.
- **No network access, no keys, no payouts.** The program reads `/proc`, `/sys`, or `sysctl`, its config, and job files, and writes only its config.

## Open decisions for Finnian

The proof-of-work hash is a little-endian integer (`le-at-most`). That order is not in this list. Where a job still needs an open choice, the file names it.

1. **Block header and hashing blob.** What bytes are hashed, and where the nonce sits and how wide it is. Job version 1 assumes a 4-byte little-endian nonce; a different header would be job version 2. This belongs with the block format work. There is still no header. `scs-node::pow` compares a hash with a target, and `scs-miner` performs the RandomX hash.
2. **RandomX key schedule. Open item for Finnian.** The code uses one fixed key string, `scs-testnet-v1`, and does not rotate it. Monero rotates its key every 2,048 blocks. No rotation schedule is chosen here. The miner must not invent one.
3. **Template source.** How a miner gets work and submits blocks: a node JSON-RPC like Monero's `get_block_template` / `submit_block`, Stratum, or both, and on which port. The miner should only talk to a local node on the testnet.
4. **Payout.** Where a coinbase pays. Under ADR 0010 coinbase notes enter the shielded pool with a visible value, but the address and note format for receiving them are not built.
5. **Sharing one fast-mode dataset between threads.** `randomx-rs` does not mark its cache and dataset as shareable, and the workspace forbids `unsafe`, so each fast-mode thread builds its own 2 GiB dataset. Options: (a) ask upstream to mark them `Send + Sync` (RandomX allows one dataset to be read by many VMs), (b) allow a small, reviewed `unsafe impl` wrapper in `scs-miner` only, or (c) keep it as is, since testnet difficulty is low. (a) is the clean route; (c) is fine meanwhile.
6. **Windows setup.** Whether a PowerShell setup script is wanted. The program itself should build on Windows; it has not been tested there.
