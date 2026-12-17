# scs-coin

SCS Coin: private proof-of-work cryptocurrency and in-house exchange (Secured Cyber Solutions). Private testnet and local development only. This repository has no mainnet configuration and does not handle real funds.

The code is a Cargo workspace on the stable toolchain pinned in `rust-toolchain.toml` (Rust 1.100.1). `rustup` selects that toolchain when you build inside this directory.

## Layout

| Path | Role |
| --- | --- |
| `crates/scs-crypto` | Wrappers over dalek, RustCrypto, Cryspen `libcrux`, `subtle`, `zeroize`, and the OS CSPRNG. No cryptographic primitives are implemented here. `scs_crypto::pq` wraps the post-quantum algorithms ADR 0010 names (ML-KEM-768, ML-DSA-65, SLH-DSA-SHA2-128s), checked against NIST ACVP vectors. |
| `crates/scs-emission` | Integer emission schedule and the testnet genesis record. No floating point. |
| `crates/scs-ledger` | Shielded-pool ledger state for ADR 0010: nullifier set, append-only note-commitment tree (hash is a parameter, since the in-circuit hash is open), one anchor per spend, canonical digest encodings, coinbase notes entering the tree after a provisional 60-block delay, exact rollback, and a hash-chained crash-safe journal. |
| `crates/scs-miner` | `scs-miner`, the testnet mining setup program: hardware check, configuration, RandomX self-test, benchmark, and a job miner. See [docs/mining.md](docs/mining.md). |
| `crates/scs-node` | Consensus rules that need no private-transaction cryptography: ASERT difficulty, timestamp rules, the running supply check, and the version-1 coinbase transaction (bytes and ids). Also a single-node devnet: a devnet-only header, an in-memory chain, a loopback job-file RPC, and rollback up to a caller-supplied depth (**PROVISIONAL, pending B-N6**). No persistence, and no standard or burn transactions. This crate does not link RandomX. |
| `crates/scs-wallet` | Wallet key handling: one 32-byte seed, ML-KEM-768 receive and ML-DSA-65 approval keys derived from it, a passphrase-encrypted keystore (Argon2id at 256 MiB, XChaCha20-Poly1305), owner-only atomic files, verified backups, provisional note scanning, and a provisional spend-seed expansion. No addresses or transaction builder yet. |
| `scripts/setup-miner.sh` | One-step miner setup for Linux and macOS: checks build tools, builds `scs-miner`, writes its configuration, runs the self-test and a benchmark. |
| `scripts/devnet.sh` | Loopback smoke test: start `scs-devnet`, fetch a template, submit it, and check the tip. |
| `deny.toml` | Licence allow-list, RustSec advisories, bans, and source policy. The advisory ignore list is empty. |
| `.gitleaks.toml` | Secret scan. Default rules, plus an allowlist for the testnet placeholder treasury fixture and one for dependency names in `Cargo.lock` that the generic-key rule misreads. |
| `THIRD_PARTY_LICENSES.md` | Dependency licences and the monero-oxide evaluation. |
| `SECURITY.md` | Testnet-only security note. |

Amounts in `scs-crypto` are a `u128` newtype with 15 decimal places and checked arithmetic. Each amount can be split into two 64-bit limbs. That split is integer plumbing. The Bulletproofs+ range proof that [ADR 0008](docs/adr/0008-two-limb-range-proofs.md) planned is superseded by ADR 0010 and is not built.

## Specs

- [Emission](docs/specs/emission.md) — 15-decimal `u128` schedule, halving, and the tail
- [Consensus parameters](docs/specs/consensus-parameters.md) — 120-second blocks, ASERT, RandomX on the private testnet, testnet network id
- [Genesis pre-mine](docs/specs/genesis-premine.md) — testnet-only public 1,600,000 output and the FROST treasury design
- [Wallet keystore](docs/specs/wallet-keystore.md) — seed derivation, keystore v1 byte format, backup rules
- [Ledger storage](docs/specs/ledger-storage.md) — ledger rules, rollback, and the journal format

The reference implementation is `scs-emission`. The tail is 0.3 coins per block, decided by Finnian on 29 Nov 2026 at 22:03 GMT. There is no mainnet genesis and no mainnet network id.

```bash
cargo run -p scs-emission --example emit_vectors > research/emission-vectors.txt
```

The difficulty rule, the timestamp rules, the supply check, and the version-1 coinbase codec are in `scs-node`. The difficulty rule is checked against the 14,000 test vectors published with the aserti3-2d specification, and against `research/asert-vectors.txt` for the SCS parameters. The coinbase codec is checked against `research/tx-vectors.txt`, from a second implementation in `research/tx_reference.py`. This prints how the rule follows a change in hashrate, with a modelled miner and no hashing:

```bash
cargo run -p scs-node --example difficulty_sim
```

## Build and test

`scs-miner` links RandomX, which is C++, so building the workspace needs CMake and a C++ compiler as well as Rust (for example `sudo apt install build-essential cmake`).

```bash
cargo test --workspace
```

## Devnet node

`scs-node` keeps an in-memory chain, serves a block template as a job file on a loopback address, and appends a header the miner solved. The chain is gone when the process exits. There is no wallet and no peer-to-peer network.

The hash-compare rule has no default (open decision B-N5). [`devnet/scs-devnet.toml`](devnet/scs-devnet.toml) sets one devnet-only value and says so. Every such value is listed in [docs/follow-ups.md](docs/follow-ups.md).

```bash
scripts/devnet.sh
cargo run -p scs-miner --bin scs-devnet -- --config devnet/scs-devnet.toml
```

In another shell, with the miner already built:

```bash
curl -fsS http://127.0.0.1:18332/template -o job.toml
cargo run -p scs-miner -- mine --job job.toml --threads 1 --max-seconds 30 > found.txt
blob=$(sed -n 's/^blob = "\(.*\)"/\1/p' found.txt)
curl -fsS --data-binary "$blob" http://127.0.0.1:18332/submit
curl -fsS http://127.0.0.1:18332/tip
```

The sample config uses the easiest target, so the first nonce meets it. Startup builds a RandomX light-mode cache (256 MiB).

## Mining on the private testnet

```bash
scripts/setup-miner.sh
```

That builds `scs-miner`, writes `~/.scs-testnet/scs-miner.toml` for this machine, checks RandomX against its published test vectors, and runs a short benchmark. The devnet node above is what serves job files. The header inside them is not a settled consensus header. [docs/mining.md](docs/mining.md) has the details and the open decisions.

## Run the same checks as CI

CI is `.github/workflows/ci.yml`. It runs formatting, clippy with warnings denied, tests, `cargo deny check` (licences, bans, sources, and the RustSec advisory database that `cargo-audit` also uses), and a gitleaks secret scan. Every action is pinned to a commit SHA. What is in force, and what is only planned, is [docs/supply-chain.md](docs/supply-chain.md).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo install cargo-deny --locked --version 0.22.2
cargo deny check
gitleaks detect --source . --config .gitleaks.toml --redact
```

`cargo deny check` fails when a dependency's licence cannot be satisfied from the allow-list in `deny.toml` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-DFS-2016, Unicode-3.0, Zlib, CC0-1.0). GPL, AGPL, and LGPL are not on that list. It also fails if a dependency pulls RUSTSEC-2026-0387 or RUSTSEC-2026-0620. Those advisories are not ignored.

The gitleaks command needs the `gitleaks` binary (CI uses 8.30.1). `.gitleaks.toml` keeps the default rules. It allowlists the testnet placeholder treasury fixture, and pairs of dependency names in `Cargo.lock` for the `generic-api-key` rule only ([docs/supply-chain.md](docs/supply-chain.md)).

## Documentation

Design documents are under [`docs/`](docs/README.md). **Not legal advice.** Private testnet and local use only: no mainnet, no token issuance, no public release, no live funds, and no real banking integration.

- [Architecture](docs/architecture.md) (node and exchange diagrams; Sentinel PayCheck is proposed)
- [Conversion](docs/conversion.md) (SCS, GBP, XMR, BTC; testnet only)
- [In-house exchange](docs/exchange.md)
- [Treasury stabiliser](docs/treasury-stabiliser.md)
- [Threat model](docs/threat-model.md)
- [Transaction format](docs/specs/tx-format.md)
- [ADRs](docs/adr/README.md)
- [Design input (TECH-INPUT v4)](docs/TECH-INPUT.md)

Supply is an 18,000,000 emission-curve target: 1,600,000 coins pre-mined at genesis into the SCS treasury, and 16,400,000 mined by proof of work, with 15-decimal `u128` amounts. The tail is **0.3 coins per block** from block 4,134,241 ([ADR 0005](docs/adr/0005-tail-emission.md)). That rate is decided. A 15% discount for paying SCS products in SCS Coin is design only ([ADR 0007](docs/adr/0007-product-payment-discount.md), [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)) and is not live.
