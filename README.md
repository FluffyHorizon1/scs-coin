# scs-coin

SCS Coin: private proof-of-work cryptocurrency and in-house exchange (Secured Cyber Solutions). Private testnet and local development only. This repository has no mainnet configuration and does not handle real funds.

The code is a Cargo workspace on the stable toolchain pinned in `rust-toolchain.toml` (Rust 1.100.1). `rustup` selects that toolchain when you build inside this directory. The workspace MSRV, `rust-version` in `Cargo.toml`, is Rust 1.88.0. That is the oldest release that builds the locked tree: `sha2` 0.11.3 requires 1.88, and Rust 1.87.0 does not build it.

## Layout

| Path | Role |
| --- | --- |
| `crates/scs-crypto` | Wrappers over dalek, RustCrypto, `subtle`, `zeroize`, and the OS CSPRNG. No cryptographic primitives are implemented here. |
| `crates/scs-emission` | Integer emission schedule and the testnet genesis record. No floating point. |
| `crates/scs-node` | Placeholder for the node. No consensus logic. |
| `crates/scs-wallet` | Placeholder for the wallet. No key logic. |
| `deny.toml` | Licence allow-list, RustSec advisories, bans, and source policy. The advisory ignore list is empty. |
| `.github/dependabot.yml` | Weekly Cargo and GitHub Actions updates. Minor and patch bumps are grouped. `curve25519-dalek`, `monero-*`, and bulletproofs or CLSAG crates stay individual pull requests. |
| `.github/CODEOWNERS` | `@FluffyHorizon1` is the default owner, with explicit lines for `crates/scs-crypto`, `crates/scs-emission`, `.github`, and `docs/adr`. |
| `.gitleaks.toml` | Secret scan. Default rules, plus an allowlist for the testnet placeholder treasury fixture. |
| `THIRD_PARTY_LICENSES.md` | Dependency licences and the monero-oxide evaluation. |
| `SECURITY.md` | Testnet-only security note. |

Amounts in `scs-crypto` are a `u128` newtype with 15 decimal places and checked arithmetic. The provisional range proof splits each amount into two 64-bit limbs ([ADR 0008](docs/adr/0008-two-limb-range-proofs.md)). The prover is not linked.

## Specs

- [Emission](docs/specs/emission.md) — 15-decimal `u128` schedule, halving, and the tail
- [Consensus parameters](docs/specs/consensus-parameters.md) — 120-second blocks, ASERT, RandomX on the private testnet, testnet network id
- [Genesis pre-mine](docs/specs/genesis-premine.md) — testnet-only public 1,600,000 output and the FROST treasury design

The reference implementation is `scs-emission`. The tail is 0.3 coins per block, decided by Finnian on 29 Nov 2026 at 22:03 GMT. There is no mainnet genesis and no mainnet network id.

```bash
cargo run -p scs-emission --example emit_vectors > research/emission-vectors.txt
```

## Build and test

```bash
cargo test --workspace
```

## Run the same checks as CI

CI is `.github/workflows/ci.yml`. It runs formatting, clippy with warnings denied, tests on Ubuntu and Windows, an MSRV build on the `rust-version` in `Cargo.toml`, `cargo deny check` (licences, bans, sources, and the RustSec advisory database), `cargo audit` against that same database, and a gitleaks secret scan. Every action is pinned to a commit SHA, and cargo-audit is pinned to 0.23.0. What is in force, and what is only planned, is [docs/supply-chain.md](docs/supply-chain.md). The release-signing plan is [docs/release-signing-and-reproducible-builds.md](docs/release-signing-and-reproducible-builds.md).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
RUSTUP_TOOLCHAIN=1.88.0 cargo check --workspace --all-targets --locked
cargo install cargo-deny --locked --version 0.22.2
cargo deny check
cargo install cargo-audit --locked --version 0.23.0
cargo audit
gitleaks detect --source . --config .gitleaks.toml --redact
```

`cargo deny check` and `cargo audit` both fail if a dependency pulls RUSTSEC-2026-0387 or RUSTSEC-2026-0620. Neither is given an ignore list. `cargo deny check` also fails when a dependency's licence cannot be satisfied from the allow-list in `deny.toml` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-DFS-2016, Unicode-3.0, Zlib, CC0-1.0). GPL, AGPL, and LGPL are not on that list.

The MSRV command sets `RUSTUP_TOOLCHAIN` because `rust-toolchain.toml` selects Rust 1.100.1. The gitleaks command needs the `gitleaks` binary (CI uses 8.30.1). `.gitleaks.toml` keeps the default rules and allowlists only the testnet placeholder treasury fixture.

## Documentation

Design documents are under [`docs/`](docs/README.md). **Not legal advice.** Private testnet and local use only: no mainnet, no token issuance, no public release, no live funds, and no real banking integration.

- [Architecture](docs/architecture.md) (node and exchange diagrams; Sentinel PayCheck is proposed)
- [Conversion](docs/conversion.md) (SCS, GBP, XMR, BTC; testnet only)
- [In-house exchange](docs/exchange.md)
- [Treasury stabiliser](docs/treasury-stabiliser.md)
- [Threat model](docs/threat-model.md)
- [Transaction format](docs/specs/tx-format.md)
- [ADRs](docs/adr/README.md)
- [Supply chain](docs/supply-chain.md)
- [Release signing and reproducible builds](docs/release-signing-and-reproducible-builds.md) (plan only; no key, tag, or release)
- [Design input (TECH-INPUT v4)](docs/TECH-INPUT.md)

Supply is an 18,000,000 emission-curve target: 1,600,000 coins pre-mined at genesis into the SCS treasury, and 16,400,000 mined by proof of work, with 15-decimal `u128` amounts. The tail is **0.3 coins per block** from block 4,134,241 ([ADR 0005](docs/adr/0005-tail-emission.md)). That rate is decided. A 15% discount for paying SCS products in SCS Coin is design only ([ADR 0007](docs/adr/0007-product-payment-discount.md), [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)) and is not live.
