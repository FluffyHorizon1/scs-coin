# scs-coin

SCS Coin: private proof-of-work cryptocurrency and in-house exchange (Secured Cyber Solutions). Private testnet and local development only. This repository has no mainnet configuration and does not handle real funds.

The code is a Cargo workspace on the stable toolchain pinned in `rust-toolchain.toml` (Rust 1.100.1). `rustup` selects that toolchain when you build inside this directory.

## Layout

| Path | Role |
| --- | --- |
| `crates/scs-crypto` | Wrappers over dalek, RustCrypto, `subtle`, `zeroize`, and the OS CSPRNG. No cryptographic primitives are implemented here. |
| `crates/scs-emission` | Integer emission schedule and the testnet genesis record. No floating point. |
| `crates/scs-node` | Placeholder for the node. No consensus logic. |
| `crates/scs-wallet` | Placeholder for the wallet. No key logic. |
| `deny.toml` | Licence allow-list, RustSec advisories, bans, and source policy. |
| `THIRD_PARTY_LICENSES.md` | Dependency licences and the monero-oxide evaluation. |
| `SECURITY.md` | Testnet-only security note. |

Amounts in `scs-crypto` are a `u128` newtype with 15 decimal places and checked arithmetic. The bit width of the range proof for those amounts is pending TECH-INPUT v4.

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

CI is `.github/workflows/ci.yml`. It runs formatting, clippy with warnings denied, tests, and `cargo deny check` (licences, bans, sources, and the RustSec advisory database that `cargo-audit` also uses).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo install cargo-deny --locked --version 0.22.2
cargo deny check
```

`cargo deny check` fails when a dependency's licence cannot be satisfied from the allow-list in `deny.toml` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unicode-DFS-2016, Unicode-3.0, Zlib, CC0-1.0). GPL, AGPL, and LGPL are not on that list.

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
