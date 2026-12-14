# SCS Coin design documents

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

This directory is the M1 design pack for the private repository. It records architecture, conversion, the in-house exchange, the treasury stabiliser, the threat model, the transaction-format specification, and the decisions already taken. It does not authorise implementation of mainnet software or movement of real funds.

## Read this first

| Document | What it decides |
|---|---|
| [Architecture](architecture.md) | Rust node, wallet, and company-side context, including both diagrams from the design input. Sentinel PayCheck is **proposed**, not confirmed. |
| [Conversion](conversion.md) | SCS ↔ XMR, SCS ↔ BTC, and SCS ↔ GBP. Testnet only. |
| [In-house exchange](exchange.md) | Custodial CLOB, wallets, signing, and GBP rails. Testnet only. |
| [Treasury stabiliser](treasury-stabiliser.md) | Soft floor and buybacks from GBP reserves. Not a peg. Testnet only. |
| [Threat model](threat-model.md) | Assets, adversaries, privacy goals, mitigations, owners, residual risk. |
| [Transaction format](specs/tx-format.md) | Versioned transactions, proofs, serialisation, non-malleable ids, fees. The version-1 coinbase in `crates/scs-node` is the Pedersen commitment and one-time stealth key. [ADR 0010](adr/0010-pq-transaction-model.md) replaces that design at the PQ-4 testnet genesis reset. The replacement is **not built. Not audited.** |
| [Emission spec](specs/emission.md) | 15-decimal `u128` schedule and the 0.3-coin tail. Reference code is `crates/scs-emission`. |
| [Consensus parameters](specs/consensus-parameters.md) | 120-second blocks, ASERT, RandomX on the private testnet. The difficulty, timestamp, and supply rules are implemented in `crates/scs-node`. |
| [Genesis pre-mine](specs/genesis-premine.md) | Testnet public 1,600,000 output. |
| [Wallet keystore](specs/wallet-keystore.md) | Seed derivation, keystore v1 format, backup. Keystore construction and cost decided 10 Dec 2026. |
| [Ledger storage](specs/ledger-storage.md) | Nullifier set, commitment tree, anchors, rollback, crash-safe journal. |
| [Mining setup](mining.md) | `scs-miner` and `scripts/setup-miner.sh` for the private testnet, the job file format, and the mining decisions still open. |
| [ADRs](adr/README.md) | From-scratch Rust build; fully private; no hard peg; 18M target and 1.6M pre-mine; 0.3-coin tail; 15 decimals and `u128`; 15% product-payment discount (design only, [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)); provisional two-limb range proofs. [ADR 0010](adr/0010-pq-transaction-model.md) is the post-quantum transaction model and supersedes holder-initiated view keys and the treasury view key. [ADR 0011](adr/0011-plonky3-prover.md) records the Plonky3 prover. |
| [Supply chain](supply-chain.md) | CI controls in force, and the three that are planned but not turned on. |
| [Attribution](ATTRIBUTION.md) | BSD-3-Clause notice where a published Monero design's structure is reused. |
| [TECH-INPUT.md](TECH-INPUT.md) | Tech Lead design input, v4 (29 Nov 2026). Source for this pack. |

## Emission and the product-payment discount

Supply is an **18,000,000** emission-curve target: **1,600,000** coins pre-mined at genesis into the SCS treasury, and **16,400,000** mined by proof of work. Amounts use **15 decimal places** as `u128`. The tail is **0.3 coins per block** (`300_000_000_000_000` atomic units) from block **4,134,241**. Finnian decided that rate on 29 November 2026 at 22:03 GMT. It is not pending. A 0.6-coin tail was rejected. The figures are in [ADR 0005](adr/0005-tail-emission.md).

Paying for SCS products in SCS Coin gets a **15% discount** at checkout or on the invoice ([ADR 0007](adr/0007-product-payment-discount.md)). Design only. Eligibility, application, refunds, VAT, and FCA treatment are open and tracked in [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13). Nothing goes live before FCA registration.

Private-testnet consensus parameters are in [consensus-parameters.md](specs/consensus-parameters.md) (#12). Merge-mining versus a RandomX-family variant stays open for Finnian. Superseded v3 figures (12 decimal places, `u64` amounts, a hard 18,000,000 cap, no tail) must not be implemented.

## Guardrails

- Testnet and local networks only. Coins in this design are test coins.
- No sale, pricing, or distribution of the genesis pre-mine. A notional unit price is not a parameter of this design.
- There are no view keys and no per-note or selective disclosure ([ADR 0010](adr/0010-pq-transaction-model.md), 5 Dec 2026). Earlier sentences that described holder-initiated view keys or a treasury view key are history. Coinbase and genesis values are visible on entry. Later treasury movements are private. Off-chain treasury attestation is open for Finnian.
- Repo visibility, settings, and releases stay with Finnian. These documents are not a public announcement.

## Not in this repository

[Issue #7](https://github.com/FluffyHorizon1/scs-coin/issues/7) also names `OPTIONS.md` (Phase 1 design and legal options paper) at `/workspace/scs-coin/OPTIONS.md`. That file was not in the workspace when this pack was written. It is not reconstructed here. The paper contains legal analysis and is desk research, not legal advice.

`research/emission-model.txt` and `research/emission-vectors.txt` are in the repo (#12). So are `research/asert_reference.py` and `research/asert-vectors.txt`, the reference and vectors for the difficulty rule. `TECH-INPUT.md` still cites files that are not:

- `research/TECH-INPUT-v3-backup.md`, `research/TECH-INPUT-v2-backup.md`, `research/TECH-INPUT-v1-backup.md`
- `research/ps26-9.txt`, `research/ps26-11.txt` (local copies named in the design input)

Those paths are references, not documents in this repo. Do not treat a missing research file as permission to fill in v3 numbers.
