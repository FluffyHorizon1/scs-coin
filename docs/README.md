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
| [Transaction format](specs/tx-format.md) | Versioned transactions, proofs, serialisation, non-malleable ids, fees. |
| [ADRs](adr/README.md) | From-scratch Rust build; fully private; no hard peg; 18M target and 1.6M pre-mine; tail emission; 15 decimals and `u128`. |
| [Attribution](ATTRIBUTION.md) | BSD-3-Clause notice where a published Monero design's structure is reused. |
| [TECH-INPUT.md](TECH-INPUT.md) | Tech Lead design input, v4 (29 Nov 2026). Source for this pack. |

## Emission and consensus numbers

Emission-schedule arithmetic and consensus parameters are **pending TECH-INPUT v4** ([#4](https://github.com/FluffyHorizon1/scs-coin/issues/4), [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)).

This pack records the decisions in the ADRs (18,000,000 emission-curve target, 1,600,000 genesis pre-mine, a perpetual tail, 15 decimal places, `u128` amounts). It does not restate the superseded v3 figures: 12 decimal places, `u64` amounts, a hard 18,000,000 cap, or a schedule with no tail. Proposed arithmetic lives only in [TECH-INPUT.md](TECH-INPUT.md) §2A and becomes normative when #4 and #5 adopt it.

## Guardrails

- Testnet and local networks only. Coins in this design are test coins.
- No sale, pricing, or distribution of the genesis pre-mine. A notional unit price is not a parameter of this design.
- Disclosure of wallet history is user-initiated or, for SCS's own wallets, operator-initiated. There is no protocol-level view-key escrow.
- Repo visibility, settings, and releases stay with Finnian. These documents are not a public announcement.

## Not in this repository

[Issue #7](https://github.com/FluffyHorizon1/scs-coin/issues/7) also names `OPTIONS.md` (Phase 1 design and legal options paper) at `/workspace/scs-coin/OPTIONS.md`. That file was not in the workspace when this pack was written. It is not reconstructed here. The paper contains legal analysis and is desk research, not legal advice.

`TECH-INPUT.md` cites companion files that are also absent:

- `research/TECH-INPUT-v3-backup.md`, `research/TECH-INPUT-v2-backup.md`, `research/TECH-INPUT-v1-backup.md`
- `research/emission-model.txt` (emission test vectors; owned by #4 once regenerated for v4)
- `research/ps26-9.txt`, `research/ps26-11.txt` (local copies named in the design input)

Those paths are references, not documents in this repo. Do not treat a missing research file as permission to fill in v3 numbers.
