# Architecture decision records

Decisions recorded for SCS Coin on 29 November 2026. Sources are the Tech Lead design input ([TECH-INPUT.md](../TECH-INPUT.md), v4) and the relayed decisions named there. This index is the short form. The records themselves are the text to review.

The tail rate, the 18,000,000 target, the 1,600,000 pre-mine, and 15-decimal `u128` amounts are decided. Private-testnet consensus parameters are in [consensus-parameters.md](../specs/consensus-parameters.md) (#12). Merge-mining versus a RandomX-family variant stays open for Finnian. These ADRs do not restate superseded v3 figures (12 decimal places, `u64` amounts, a hard cap, no tail).

| ADR | Decision |
|---|---|
| [0001](0001-from-scratch-rust.md) | Build the node and wallet from scratch in Rust. Reuse audited crates and published designs. |
| [0002](0002-fully-private.md) | Fully private, in the sense Monero publishes: no transparent mode and no protocol-level view-key escrow. |
| [0003](0003-no-hard-peg.md) | No hard peg. Floating coin. Soft treasury stabiliser off consensus. |
| [0004](0004-emission-target-and-premine.md) | 18,000,000 emission-curve target. 1,600,000 genesis pre-mine to the SCS treasury. |
| [0005](0005-tail-emission.md) | Perpetual tail of 0.3 coins per block from block 4,134,241. Supply grows past 18,000,000. |
| [0006](0006-fifteen-decimals-u128.md) | 15 decimal places. Amounts and totals are `u128`. |
| [0007](0007-product-payment-discount.md) | 15% discount when paying for SCS products in SCS Coin. Design only. Not live. Backlog: [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13). |
| [0008](0008-two-limb-range-proofs.md) | Provisional: one aggregated 64-bit Bulletproofs+ over two 64-bit limbs of a `u128` amount. At most 8 confidential outputs. Flagged for external audit. The prover is not linked. |
| [0009](0009-v1-classic-ringct.md) | Version 1 uses classic Monero output derivation. Carrot waits for the FCMP++ version. |

## Still open

These are listed so this pack does not pretend to close them. Owners are Finnian unless noted.

- Treasury threshold (t-of-n), share holders, signer hosting, and any pre-mine lock.
- Fee quantisation step and ring size (the transaction spec). The tail rate is not open. Coinbase maturity for the private testnet is 60 blocks in the consensus-parameters spec.
- Product-payment discount: eligibility, how the 15% is applied, refunds, VAT, and FCA treatment ([ADR 0007](0007-product-payment-discount.md), [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)). Nothing goes live before FCA registration.
- External cryptographer review, not done. Scope: the classic derivation ([ADR 0009](0009-v1-classic-ringct.md)), limb commitments on the wire and the 8-output cap ([ADR 0008](0008-two-limb-range-proofs.md)), mask and blinding binding, the full-scalar blinding split, ed25519 subgroup rules, and the key-image rule across the FCMP++ fork. The Bulletproofs+ prover is not linked.
- Public-phase mining: merge-mining or a RandomX-family variant. Private testnet only until that exists.
- Stabiliser floor rule, budget caps, and whether buybacks are burned or held.
- Whether the first swap path is SCS ↔ BTC only, or also SCS ↔ XMR.
- Sentinel PayCheck on the GBP path: **proposed** by the Sentinel PM, not confirmed.
- External audit budget, and repository access. Settings and visibility stay with Finnian.
