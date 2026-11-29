# Architecture decision records

Decisions recorded for SCS Coin on 29 November 2026. Sources are the Tech Lead design input ([TECH-INPUT.md](../TECH-INPUT.md), v4) and the relayed decisions named there. This index is the short form. The records themselves are the text to review.

The tail rate, the 18,000,000 target, the 1,600,000 pre-mine, and 15-decimal `u128` amounts are decided. Difficulty parameters other than the era grid in [ADR 0005](0005-tail-emission.md), coinbase maturity, and fee steps remain open for [#4](https://github.com/FluffyHorizon1/scs-coin/issues/4) and [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5). These ADRs do not restate superseded v3 figures (12 decimal places, `u64` amounts, a hard cap, no tail).

| ADR | Decision |
|---|---|
| [0001](0001-from-scratch-rust.md) | Build the node and wallet from scratch in Rust. Reuse audited crates and published designs. |
| [0002](0002-fully-private.md) | Fully private, in the sense Monero publishes: no transparent mode and no protocol-level view-key escrow. |
| [0003](0003-no-hard-peg.md) | No hard peg. Floating coin. Soft treasury stabiliser off consensus. |
| [0004](0004-emission-target-and-premine.md) | 18,000,000 emission-curve target. 1,600,000 genesis pre-mine to the SCS treasury. |
| [0005](0005-tail-emission.md) | Perpetual tail of 0.3 coins per block from block 4,134,241. Supply grows past 18,000,000. |
| [0006](0006-fifteen-decimals-u128.md) | 15 decimal places. Amounts and totals are `u128`. |
| [0007](0007-product-payment-discount.md) | 15% discount when paying for SCS products in SCS Coin. Design only. Not live. |

## Still open

These are listed so this pack does not pretend to close them. Owners are Finnian unless noted.

- Treasury threshold (t-of-n), share holders, signer hosting, and any pre-mine lock.
- Difficulty parameters beyond the 120-second era grid, coinbase maturity, and fee steps (#5). The tail rate is not open.
- Product-payment discount: eligibility, how the 15% is applied, refunds, VAT, and FCA treatment ([ADR 0007](0007-product-payment-discount.md)). Nothing goes live before FCA registration.
- Which range-proof construction covers 15-decimal amounts (options in the [transaction spec](../specs/tx-format.md)).
- Public-phase mining: merge-mining or a RandomX-family variant. Private testnet only until that exists.
- Stabiliser floor rule, budget caps, and whether buybacks are burned or held.
- Whether the first swap path is SCS ↔ BTC only, or also SCS ↔ XMR.
- Sentinel PayCheck on the GBP path: **proposed** by the Sentinel PM, not confirmed.
- External audit budget, and repository access. Settings and visibility stay with Finnian.
