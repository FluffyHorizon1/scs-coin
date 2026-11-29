# Architecture decision records

Decisions recorded for SCS Coin on 29 November 2026. Sources are the Tech Lead design input ([TECH-INPUT.md](../TECH-INPUT.md), v4) and the relayed decisions named there. This index is the short form. The records themselves are the text to review.

Numeric emission and consensus parameters are **pending TECH-INPUT v4** ([#4](https://github.com/FluffyHorizon1/scs-coin/issues/4), [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)). These ADRs state the decisions. They do not restate superseded v3 figures.

| ADR | Decision |
|---|---|
| [0001](0001-from-scratch-rust.md) | Build the node and wallet from scratch in Rust. Reuse audited crates and published designs. |
| [0002](0002-fully-private.md) | Fully private, in the sense Monero publishes: no transparent mode and no protocol-level view-key escrow. |
| [0003](0003-no-hard-peg.md) | No hard peg. Floating coin. Soft treasury stabiliser off consensus. |
| [0004](0004-emission-target-and-premine.md) | 18,000,000 emission-curve target. 1,600,000 genesis pre-mine to the SCS treasury. |
| [0005](0005-tail-emission.md) | Perpetual tail emission. Supply grows past 18,000,000. The tail rate is pending #4. |
| [0006](0006-fifteen-decimals-u128.md) | 15 decimal places. Amounts and totals are `u128`. |

## Still open

These are listed so this pack does not pretend to close them. Owners are Finnian unless noted.

- Treasury threshold (t-of-n), share holders, signer hosting, and any pre-mine lock.
- Tail rate, block interval, halving length, and the subsidy formula (**pending TECH-INPUT v4**, #4 and #5).
- Which range-proof construction covers 15-decimal amounts (options in the [transaction spec](../specs/tx-format.md)).
- Public-phase mining: merge-mining or a RandomX-family variant. Private testnet only until that exists.
- Stabiliser floor rule, budget caps, and whether buybacks are burned or held.
- Whether the first swap path is SCS ↔ BTC only, or also SCS ↔ XMR.
- Sentinel PayCheck on the GBP path: **proposed** by the Sentinel PM, not confirmed.
- External audit budget, and repository access. Settings and visibility stay with Finnian.
