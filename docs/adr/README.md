# Architecture decision records

Decisions recorded for SCS Coin. ADR 0001–0008 are 29 November 2026. ADR 0010 is 5 December 2026. ADR 0011 is 10 December 2026. Sources for 0001–0008 are the Tech Lead design input ([TECH-INPUT.md](../TECH-INPUT.md), v4) and the relayed decisions named there. ADR 0010 records Finnian's decision, relayed by Han. ADR 0011 records Finnian's prover choice. This index is the short form. The records themselves are the text to review.

The tail rate, the 18,000,000 target, the 1,600,000 pre-mine, and 15-decimal `u128` amounts are decided. Private-testnet consensus parameters are in [consensus-parameters.md](../specs/consensus-parameters.md) (#12). Merge-mining versus a RandomX-family variant stays open for Finnian. These ADRs do not restate superseded v3 figures (12 decimal places, `u64` amounts, a hard cap, no tail).

| ADR | Decision |
|---|---|
| [0001](0001-from-scratch-rust.md) | Build the node and wallet from scratch in Rust. Reuse audited crates and published designs. |
| [0002](0002-fully-private.md) | Fully private. No transparent mode. Holder-initiated view keys superseded in part by [ADR 0010](0010-pq-transaction-model.md). |
| [0003](0003-no-hard-peg.md) | No hard peg. Floating coin. Soft treasury stabiliser off consensus. |
| [0004](0004-emission-target-and-premine.md) | 18,000,000 emission-curve target. 1,600,000 genesis pre-mine to the SCS treasury. The treasury view key is superseded in part by [ADR 0010](0010-pq-transaction-model.md). |
| [0005](0005-tail-emission.md) | Perpetual tail of 0.3 coins per block from block 4,134,241. Supply grows past 18,000,000. |
| [0006](0006-fifteen-decimals-u128.md) | 15 decimal places. Amounts and totals are `u128`. |
| [0007](0007-product-payment-discount.md) | 15% discount when paying for SCS products in SCS Coin. Design only. Not live. Backlog: [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13). |
| [0008](0008-two-limb-range-proofs.md) | Provisional two-limb split of a `u128` amount. The Bulletproofs+ plan is superseded in part by [ADR 0010](0010-pq-transaction-model.md). The limb split remains. |
| [0010](0010-pq-transaction-model.md) | Post-quantum transaction model. Hash-based STARK shielded pool, private from day one. Not built. Not audited. Finnian, relayed by Han, 5 Dec 2026. Legal Counsel review pending. |
| [0011](0011-plonky3-prover.md) | Prover: Plonky3 uni-STARK with hiding FRI at 128 proven bits (KoalaBear, degree-5 extension). Testnet parameters. Orchard-style notes and nullifiers. Decided by Finnian, 10 Dec 2026. |
| [0012](0012-p2p-transport.md) | Devnet peer transport. Tokio, plaintext, loopback. **PROVISIONAL B-N14 through B-N23.** PQC M2. Not a mainnet network. |
| [0013](0013-headers-first-sync.md) | Headers-first initial block download. **PROVISIONAL B-N18** fork choice, **B-N6** reorg limit, **B-N5** `le-at-most`. PQC M2-2. Private testnet only. |
| [0014](0014-block-relay.md) | Block relay by `Inv(Block, id)`. **PROVISIONAL** inventory caps and proof-of-work budget. PQC M2-3. Private testnet only. Compact blocks are out of scope. |

There is no ADR 0009. That number was used on a draft that was not merged and is not a decision of this repository. ADR 0010 is the next record after ADR 0008.

## Still open

These are listed so this pack does not pretend to close them. Owners are Finnian unless noted.

- Treasury threshold (t-of-n), share holders, signer hosting, and any pre-mine lock.
- Fee quantisation step and ring size (the transaction spec). The tail rate is not open. Coinbase maturity for the private testnet is 60 blocks in the consensus-parameters spec.
- Product-payment discount: eligibility, how the 15% is applied, refunds, VAT, and FCA treatment ([ADR 0007](0007-product-payment-discount.md), [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)). Nothing goes live before FCA registration.
- External cryptographer review of the post-quantum pool ([ADR 0010](0010-pq-transaction-model.md)), required before anything beyond testnet. No spend is authorised. Legal Counsel's review of ADR 0010 is pending and blocks merge.
- Public-phase mining: merge-mining or a RandomX-family variant. Private testnet only until that exists.
- Stabiliser floor rule, budget caps, and whether buybacks are burned or held.
- Whether the first swap path is SCS ↔ BTC only, or also SCS ↔ XMR.
- Sentinel PayCheck on the GBP path: **proposed** by the Sentinel PM, not confirmed.
- External audit budget, and repository access. Settings and visibility stay with Finnian.
- Off-chain treasury attestation. With no treasury view key, holdings cannot be proven from the chain after entry. Owner: Finnian. Signed statements and auditor access to wallet records are options. No method is chosen. [ADR 0010](0010-pq-transaction-model.md).
