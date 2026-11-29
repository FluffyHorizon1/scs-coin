# ADR 0003: No hard peg

- Status: Accepted
- Date: 2026-11-29
- Decision: D5 in [TECH-INPUT.md](../TECH-INPUT.md). Supersedes any GBP-peg wording in the options paper (that paper is not in this repo; see [docs/README.md](../README.md)).

## Context

Hidden amounts make a consensus peg expensive to audit. An on-chain price, a mint against a fiat liability, or a collateral auction needs either visible supply or an oracle inside the protocol. The design input reviews those options and records published failure modes (Haven in 2021 and 2024; reserve-ratio stress on oracle-based designs). The decision from the PM, relayed with the design input, is that SCS Coin does not take that path.

A separate, off-chain mechanism can still buy coins on the in-house exchange when a published rule says so. That mechanism spends SCS's GBP reserves. It does not promise redemption.

## Decision

SCS Coin is a floating, proof-of-work privacy coin.

Consensus contains no oracle, no peg, no redemption rate, and no stable-asset mint. The only on-chain supply changes are the public coinbase (including the genesis pre-mine) and public burns of coins already issued. Both are specified so every node can recompute issued supply. See the transaction spec and [ADR 0004](0004-emission-target-and-premine.md).

A soft treasury stabiliser may stand buy-side orders on the in-house exchange, funded only from GBP reserves. Its design is [the stabiliser document](../treasury-stabiliser.md). It is testnet-only in this phase. The 1,600,000 pre-mine is a different pile of coins and is not the stabiliser's inventory.

The transaction format may reserve an unused `asset_id` domain so a later asset would not require a new envelope. Version 1 writes a single implicit asset and rejects any other.

Issuer-minted fiat tokens, over-collateralised loans, algorithmic reserves, and oracle mint/burn stay in the design input as rejected options. They are not implemented and they are not "phase 2 by default".

## Consequences

- GBP conversion is an exchange (or, later, a swap) concern. It is not a consensus rule.
- Price manipulation is an exchange risk. It is out of scope for block validation. The threat model says so and names the exchange milestone rather than inventing oracle defences in the node.
- Documents, RPCs, and testnet UIs must not describe the floor as a peg or as a redemption promise.
- If a future decision reversed this ADR, mint and burn would have to be public and specified from scratch. The reserved asset id is not that specification.
