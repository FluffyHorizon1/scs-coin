# ADR 0004: 18,000,000 emission-curve target and 1,600,000 genesis pre-mine

- Status: Accepted (policy). Schedule arithmetic is **pending TECH-INPUT v4**.
- Date: 2026-11-29
- Decision: D6 in [TECH-INPUT.md](../TECH-INPUT.md), read together with [ADR 0005](0005-tail-emission.md) and [ADR 0006](0006-fifteen-decimals-u128.md)

## Context

The chain needs a public rule for how many coins exist. An earlier M1 note treated 18,000,000 as a hard cap, with 12 decimal places and no tail. Finnian's later decisions, recorded in TECH-INPUT v4, keep 18,000,000 as the target of the halving curve and add a pre-mine and a tail. [Issue #4](https://github.com/FluffyHorizon1/scs-coin/issues/4) is the normative emission spec and reference implementation. Its issue body still quotes the v3 cap. A comment on that issue marks it **pending TECH-INPUT v4**. This ADR does not replace #4 and does not copy either schedule's block-by-block table.

## Decision

- The halving curve targets **18,000,000** coins: **1,600,000** created in the genesis block, and **16,400,000** issued as proof-of-work subsidies along the curve.
- The 1,600,000 is a single genesis output paid to the SCS treasury, with the amount in the clear, so a supply audit includes it. Nothing else is created in that block.
- The treasury spend key is a threshold key under the zero-trust custody design in the [exchange document](../exchange.md). Threshold, holders, and any vesting lock are open. Private-testnet keys are test keys.
- Later treasury spends are ordinary private transactions. SCS may share the treasury view key with its own auditors and may publish balance reports. That is disclosure of SCS's own wallet under [ADR 0002](0002-fully-private.md).
- The pre-mine is not inventory for the stabiliser, and it is not sold into the book to manage price. Selling or pricing it is issuance, which is out of scope.
- A notional fiat value mentioned alongside the decision is not a protocol parameter.

Block interval, halving length in blocks, the first-era subsidy, and the integer formula are **pending TECH-INPUT v4** ([#4](https://github.com/FluffyHorizon1/scs-coin/issues/4)). Until that spec lands, nodes must not hard-code the v3 reward function (12 decimal atomic units, a hard cap check, a terminal reward of zero).

The consensus check that #4 must specify is a per-block check against the published schedule, including the public pre-mine, rather than a comparison with a fixed cap. [ADR 0005](0005-tail-emission.md) is why the cap check is the wrong invariant.

## Consequences

- At genesis the treasury output is the entire issued supply. That concentration is a property of the decision and has to stay visible in any description of the chain.
- The genesis output is distinguishable. That is accepted for a published treasury output.
- [Issue #8](https://github.com/FluffyHorizon1/scs-coin/issues/8) owns the testnet pre-mine wiring. This ADR only fixes the amount and the requirement that it is public.
- Optics: a pre-mine is a known criticism of a privacy coin. Any description that states the 18,000,000 target must state the 1,600,000 in the same breath, and must state the tail from ADR 0005 so "18,000,000" is not read as a hard cap.
