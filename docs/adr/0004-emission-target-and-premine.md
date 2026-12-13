# ADR 0004: 18,000,000 emission-curve target and 1,600,000 genesis pre-mine

## Amendment (5 Dec 2026)

[ADR 0010](0010-pq-transaction-model.md) supersedes this record in part.

The passage that no longer applies is the Decision bullet on the treasury view key: SCS sharing that key with its own auditors. ADR 0010 decides there are no view keys and no per-note or selective disclosure.

Everything else in this ADR still stands, including the 18,000,000 emission-curve target, the public 1,600,000 genesis pre-mine, the tail and the first-era subsidy (still in [ADR 0005](0005-tail-emission.md)), and later treasury spends as ordinary private transactions.

With no treasury view key, those later movements cannot be proven from the chain. Coinbase and genesis values are visible on entry. Off-chain treasury attestation is open for Finnian. ADR 0010 records the options and does not pick one.

- Status: Superseded in part by ADR 0010 (5 Dec 2026)
- Date: 2026-11-29
- Decision: D6 in [TECH-INPUT.md](../TECH-INPUT.md), read together with [ADR 0005](0005-tail-emission.md) and [ADR 0006](0006-fifteen-decimals-u128.md)

## Context

The chain needs a public rule for how many coins exist. An earlier M1 note treated 18,000,000 as a hard cap, with 12 decimal places and no tail. Finnian's later decisions keep 18,000,000 as the target of the halving curve, with a pre-mine and a tail. [Issue #4](https://github.com/FluffyHorizon1/scs-coin/issues/4) is the reference implementation. Its issue body still quotes the v3 cap; that body is superseded by this ADR and by [ADR 0005](0005-tail-emission.md). The tail rate is decided. It is not pending.

## Decision

- The halving curve targets **18,000,000** coins: **1,600,000** created in the genesis block, and **16,400,000** issued as proof-of-work subsidies along the curve.
- The 1,600,000 is a single genesis output paid to the SCS treasury, with the amount in the clear, so a supply audit includes it. Nothing else is created in that block.
- The treasury spend key is a threshold key under the zero-trust custody design in the [exchange document](../exchange.md). Threshold, holders, and any vesting lock are open. Private-testnet keys are test keys.
- Later treasury spends are ordinary private transactions. SCS may share the treasury view key with its own auditors and may publish balance reports (superseded by ADR 0010). That is disclosure of SCS's own wallet under [ADR 0002](0002-fully-private.md).
- The pre-mine is not inventory for the stabiliser, and it is not sold into the book to manage price. Selling or pricing it is issuance, which is out of scope.
- A notional fiat value mentioned alongside the decision is not a protocol parameter.

The first-era subsidy `R0` and the tail are decided in [ADR 0005](0005-tail-emission.md): `R0` is `11_900_615_348_891_210` atomic units, and the tail is 0.3 coins per block. Nodes must not hard-code the v3 reward function (12 decimal atomic units, a hard cap check, a terminal reward of zero, or a 0.6-coin tail). Difficulty parameters other than that era grid, coinbase maturity, and fee steps remain open for [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5).

The consensus check that #4 must specify is a per-block check against the published schedule, including the public pre-mine, rather than a comparison with a fixed cap. [ADR 0005](0005-tail-emission.md) is why the cap check is the wrong invariant.

## Consequences

- At genesis the treasury output is the entire issued supply. That concentration is a property of the decision and has to stay visible in any description of the chain.
- The genesis output is distinguishable. That is accepted for a published treasury output.
- [Issue #8](https://github.com/FluffyHorizon1/scs-coin/issues/8) owns the testnet pre-mine wiring. This ADR only fixes the amount and the requirement that it is public.
- Optics: a pre-mine is a known criticism of a privacy coin. Any description that states the 18,000,000 target must state the 1,600,000 in the same breath, and must state the tail from ADR 0005 so "18,000,000" is not read as a hard cap.
