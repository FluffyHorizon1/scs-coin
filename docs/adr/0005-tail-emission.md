# ADR 0005: Tail emission of 0.3 coins per block

- Status: Accepted
- Date: 2026-11-29 (tail rate decided 22:03 GMT)
- Decision: D7 in [TECH-INPUT.md](../TECH-INPUT.md), rate set by Finnian directly

## Context

A halving curve that runs to zero leaves miners paid only by fees. On a chain with hidden amounts, coins that are lost cannot be counted, so a fixed issued supply slowly overstates what can still be spent. Monero publishes a tail for those two reasons: a lasting security budget, and a small ongoing issue that offsets unobservable loss. See <https://www.getmonero.org/resources/moneropedia/tail-emission.html>. SCS adopts that structure. It does not adopt another chain's rate.

Finnian decided, directly, that SCS Coin has a tail, and on 29 November 2026 at 22:03 GMT set the rate at **0.3 coins per block**. An alternative of 0.6 coins per block was rejected. [Issue #4](https://github.com/FluffyHorizon1/scs-coin/issues/4) still says not to implement a tail. That instruction is superseded. The tail rate is not pending.

Amounts are `u128` atomic units at 15 decimal places ([ADR 0006](0006-fifteen-decimals-u128.md)). One coin is `10^15` atomic units.

## Decision

Block 0 pays the 1,600,000 pre-mine and no proof-of-work subsidy ([ADR 0004](0004-emission-target-and-premine.md)).

For height `h ≥ 1`, the proof-of-work subsidy is the integer

```text
halving(h) = R0 >> floor((h − 1) / 689_040)
reward(h)  = max(halving(h), TAIL)
```

with

| Parameter | Value |
|---|---|
| `R0` | `11_900_615_348_891_210` atomic units (11.900615348891210 coins). Unchanged. |
| Era length | `689_040` blocks. Era 7 starts at block `4_134_241` (`6 × 689_040 + 1`). |
| `TAIL` | **0.3 coins per block** = `300_000_000_000_000` atomic units. |
| Switch | The tail applies from block `4_134_241` (start of era 7, about 15.72 years), which is the first block whose halving subsidy (`R0 >> 6`) is below `TAIL`. |

`689_040` blocks is `957 × 86_400 / 120`, so the era grid and the year labels below use a 120-second target block. Those two parameters are part of this decision because the block heights Finnian stated are defined on that grid.

Issued supply at the start of block `4_134_241`, before that block's subsidy, is **17,743,750** coins (the pre-mine plus the halving curve through era 6, which is `16_400_000 × 63/64`).

Checkpoints, all on the same integer schedule:

| Checkpoint | Block | What is true there |
|---|---|---|
| Tail switches on | 4,134,241 | Issued supply is 17,743,750 before the first tail subsidy. Inflation over the following year is about **0.445%**. |
| 99% of the 18,000,000 target | 4,388,407 | Issued supply reaches 99% of 18,000,000. |
| Issued supply first exceeds 18,000,000 | 4,988,407 | About 18.97 years. |
| Genesis + 50 years | — | Inflation over the following year is about **0.386%**. |

**18,000,000 is the emission-curve target, not a hard cap.** Issued supply is the genesis pre-mine, plus every later subsidy, minus public burns. It is allowed to exceed 18,000,000. Wording in specs, RPCs, and tests must say that.

The tail is fixed before genesis and then left alone. Changing it after launch is a credibility event, not a parameter tweak.

The consensus check is per block: the public coinbase subsidy equals `reward(h)`. A running issued-supply total must match the closed form of the same function. Whether transaction fees are added into that same coinbase output is still an open emission-wiring question for #4; it does not change `TAIL` or `R0`. Test vectors belong in a regenerated `research/emission-model.txt`. That file is not in this repo. v3 vectors (12 decimal places, a hard cap, no tail) must not be used.

## Consequences

- [ADR 0004](0004-emission-target-and-premine.md) is read with this one. A test that asserts `issued <= 18_000_000` for every height is wrong.
- [Issue #5](https://github.com/FluffyHorizon1/scs-coin/issues/5) must not list the tail as an open alternative to a strict cap, and must not leave the rate unset. Difficulty parameters other than the 120-second target and the era length, coinbase maturity, and fee steps stay open there.
- Lost coins remain unprovable. The tail does not make them visible.
- The pre-mine's share of issued supply falls as the tail adds coins. At genesis the treasury output is still the entire issued supply.
