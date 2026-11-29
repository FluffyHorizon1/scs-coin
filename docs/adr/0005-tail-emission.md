# ADR 0005: Tail emission

- Status: Accepted (a tail exists). The tail rate is **pending TECH-INPUT v4**.
- Date: 2026-11-29
- Decision: D7 in [TECH-INPUT.md](../TECH-INPUT.md)

## Context

A halving curve that runs to zero leaves miners paid only by fees. On a chain with hidden amounts, coins that are lost cannot be counted, so a fixed issued supply slowly overstates what can still be spent. Monero's published tail emission exists for those two reasons: a lasting security budget, and a small ongoing issue that offsets unobservable loss. See <https://www.getmonero.org/resources/moneropedia/tail-emission.html>. The structure of that idea is what SCS is adopting. The Monero tail's numeric rate is **not** copied into this ADR.

Finnian decided, directly, that SCS Coin has a tail. [Issue #4](https://github.com/FluffyHorizon1/scs-coin/issues/4) still says not to implement a tail, and its v3 test vectors treat 18,000,000 as a cap that the chain never crosses. Those instructions are superseded for this decision. The comment on #4 marks the whole emission spec **pending TECH-INPUT v4**. The rate, the block height where the tail takes over, and the integer formula are part of that pending spec. This ADR must not freeze a v3 figure, and it must not freeze a v4 proposal by repeating it.

## Decision

After the halving subsidy falls to the tail, each later block pays that tail as a public coinbase, plus fees. The tail continues indefinitely.

**18,000,000 is the emission-curve target, not a hard cap.** Issued supply is the genesis pre-mine, plus every later subsidy, minus public burns. It is allowed to exceed 18,000,000. Wording in specs, RPCs, and tests must say that.

The tail rate is chosen before genesis and then left alone. Changing it after launch is a credibility event, not a parameter tweak. The number itself waits for #4.

What #4 is required to show, once v4 is adopted:

- an integer function `reward(height)` with no floating point;
- a per-block consensus check that the coinbase equals that function (fees are separate and public);
- a running issued-supply total that matches the closed form of the same function;
- test vectors from a regenerated `research/emission-model.txt` (that file is not in this repo).

## Consequences

- [ADR 0004](0004-emission-target-and-premine.md) must be read with this one. A test that asserts `issued <= 18_000_000` for every height is wrong under this decision.
- [Issue #5](https://github.com/FluffyHorizon1/scs-coin/issues/5) must stop listing the tail as an open alternative to a strict cap. The open item left for #4 and #5 is the rate and the surrounding consensus parameters, which remain **pending TECH-INPUT v4**.
- Lost coins remain unprovable. The tail does not make them visible. The threat model keeps that residual.
- The pre-mine's share of issued supply falls as the tail adds coins. Early concentration is unchanged at genesis.
