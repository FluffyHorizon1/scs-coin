# ADR 0006: 15 decimal places and `u128` amounts

- Status: Accepted
- Date: 2026-11-29
- Decision: D8 in [TECH-INPUT.md](../TECH-INPUT.md)

## Context

Amounts need a smallest unit that consensus can add without floating point. An earlier assumption, still written into the bodies of issues #4 and #5, was 12 decimal places, with per-output amounts in `u64` and totals in `u128`. Finnian decided, directly, on 15 decimal places. The comment on [#4](https://github.com/FluffyHorizon1/scs-coin/issues/4) and [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5) said the v3 precision was superseded. The 15-decimal width is accepted here. The tail rate is accepted in [ADR 0005](0005-tail-emission.md) and is not part of what those issues still have open.

Fifteen decimal places change the width of an amount. One coin is `10^15` atomic units. The 1,600,000 genesis output is `1_600_000 * 10^15` atomic units, which is `1.6 * 10^21`. That integer does not fit in a `u64` (`2^64 - 1` is about `1.84 * 10^19`). A 64-bit range proof, which is what current Bulletproofs+ implementations used by Monero and `monero-oxide` produce, therefore cannot cover a realistic output. The [transaction spec](../specs/tx-format.md) lists the options. The provisional choice is [ADR 0008](0008-two-limb-range-proofs.md).

`u128` holds up to about `3.4 * 10^38` atomic units, about `3.4 * 10^23` coins. The decided tail is 0.3 coins per block on the 120-second era grid in [ADR 0005](0005-tail-emission.md). That rate does not approach the `u128` bound. This sentence is only a width check on the type.

## Decision

- The atomic unit is `10^-15` coin.
- Every amount, fee, coinbase reward, burn amount, and running total in consensus is a `u128` integer in atomic units.
- Encoders reject values that do not fit in `u128`. There is no floating point and no decimal type in consensus.
- The v3 layout (`u64` amounts, 12 decimal places, totals checked in `u128` only at the supply boundary) must not be implemented.
- Range proofs must cover whatever domain an output is allowed to hold. The provisional choice, two 64-bit limbs, is [ADR 0008](0008-two-limb-range-proofs.md). This record still only decides the decimal width.

Fee quantisation, the minimum relay fee, and the dust rule depend on this unit size. Their numeric steps are still open for [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5). The subsidy schedule, including the tail, is not: it is [ADR 0005](0005-tail-emission.md). The transaction spec requires a fee step; it does not invent the step.

## Consequences

- Wallet, RPC, and ledger code share one integer scale. The exchange ledger's minor units for SCS must be the same atomic unit.
- Test vectors from the v3 emission model, if they appear, are wrong by three decimal places of scaling and by the missing 0.3-coin tail. #4 regenerates them from [ADR 0005](0005-tail-emission.md).
- Proof verification cost and transaction size follow the provisional two-limb construction in [ADR 0008](0008-two-limb-range-proofs.md). M2 does not start confidential transfers until the advisory-clean prover is linked in #2. No new primitive is written in-house.
- Display code may show 15 fractional digits. Consensus never parses that display string.
