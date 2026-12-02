# ADR 0008: Two 64-bit limbs for `u128` range proofs

- Status: Accepted (provisional, CTO 29 Nov 2026), flagged for external audit scope
- Date: 2026-11-29
- Decision: Provisional sign-off by the CTO, 29 Nov 2026. Option C in [TECH-INPUT.md](../TECH-INPUT.md) §2A.7.

## Context

[ADR 0006](0006-fifteen-decimals-u128.md) fixes amounts at 15 decimal places in `u128`. One coin is `10^15` atomic units. `2^64 − 1` atomic units is about 18,446.74 coins. The 1,600,000 genesis output and an 18,000,000-coin total do not fit in that interval, so a single 64-bit Bulletproofs+ cannot cover a realistic output.

Monero's published proofs and `monero-bulletproofs` 0.1.0 prove `u64` values in `[0, 2^64)`. [ADR 0001](0001-from-scratch-rust.md) forbids an in-house range proof. The transaction spec listed three ways to cover a `u128` and did not adopt one. The Tech Lead recommended two limbs. The CTO signed off on that recommendation on 29 Nov 2026, provisionally, and flagged the argument for the external audit.

`monero-bulletproofs` 0.1.0 is still not a dependency. That release pulls RUSTSEC-2026-0387 (`crypto-bigint` 0.5.x) and RUSTSEC-2026-0620 (`curve25519-dalek` 4.x on x86_64). This repository tracks `monero-oxide` for a release that clears both. It does not fork that tree.

## Decision

A confidential amount `v` is split into two 64-bit limbs and proved with **one aggregated 64-bit Bulletproofs+** over both limbs. `range_proof_kind` for that construction is **3** in the [transaction spec](../specs/tx-format.md).

### Limb decomposition

```text
v = v_lo + 2^64 · v_hi
v_lo = v mod 2^64
v_hi = floor(v / 2^64)
```

`v_lo` and `v_hi` are each in `[0, 2^64)`. The pair is unique for every `v` in `[0, 2^128)`. `scs-crypto` implements this split and the matching recombine. Both are integer operations. They do not touch a curve.

### Commitment relation

A Pedersen commitment is `C(r, v) = r·G + v·H`, as in the transaction spec. Each limb has its own commitment:

```text
C_lo = r_lo·G + v_lo·H
C_hi = r_hi·G + v_hi·H
C    = C_lo + 2^64·C_hi
```

Expanding the right-hand side:

```text
C = (r_lo + 2^64·r_hi)·G + (v_lo + 2^64·v_hi)·H
  = r·G + v·H
```

with `r = r_lo + 2^64·r_hi` reduced modulo the subgroup order `L`. `r_lo` and `r_hi` are full scalars, not 64-bit limbs of `r`. The sender samples `r_lo` uniformly and sets `r_hi = 2^{-64}·(r − r_lo)`. Both have about 252 bits. A 64-bit split of `r` is not allowed. The output publishes `C`, `C_lo`, and `C_hi` in the prefix. The consensus check is `C = C_lo + 2^64·C_hi` on torsion-free points, so the factor `2^64` cannot hide an 8-torsion component.

`2^64 < L` (`L` is about `2^252`). For any legal limb pair, `v = v_lo + 2^64·v_hi < 2^128 < L`, so the amount coefficient is the integer `v` and is not reduced modulo `L`. The blinding `2^64·r_hi` is an ordinary scalar multiplication and does reduce modulo `L`. That reduction hides the blinding. It does not change `v`.

### Why each limb's range proof suffices

A 64-bit Bulletproofs+ proves that the value inside one limb commitment is in `[0, 2^64)`. Two such proofs, plus the relation above, put `v` in `[0, 2^128)`:

- the base-`2^64` representation of a `u128` is unique, so no second in-range pair encodes the same `v`;
- a limb outside `[0, 2^64)` fails its own proof, so an oversized low limb cannot be cancelled by the high limb;
- `v < 2^128 < L`, so `v` as a scalar is the integer `v`. Adding a non-zero multiple of `L` leaves `[0, 2^128)` and cannot be a second opening of an in-range amount.

That is the claim a verifier relies on to reject a negative amount and a wrap that would mint coins. It is in the external audit scope. This ADR records it. It is not an audit.

### Balance across inputs and outputs

The integer equation is unchanged. Overflow is invalid. It is not reduced modulo anything:

```text
sum(inputs) = sum(outputs) + fee
```

On limbs, write each amount as `lo + 2^64·hi` and sum the columns. Let `c = floor(sum(lo) / 2^64)` and fold `c` into `sum(hi)`. The two sides agree when those carry-adjusted columns are equal **and** the rebuilt total fits in a `u128` (the high column, after carry, is `< 2^64`). That holds if and only if the checked `u128` equation holds. A comparison that ignores the carry rejects honest transactions whose low limbs sum to `2^64` or more, including `2^64 = (2^64 − 1) + 1`.

`amounts_balance` and `limbs_balance` in `scs-crypto` are those two checks. They share no helper, so a bug in one is not hidden by the other. Tests cover the limb boundaries, a carry of 1, a carry of 2, a low-limb match that still fails because the high limb differs, an off-by-one mismatch, and a sum that overflows `u128`.

The group balance stays on the combined commitments, as the transaction spec already requires:

```text
sum(pseudo_out) = sum(C_out) + fee·H
```

There is no `r_net` on the wire. The sender picks the pseudo-out blindings so the two sides are equal.

Once each output commitment is the limb combination, this equation binds the full amounts. The limb range proofs are what make a negative or wrapping opening fail.

At most **8** confidential outputs. Monero's Bulletproofs+ aggregates at most 16 values (`maxM = 16`, `bulletproofs_plus.cc` lines 67–68, `BULLETPROOF_PLUS_MAX_OUTPUTS` in `cryptonote_config.h` lines 203–204, commit `85f036ba7019cd36f08e8a38a27c37ea7b522618`). Two limbs per output is 16 values at 8 outputs. Sixteen outputs would be 32 values and would not be the audited prover. Eight full-width `u128` amounts sum to less than `2^131`, still far below `L`.

### Proof size and verification cost

Bulletproofs+ size, as quoted from Chung, Han, Kim, and Seo (ePrint 2020/735) by TECH-INPUT §2A.7: `2·ceil(log2(n·m)) + 3` group elements plus 3 scalars, 32 bytes each. Here `n = 64` and `m` is the number of limbs, two per confidential output.

| Confidential outputs | Limbs `m` | `n·m` | Proof size | Limb commitments in the prefix |
|---|---|---|---|---|
| 2 | 4 | 256 | 704 bytes | 128 bytes (`C_lo` and `C_hi` each) |
| 8 | 16 | 1024 | 832 bytes | 512 bytes |

Sixteen confidential outputs are not in version 1. The 896-byte row for 32 limbs assumed an aggregation width the audited prover rejects. Each output also publishes the combined `C` (32 bytes), which is not part of the proof blob.

Verification is about twice the range-proof multi-exponentiation of a 64-bit aggregate over the same outputs, because the proof covers twice as many bits. Batch verification reduces the per-transaction cost. Both sentences are estimates from the design input, to be benchmarked in M2. They are not consensus constants.

### What this repository implements

`scs-crypto` splits an `Amount`, recombines the limbs, and checks the integer balance both ways. [`AmountRangeProof`](../../crates/scs-crypto/src/range_proof.rs) and [`BulletproofsPlus`](../../crates/scs-crypto/src/range_proof.rs) stay uninhabited. `amount_range_proof` splits the amount and returns an error. Nothing is proved. No Bulletproofs+ code is added. `monero-bulletproofs` is not a dependency, and `deny.toml` does not ignore RUSTSEC-2026-0387 or RUSTSEC-2026-0620.

A node must still refuse a confidential output until an advisory-clean 64-bit prover is wrapped and the combination check is in the verifier. That follow-up is [issue #15](https://github.com/FluffyHorizon1/scs-coin/issues/15).

## Alternatives

These were the other options in TECH-INPUT §2A.7 and in the transaction spec. They are not the rule.

**Cap each output below `2^64` atomic units (about 18,446.74 coins).** Proofs stay the audited 64-bit aggregate, at 640 bytes for 2 outputs and 832 bytes for 16. A single output cannot hold the 1,600,000 treasury. At the 16-output cap, one transaction moves at most about 295,148 coins, so a treasury move is many transactions and has a distinctive shape. The transaction spec already notes that the treasury needs on the order of ninety outputs, which exceeds the cap.

**Native 128-bit Bulletproofs+ (`n = 128`).** Same size class as the limb aggregate (704 / 896 bytes) and the same rough doubling of multi-exponentiation. It needs a prover that does not exist in the audited 64-bit Monero and `monero-oxide` code. Writing that prover in this repository would be a new primitive. [ADR 0001](0001-from-scratch-rust.md) does not allow that.

The limb construction reuses the 64-bit prover unchanged. The new check is the linear combination, which is small and is the piece the external audit has to review. That is why it is preferred, and why the sign-off is provisional.

## Consequences

- Wallet and consensus code that need a width can call the limb split. They must not treat the placeholder proof as a verification.
- Proof size for 2 and 8 confidential outputs is 704 and 832 bytes, plus 64 bytes of limb commitments per output. The 16-output aggregate is not the rule.
- Kind 1 (the cap) must not be shipped as a workaround while the prover is missing. Kind 2 must not be implemented by rewriting the prover here.
- The external audit scope includes: the claim that two 64-bit proofs plus `C = C_lo + 2^64·C_hi` are a 128-bit range; the carry in the balance check; and the binding of the combined commitment to the limbs. Private testnet only until that review exists. No mainnet, no real funds.
