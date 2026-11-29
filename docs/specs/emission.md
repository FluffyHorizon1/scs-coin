# Emission

Status: reference schedule for the private testnet, from TECH-INPUT v4 (29 Nov 2026). The implementation is the `scs-emission` crate. Arithmetic is checked `u128` and does not use floating point.

The tail amount is a named parameter. **0.6 coins per block is proposed, pending Finnian.** The alternative is 0.3 coins per block. `TAIL_EMISSION_STATUS` in the crate is the string `proposed, pending Finnian`.

18,000,000 coins is the emission-curve target: the 1,600,000 genesis pre-mine plus 16,400,000 from the halving series. Tail issuance continues past that target. The consensus rule checks each block against the schedule.

## Units

| Parameter | Value |
|---|---|
| Decimals | 15 |
| Atomic units per coin | `10^15` = 1,000,000,000,000,000 |
| Amount type | `u128` |
| Block time | 120 seconds |
| Halving interval | 689,040 blocks (957 × 86,400 / 120) |
| Blocks in a 365.25-day year | 262,980 |
| Pre-mine | 1,600,000 coins, public, block 0 only |
| Curve mined | 16,400,000 coins |
| Curve target | 18,000,000 coins |
| First-era subsidy R0 | 11,900,615,348,891,210 atomic = 11.900615348891210 coins |
| Tail (proposed) | 600,000,000,000,000 atomic = 0.6 coins |
| Tail (alternative) | 300,000,000,000,000 atomic = 0.3 coins |

`u64` holds at most 18,446.744074 coins at 15 decimals. The pre-mine alone is 1.6 × 10^21 atomic units, which is above `u64::MAX`. Running totals use the same `u128` width.

## Reward

Let `B = 689_040` and

```text
R0 = floor(16_400_000 × 10^15 / (2 × B))
   = floor(16_400_000_000_000_000_000_000 / 1_378_080)
   = 11_900_615_348_891_210
```

The division remainder is 1,323,200, so R0 is the floor. The exact decimal is 11.900615348891210. `research/emission-model.txt` prints 11.900615348891209 because it formatted `R0 / 1e15` with binary64. The atomic integer on that line is the value above.

For height `h`:

- `h = 0`: issuance is the pre-mine. The PoW subsidy is 0.
- `h ≥ 1`: let `era = floor((h − 1) / B)` and `halving = R0 >> era` (0 when `era ≥ 128`). The subsidy is `halving` when `halving ≥ tail`, and `tail` when `halving < tail`.

Fees are added to the coinbase and are not new issuance. The genesis block has zero fees.

## Tail switch

With the proposed tail of 0.6, `R0 >> 4` = 743,788,459,305,700 atomic (0.743788459305700 coins) and `R0 >> 5` = 371,894,229,652,850 atomic (0.371894229652850 coins). The halving subsidy first falls below 0.6 at era index 5, which starts at height

```text
5 × 689_040 + 1 = 3,445,201
```

That is 13.10 years at 120-second blocks (`years_hundredths(3_445_201) = 1310`). From that height onward the proposed schedule pays 0.6 coins per block.

The 0.3 alternative stays on the halving subsidy through era index 5 (`R0 >> 5` is still above 0.3) and switches at height `6 × 689_040 + 1` = 4,134,241 (15.72 years). Supply there is 17,743,750.299999997534720 coins. The following year's issuance is 0.445% of supply, half-up (`ratio_millis_percent` = 445).

An equal halving value stays on the halving branch. The paid amount matches the tail; the switch height is the first block where the shift is strictly smaller.

## Cumulative issuance

`issued(h)` is the pre-mine plus the subsidy of every block from 1 through `h`. The crate evaluates that in closed form: full eras of `B` blocks, then the partial era. Eras at index 128 and above have a zero halving subsidy, so a positive tail is what they pay. Every multiplication and addition is checked and returns `EmissionError::Overflow` if it does not fit in `u128`.

## Per-block check

For each block, the coinbase amount equals `scheduled_issuance(h) + fees`. The node also keeps `issued = pre-mine + Σ subsidies` and checks it against `cumulative_issued(h)`.

There is no maximum-supply comparison. Issuance at height 4,299,367 is already above 18,000,000 coins, and `check_issued` accepts that total when it matches the schedule.

## Supply at fixed heights

Coins below are the exact 15-decimal rendering of the atomic total (`format_coins`). "6 dp" is half-up rounding to six decimal places, which is how the era lines in `research/emission-model.txt` were printed.

| Height | What | Subsidy (atomic) | Issued supply (coins) | 6 dp |
|---:|---|---:|---|---|
| 0 | genesis pre-mine | 0 (issuance is the pre-mine) | 1600000.000000000000000 | 1600000.000000 |
| 689,040 | end of era 1 | 11,900,615,348,891,210 | 9799999.999999999338400 | 9800000.000000 |
| 1,378,080 | end of era 2 | 5,950,307,674,445,605 | 13899999.999999999007600 | 13900000.000000 |
| 2,067,120 | end of era 3 | 2,975,153,837,222,802 | 15949999.999999998497680 | 15950000.000000 |
| 2,756,160 | end of era 4 | 1,487,576,918,611,401 | 16974999.999999998242720 | 16975000.000000 |
| 3,445,200 | end of era 5 | 743,788,459,305,700 | 17487499.999999997770720 | 17487500.000000 |
| 3,445,201 | tail switch | 600,000,000,000,000 | 17487500.599999997770720 | 17487500.600000 |
| 4,134,240 | end of era 6 | tail | 17900923.999999997770720 | 17900924.000000 |
| 4,823,280 | end of era 7 | tail | 18314347.999999997770720 | 18314348.000000 |
| 5,512,320 | end of era 8 | tail | 18727771.999999997770720 | 18727772.000000 |

The era-end 6 dp column matches the rounded totals in `research/emission-model.txt`. The atomic values are the ones tests pin.

### Milestones

"Exceeds" means strictly greater than the target, in atomic units.

| Milestone | Height | Years (2 dp) | Issued supply (coins) |
|---|---:|---:|---|
| 50% of the 18,000,000 curve target (9,000,000) | 621,817 | 2.36 | 9000004.934401485528570 |
| Block before that | 621,816 | | 8999993.033786136637360 |
| 99% of the curve target (17,820,000) | 3,999,367 | 15.21 | 17820000.199999997770720 |
| Block before that | 3,999,366 | | 17819999.599999997770720 |
| First height past 18,000,000 coins | 4,299,367 | 16.35 | 18000000.199999997770720 |
| Block before that | 4,299,366 | | 17999999.599999997770720 |

Height 4,300,201 is a later block. Supply there is 18000500.599999997770720 coins. It is not the first crossing. `research/emission-model.txt` says "around block 4,300,201"; that sentence is superseded by height 4,299,367.

Whole-coin half-up rounding displays both 4,299,366 and 4,299,367 as 18,000,000 coins. The crossing is visible in atomic units and in the 15-decimal rendering, and that is the comparison the tests use.

### Issuance over the following year

The rate is `issuance over the next 262,980 blocks / supply`, half-up, in thousandths of a percent (902 means 0.902%). Once the schedule is on the tail for a full year, that issuance is exactly 157,788 coins (`0.6 × 262,980`).

| Point | Height | Supply (nearest coin, half-up) | Next-year rate |
|---|---:|---:|---:|
| Genesis + 10 years | 2,629,800 | 16,787,030 | 1.725% |
| Tail switch | 3,445,201 | 17,487,501 | 0.902% |
| Switch + 10 years | 6,075,001 | 19,065,381 | 0.828% |
| Genesis + 50 years | 13,149,000 | 23,309,780 | 0.677% |
| Switch + 50 years | 16,594,201 | 25,376,901 | 0.622% |
| Genesis + 100 years | 26,298,000 | 31,199,180 | 0.506% |

One 365.25-day year after genesis (height 262,980) the issued supply is 4729623.824451410405800 coins, of which 3129623.824451410405800 were mined.

## Test vectors

`research/emission-vectors.txt` is generated by `scs_emission::vectors::render`:

```text
cargo run -p scs-emission --example emit_vectors > research/emission-vectors.txt
```

`crates/scs-emission/tests/pinned.rs` locks R0, the tail switch, the 18,000,000 crossing, the era-boundary subsidies, the cumulative totals above, the 50% and 99% heights, the next-year rates, and the 0.3 alternative. A second test walks eras with its own shift-and-multiply loop and compares that total to `cumulative_issued`. The committed file must match `render()` byte for byte.

## Range proofs

Fifteen decimals do not fit a 64-bit range. TECH-INPUT v4 §2A.7 recommends two 64-bit limbs (option C). This crate does not implement proofs. It only fixes the amount width the proofs have to cover.
