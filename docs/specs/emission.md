# Emission

Status: reference schedule for the private testnet, from TECH-INPUT v4 (29 Nov 2026). The implementation is the `scs-emission` crate. Arithmetic is checked `u128` and does not use floating point.

The tail is one named constant, `TAIL_EMISSION_ATOMIC`. **Finnian decided 0.3 coins per block on 29 Nov 2026 at 22:03 GMT.** `TAIL_EMISSION_STATUS` is the string `decided by Finnian, 29 Nov 2026 22:03 GMT`. The schedule has no second tail value and no switch that turns the tail off.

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
| Tail (decided) | 300,000,000,000,000 atomic = 0.3 coins |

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

`R0 >> 5` = 371,894,229,652,850 atomic (0.371894229652850 coins), which is still above 0.3. `R0 >> 6` = 185,947,114,826,425 atomic (0.185947114826425 coins), which is below 0.3. The tail therefore starts at era index 6:

```text
6 × 689_040 + 1 = 4,134,241
```

That is 15.72 years at 120-second blocks (`years_hundredths(4_134_241) = 1572`). From that height onward every block pays 300,000,000,000,000 atomic units.

Supply at block 4,134,240, the last halving block, is 17743749.999999997534720 coins. Rounded half-up to six decimal places that is 17,743,750.000000. It is 2,465,280 atomic units short of exactly 17,743,750 coins. Supply at the switch block 4,134,241 is 17743750.299999997534720 coins. The following year's issuance is 78,894 coins (`0.3 × 262,980`), which is 0.445% of supply (`ratio_millis_percent` = 445).

An equal halving value stays on the halving branch. The paid amount matches the tail; the switch height is the first block where the shift is strictly smaller.

## Cumulative issuance

`issued(h)` is the pre-mine plus the subsidy of every block from 1 through `h`. The crate evaluates that in closed form: full eras of `B` blocks, then the partial era. Eras at index 128 and above have a zero halving subsidy, so a positive tail is what they pay. Every multiplication and addition is checked and returns `EmissionError::Overflow` if it does not fit in `u128`.

## Per-block check

For each block, the coinbase amount equals `scheduled_issuance(h) + fees`. The node also keeps `issued = pre-mine + Σ subsidies` and checks it against `cumulative_issued(h)`.

There is no maximum-supply comparison. Issuance at height 4,988,407 is already above 18,000,000 coins, and `check_issued` accepts that total when it matches the schedule.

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
| 4,134,240 | end of era 6 | 371,894,229,652,850 | 17743749.999999997534720 | 17743750.000000 |
| 4,134,241 | tail switch | 300,000,000,000,000 | 17743750.299999997534720 | 17743750.300000 |
| 4,823,280 | end of era 7 | tail | 17950461.999999997534720 | 17950462.000000 |
| 5,512,320 | end of era 8 | tail | 18157173.999999997534720 | 18157174.000000 |

Eras 1 through 5 still match the six-decimal totals in the superseded 0.6-coin note. Eras 6 through 8 are the decided 0.3-coin schedule. The atomic values are the ones tests pin.

### Milestones

"Exceeds" means strictly greater than the target, in atomic units.

| Milestone | Height | Years (2 dp) | Issued supply (coins) |
|---|---:|---:|---|
| 50% of the 18,000,000 curve target (9,000,000) | 621,817 | 2.36 | 9000004.934401485528570 |
| Block before that | 621,816 | | 8999993.033786136637360 |
| 99% of the curve target (17,820,000) | 4,388,407 | 16.69 | 17820000.099999997534720 |
| Block before that | 4,388,406 | | 17819999.799999997534720 |
| First height past 18,000,000 coins | 4,988,407 | 18.97 | 18000000.099999997534720 |
| Block before that | 4,988,406 | | 17999999.799999997534720 |

`research/emission-model.txt` still contains the earlier 0.6-coin draft, including the sentence "around block 4,300,201". That draft is superseded. With the decided 0.3 tail the first height past 18,000,000 coins is 4,988,407.

The crossing is defined in atomic units. Block 4,988,406 is 17999999.799999997534720 coins and block 4,988,407 is 18000000.099999997534720 coins.

### Issuance over the following year

The rate is `issuance over the next 262,980 blocks / supply`, half-up, in thousandths of a percent (445 means 0.445%). Once the schedule is on the tail for a full year, that issuance is exactly 78,894 coins (`0.3 × 262,980`).

| Point | Height | Supply (nearest coin, half-up) | Next-year rate |
|---|---:|---:|---:|
| Genesis + 10 years | 2,629,800 | 16,787,030 | 1.725% |
| Tail switch | 4,134,241 | 17,743,750 | 0.445% |
| Switch + 10 years | 6,764,041 | 18,532,690 | 0.426% |
| Genesis + 50 years | 13,149,000 | 20,448,178 | 0.386% |
| Switch + 50 years | 17,283,241 | 21,688,450 | 0.364% |
| Genesis + 100 years | 26,298,000 | 24,392,878 | 0.323% |

One 365.25-day year after genesis (height 262,980) the issued supply is 4729623.824451410405800 coins, of which 3129623.824451410405800 were mined.

## Test vectors

`research/emission-vectors.txt` is generated by `scs_emission::vectors::render`:

```text
cargo run -p scs-emission --example emit_vectors > research/emission-vectors.txt
```

`crates/scs-emission/tests/pinned.rs` locks R0, the tail switch, the 18,000,000 crossing, the era-boundary subsidies, the cumulative totals above, the 50% and 99% heights, and the next-year rates. A second test walks eras with its own shift-and-multiply loop and compares that total to `cumulative_issued`. The committed file must match `render()` byte for byte.

## Range proofs

Fifteen decimals do not fit a 64-bit range. [ADR 0008](../adr/0008-two-limb-range-proofs.md) provisionally accepts two 64-bit limbs (TECH-INPUT v4 §2A.7 option C). This crate does not implement proofs. It only fixes the amount width the proofs have to cover.
