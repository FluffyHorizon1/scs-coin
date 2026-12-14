# Testnet block cap and fee budget

**Testnet only. Estimates are marked as estimates.** This note is the arithmetic behind [ADR 0010](../adr/0010-pq-transaction-model.md). It sets a starting cap and the shape of the fee. It does not set fee coefficients, and it does not record a measurement of this circuit.

**Status: unbuilt and unaudited.** The design behind these numbers is not built and has not been audited or independently reviewed. Figures marked as estimates come from other projects' documents and are not measurements of this design. Nothing here is a capacity, security, or fee commitment, and nothing here implies a launch, a mainnet, or regulatory approval. We make no claim of security against quantum or classical adversaries; the design aims to remove known Shor-breakable components, and that aim is unbuilt and unaudited.

Legal Counsel review of ADR 0010 is pending. Do not merge until it lands.

The numbers below are provisional until the PQ-3a bake-off measures this circuit's proof size and verify time. The 185 KB and 330 KB endpoints are estimates from other projects, not measurements of this circuit. 330 KB is a reported value, not an upper bound. This circuit's size is unknown and could fall outside the range.

The sources do not use the same soundness target, so the sizes are not like for like.

- Mazze's proof-system note reports a measured Plonky3 2-in/2-out proof of about 185 KB (the note's own range is about 184.7–188.7 KB), at 128 bits of proven soundness: <https://docs.mazze.io/shielded-space/proof-system>.
- The Terlos white paper (October 2026) reports about 230–330 KB, and about 300–330 KB for transfers, at 102 bits of proven soundness. The paper describes that system as beta and not independently audited: <https://docs.terlosonstacks.xyz/whitepaper/terlos-whitepaper.pdf>.

This note does not re-measure either source. The endpoints are not consensus constants.

## Block cap

The private-testnet starting cap is **4 MB**, and the cap stays tunable. It moves on measured verify time and measured storage. This note does not raise it.

The block interval is **120 seconds**, from [consensus-parameters.md](../specs/consensus-parameters.md). That interval is a spec constant. The cap is not yet a byte constant in that spec, so the unit of "MB" still has two readings. The phrase "about 12–21 spends" is the decimal reading, computed in the next section. The binary reading is shown beside it and does not produce 21.

## Spend count at 185–330 KB

Decimal units, which are the reading that produces the 12–21 figure: 1 KB = 1,000 bytes, 1 MB = 1,000,000 bytes.

```text
4 MB = 4,000,000 bytes
185 KB = 185,000 bytes
330 KB = 330,000 bytes

best case, smaller proof, more spends:
    4,000,000 / 185,000 = 21.6216…
    floor = 21
    21 × 185,000 = 3,885,000
    remainder = 115,000
    22 × 185,000 = 4,070,000, which is over 4,000,000

worst case, larger proof, fewer spends:
    4,000,000 / 330,000 = 12.1212…
    floor = 12
    12 × 330,000 = 3,960,000
    remainder = 40,000
    13 × 330,000 = 4,290,000, which is over 4,000,000
```

A 4 MB block therefore has an **upper bound of about 12–21 shielded spends** if the whole spend is 330 KB or 185 KB of proof: 12 in the worst case, 21 in the best case. Both floors treat the whole spend as that proof and ignore the block header, the coinbase, and other per-spend bytes, so a real block may hold fewer. The next section adds the per-output ciphertext and states the signature sizes. Those signatures are not part of a routine spend, so they are not folded into 12 or 21.

At a 120-second block the same floors are:

```text
best:  21 / 120 = 0.175 spends per second
worst: 12 / 120 = 0.100 spends per second
```

If every block is full at the decimal cap:

```text
86,400 / 120 = 720 blocks per day
720 × 4,000,000 = 2,880,000,000 bytes per day
```

That is 2.88 GB/day with GB defined as 10^9 bytes. It is the cap run at 100 percent, not a forecast of how full blocks will be.

Binary reading, for when the cap is later pinned as a byte count. 4 × 2^20 = 4,194,304 bytes, still dividing by the decimal proof sizes:

```text
4,194,304 / 185,000 = 22.6719…  → floor 22
4,194,304 / 330,000 = 12.7100…  → floor 12
720 × 4,194,304 = 3,019,898,880 bytes per day at a full cap
```

If the proof sizes are also binary kibibytes (185 × 1,024 = 189,440 and 330 × 1,024 = 337,920), the same 4,194,304-byte cap floors to 22 and 12 again (`4,194,304 / 189,440 = 22.140540…`, `4,194,304 / 337,920 = 12.412121…`). The "about 12–21" figure in this note and in [threat-model.md](threat-model.md) §6 is the decimal reading only. ADR 0010 points here for the arithmetic. It does not restate 12–21.

## Bytes that are not the proof estimate

These lengths are FIPS specification sizes, not estimates.

| Object | Bytes | Source |
|---|---:|---|
| ML-KEM-768 ciphertext, per output | 1,088 | FIPS 203 |
| ML-DSA-65 public key | 1,952 | FIPS 204 |
| ML-DSA-65 signature | 3,309 | FIPS 204 |
| SLH-DSA-SHA2-128s public key | 32 | FIPS 205 |
| SLH-DSA-SHA2-128s signature | 7,856 | FIPS 205 |

ML-DSA-65 public key plus signature is 1,952 + 3,309 = **5,261 bytes**. SLH-DSA-SHA2-128s public key plus signature is 32 + 7,856 = **7,888 bytes**. FIPS 205 also defines SLH-DSA-SHAKE-128s at the same sizes. ADR 0010 picks SHA2. That choice can be revised before the 23 Dec 2026 freeze.

NIST security categories, claimed by NIST and not demonstrated here, are recorded in ADR 0010: ML-KEM-768 category 3, ML-DSA-65 category 3, SLH-DSA-SHA2-128s category 1.

Routine shielded spends do not carry those signatures. Spend authority is inside the STARK ([ADR 0010](../adr/0010-pq-transaction-model.md)). ML-DSA-65 is for node identity, release signing, and cold-device approval. SLH-DSA-SHA2-128s is for treasury and recovery. Their sizes are out-of-pool object sizes. This note does not add 5,261 or 7,888 into the 12–21 count.

The ML-KEM-768 ciphertext does ride on each output. Two outputs, which is a planning assumption and not a consensus limit, add:

```text
2 × 1,088 = 2,176 bytes

best:  185,000 + 2,176 = 187,176
       4,000,000 / 187,176 = 21.370261…  → floor stays 21
worst: 330,000 + 2,176 = 332,176
       4,000,000 / 332,176 = 12.041809…  → floor stays 12
```

What follows: under the decimal cap and a 2-output spend, the 2,176 bytes of ciphertext do not change the floored counts of 21 and 12 when the proof is the only other byte count. They do consume bytes the 185–330 KB proof estimate did not include. The headroom at 12 spends is small. `floor(4,000,000 / 12) = 333,333` bytes per spend. A 330,000-byte proof leaves 3,333 bytes. Two ciphertexts take 2,176 of them, so 1,157 bytes remain for nullifiers, commitments, an anchor, the fee, the note payload, and that spend's share of the block header and coinbase. None of those is sized. These 12 and 21 figures are upper bounds on spends per block. Any unsized per-spend field may reduce the count to 11. A spend with more than two outputs adds another 1,088 bytes each. This note does not re-floor that family of shapes, because the output count is not decided here. Note payload besides the ciphertext is not given a specification size, so it is not added.

## Fees

The fee has two public components. Both are unset as numbers.

```text
fee = (per-byte price × size in bytes) + (per-proof verify price × proof count)
```

- **Per byte.** Every byte counts once. Proof bytes have no witness discount. A byte of STARK proof is billed as a byte.
- **Proof-verify cost.** One shielded spend is one proof, so a spend pays one verify component on top of its bytes. The component exists because verification CPU is a denial-of-service cost separate from bandwidth. Its price stays unset until the bake-off measures verify time. This note does not import another project's verify-time report and does not multiply such a report by 12 or 21.
- **Public.** The fee is a public input of the balance statement.
- **Minimum relay fee.** The shape of the rule includes a minimum. The numeric step is still the open fee item in [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5). This note does not choose it.

What follows from the sizes without inventing a price:

- The per-byte term scales with size. At the two estimate endpoints, `330,000 / 185,000 = 66/37 ≈ 1.784`. The per-byte term of a 330 KB spend is 66/37 of the per-byte term of a 185 KB spend. The ratio is a ratio of estimates. A measured proof size replaces it.
- The verify term is per proof. For a single one-proof spend it is the same at both endpoints. Across a full block it scales with the spend count: 12 verify components in the worst case, 21 in the best case, on the decimal reading.
- Adding the 2,176 bytes of ciphertext changes a spend's per-byte term by `2,176 / 185,000 ≈ 0.0118` of a 185 KB proof, or `2,176 / 330,000 ≈ 0.0066` of a 330 KB proof. It does not change the per-proof verify term.

## What a measured bake-off replaces

Until PQ-3a reports a proof size and a verify time for this circuit:

- 185 KB, 330 KB, the 12 and 21 floors, the 0.175 and 0.100 spends per second, and the 66/37 per-byte ratio are estimates, or arithmetic on estimates.
- 1,088, 1,952, 3,309, 32, and 7,856 are FIPS sizes and do not wait on the bake-off.
- 120 seconds, 720 blocks per day, and the products `720 × cap` are arithmetic on the spec interval and the cap. They are not estimates. They describe a full cap, not observed load.
- The 4 MB starting cap remains tunable. A new measured size is substituted into `floor(cap_bytes / spend_bytes)` before anyone treats 12 or 21 as a capacity commitment.
