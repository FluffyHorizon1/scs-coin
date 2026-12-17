# PQ-3a prover bake-off

Research code for the prover choice that [ADR 0010](../../docs/adr/0010-pq-transaction-model.md) leaves to "the PQ-3a bake-off". This is a separate Cargo workspace, so none of these dependencies enter the main lockfile, `cargo deny` run or consensus crates. Testnet planning only. Nothing here is audited, and nothing here claims security against quantum adversaries.

Measured on 10 Dec 2026 against the crates as published on crates.io: Plonky3 0.8.0, Winterfell 0.13.1 and Stwo 2.3.0.

## Result

Only **Plonky3 (uni-stark with `HidingFriPcs`)** meets ADR 0010's zero-knowledge requirement as released. Winterfell and Stwo are out on zero knowledge, before size or speed come into it. Finnian chose Plonky3 at 128 proven bits on 10 Dec 2026, recorded in [ADR 0011](../../docs/adr/0011-plonky3-prover.md). This page is the evidence for that choice.

| Candidate | Zero knowledge as released | How this was checked |
| --- | --- | --- |
| Plonky3 0.8.0, uni-stark + `HidingFriPcs` | Yes, for the leaks tested | Reduced spend AIR, 6 tests (`plonky3-air/tests/spend.rs`) |
| Winterfell 0.13.1 | **No.** It has no hiding, salting or blinding option. The last release was July 2025. | Toy AIR, 4 tests that recover a secret (`winterfell-air/tests/leak.rs`) |
| Stwo 2.3.0 | **No.** It has no hiding or blinding, and the prover needs nightly Rust (`portable_simd`). | Source inspection only, not built |

## The circuit

`plonky3-air` is the reduced membership-plus-nullifier AIR that ADR 0010 names:

- Leaf hash, a 32-level Merkle path, and a tagged nullifier hash, so 34 rows per spend.
- One Poseidon2 width-16 permutation per row over KoalaBear, using Plonky3's own `Poseidon2Air`.
- Public values are the root and one nullifier per spend. The secret, the siblings and the path bits stay private.

It leaves out balance, range checks, spend authority, lookups and note encryption, so a full transfer will be larger and slower. The Poseidon2 round constants come from a fixed-seed RNG. That is fine for a benchmark, but they are not a standard parameter set, and this is not a choice of in-circuit hash.

## Zero-knowledge tests

**Plonky3.** These tests pass under the hiding configuration:

- A secret hidden in one trace cell (value 173) is found by brute force over 256 candidates against a *plain* commitment, which is the control. The same search finds nothing against the hiding commitment.
- Two proofs of the same witness differ under hiding. Plain proofs are deterministic.
- A wrong root or nullifier is rejected, and so are three tampered witnesses.

**Plonky3 issue [#2590](https://github.com/Plonky3/Plonky3/issues/2590)** (LogUp terminals sent unmasked in `p3-batch-stark`) does not reach this setup. The setup uses `p3-uni-stark` and has no lookups. The issue and its proposed fix (PR #2591) were both still open as of 1 Nov 2026. Two things follow:

1. Consensus code must not use `p3-batch-stark` or LogUp lookups over private values until #2591 or an equivalent fix lands.
2. If the full circuit needs range checks, they must be built without lookups, or a blinding table must be added and given its own leak test.

**Winterfell.** All 4 tests pass, which here means the leak is shown:

- Proofs are byte-for-byte deterministic.
- A secret in 0..256 is recovered exactly by re-proving every candidate and comparing bytes.
- A 128-bit secret held in a constant column appears verbatim in the proof, as the out-of-domain evaluation of that column.

These tests show that two specific leaks are absent in Plonky3. They do not prove zero knowledge. The ZK argument itself is in Haböck–Kindi (ePrint 2024/1037).

## Measurements (Plonky3)

Commands: `cargo test --release`, then `BAKEOFF_PARAMS="2:100:16,3:80:16" cargo run --release --bin bench 5`.

Setup:

- Machine: a 4-vCPU Xeon at 2.30 GHz, single-threaded (no `parallel` feature).
- Timings are medians of 5 runs. They are noisy, so treat them as rough.
- Proof sizes are postcard-encoded bytes.
- Security figures come from Plonky3's own estimator, with 128-bit hash collision resistance assumed.

**128 proven bits** (blowup 8, 80 queries, 16 grinding bits, degree-5 extension):

| Spends in one proof | Trace rows | Proof size | Prove | Verify | Proven / conjectured bits |
| --- | --- | --- | --- | --- | --- |
| 1 | 256 | 218 KB | 61 ms | 10 ms | 128 / 128 |
| 2 | 256 | 220 KB | 63 ms | 10 ms | 128 / 128 |
| 4 | 256 | 218 KB | 59 ms | 11 ms | 128 / 128 |
| 8 | 512 | 242 KB | 110 ms | 11 ms | 128 / 128 |
| 16 | 1024 | 276 KB | 210 ms | 11 ms | 127 / 128 |

**By extension field** (one spend):

| Extension | Blowup / queries | Proof size | Proven / conjectured bits |
| --- | --- | --- | --- |
| degree 4 | 4 / 100 | 222 KB | 102 / 111 |
| degree 4 | 8 / 80 | 205 KB | 102 / 111 |
| degree 5 | 4 / 100 | 235 KB | 115 / 128 |
| degree 5 | 8 / 80 | 218 KB | 128 / 128 |
| degree 8 | 8 / 80 | 254 KB | 128 / 128 |

Sweep for one spend, degree 5, blowup 8:

| Queries | Proof size | Proven bits |
| --- | --- | --- |
| 80 | 224 KB | 128 |
| 75 | 205 KB | 125 |
| 70 | 197 KB | 120 |
| 64 | 183 KB | 111 |

## Prototype transfer circuit (after ADR 0011)

Finnian chose Plonky3 at 128 proven bits ([ADR 0011](../../docs/adr/0011-plonky3-prover.md)) and Orchard-style notes and nullifiers, both on 10 Dec 2026. `transfer-air` proves a whole transfer, `n_in` spent notes and `n_out` new notes, in one proof. It is research code. The hash layout, the domain tags and the element counts are placeholders for review.

The hash `H` is one width-16 Poseidon2 permutation over KoalaBear, using Plonky3's published Grain-LFSR round constants. A test checks the AIR's permutation against Plonky3's reference permutation.

**Keys:**

- `pk = H(sk ‖ TAG_PK)`;
- `nk = H(sk ‖ TAG_NK)`.

**Notes and nullifiers:**

- A note is `(pk, value, rho, rcm)`, with commitment `cm = H(H(pk ‖ value limbs) ‖ H(rho ‖ rcm)[..7] ‖ TAG_CM)`.
- The nullifier is `nf = H(H(nk ‖ rho) ‖ cm[..7] ‖ TAG_NF)`.
- Output `k` takes `rho = H(nf_0 ‖ k ‖ TAG_RHO)`, where `nf_0` is the transaction's first nullifier.
- Nullifiers are unique on chain, so every new note gets a fresh `rho` and a fresh nullifier whatever the sender does. That closes the "faerie gold" attack, as Orchard's rule does.
- `rcm` keeps `cm` hiding.

The AIR proves:

- **Spend authority.** Knowledge of `sk` behind the spent note's `pk`.
- **Membership.** Each spent `cm` is in the depth-32 tree under the public root.
- **Nullifiers.** Each nullifier is computed as above and made public.
- **New notes.** Each output `cm` is public, with its `rho` derived as above.
- **Range.** Every value is a `u128`, held as eight 16-bit limbs. Each limb is checked by bit decomposition with no lookups.
- **Balance.** `sum(in) = sum(out) + fee` holds over the integers, through a carry chain against the public fee limbs.
  - The carry has 8 bits, offset by the output count. Any values are provable for up to 252 notes per proof. This bounds completeness only: soundness holds because every limb equation stays far below the field size.
- **Transaction binding.** A 256-bit transaction hash, as ten 26-bit elements, is a public value. Plonky3 absorbs public values into the Fiat-Shamir transcript, so a proof made for one transaction does not verify for another. Which fields that hash covers, such as the ML-KEM ciphertexts, is a consensus decision outside the circuit.

**Trace shape.** A spent note takes 39 rows and a new note takes 32. The balance chain adds 8 rows. A 2-in/2-out transfer uses 150 rows, padded to the 256-row hiding minimum, across 243 columns.

**Tests** (`transfer-air/tests/transfer.rs`). All 13 pass in release. In debug builds, Plonky3's constraint checker accepts every honest trace and panics on every dishonest one. The tests check:

- **Valid transfers verify:**
  - 2-in/2-out;
  - values above 2^64, including the 1,600,000-coin genesis amount and `u128::MAX`;
  - 1-in/1-out, 1-in/3-out and 4-in/1-out;
  - 6-in/6-out and 3-in/6-out with every limb near its maximum.
- **Invalid transfers are rejected:**
  - outputs above inputs, and an unpaid fee;
  - a "negative" limb that balances in the field, and a limb of 2^16;
  - a wrong spend key, and a note that isn't in the tree;
  - a reused or freely chosen output `rho`.
- **Binding and randomness:**
  - each public value is bound: the root, the nullifiers, the output commitments, the fee and the transaction binding;
  - two proofs of the same transfer differ.

**Measurements.** Taken at ADR 0011's parameters (degree-5 extension, blowup 8, 80 queries, 16 grinding bits) with `cargo run --release -p bakeoff-transfer --bin bench 5`, single-threaded:

| Inputs | Outputs | Trace rows | Proof size | Prove | Verify | Proven bits |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 256 | 242 KB | 69 ms | 11 ms | 128 |
| 1 | 2 | 256 | 242 KB | 76 ms | 11 ms | 128 |
| 2 | 2 | 256 | 241 KB | 67 ms | 11 ms | 128 |
| 4 | 2 | 256 | 238 KB | 70 ms | 11 ms | 128 |
| 8 | 2 | 512 | 264 KB | 132 ms | 11 ms | 128 |
| 16 | 2 | 1024 | 295 KB | 246 ms | 12 ms | 127 |

A 2-in/2-out transfer is about 241 KB, inside ADR 0010's 185–330 KB planning range. The Orchard-style rows and columns add about 10 KB over the earlier placeholder design.

Depth and the tree hash are parameters. [`CircuitConfig::provisional`](transfer-air/src/lib.rs) keeps depth 32 and Poseidon2-over-KoalaBear. **Both are PROVISIONAL, pending Finnian's decision on B-N6.** A shorter depth is for tests. The canonical digest encoding rejects a limb at or above the KoalaBear modulus, so a nullifier alias (`limb + p`) is not a second nullifier. `values_conserve` is a native helper with the same overflow rule. The AIR enforces that rule on the value-limb carry chain. The helper is not a constraint and the verifier does not call it.

One release run of `transfer-air/tests/measure.rs` (ignored by default) on 17 Dec 2026, single-threaded, 1-in/1-out, provisional depth 32, ADR 0011 parameters: trace width 243 columns, 256 rows, prove 89.3 ms, verify 13.23 ms. The proof was 240,424 bytes on that run. Hiding FRI draws fresh randomness, so the byte count is one sample, not a fixed size. Not audited. Testnet only. That is one machine, not a median. The table above is an earlier `bench` run of a smaller circuit: its verify column is about 10–12 ms, and it is not this depth-32 measurement.

**Still open for Finnian:**

- **Hash review.** Poseidon2 itself, its round counts, and the domain tags.
- **Transaction hash contents.** What the transaction hash covers, and the transaction-id rule. Transaction-id binding is an open item in ADR 0010's threat model.
- **Fee check.** Consensus must reject a fee limb of 2^16 or more. `fee_limbs_canonical` shows the check.
- **Note plaintext.** The note plaintext format and its ML-KEM / AEAD encryption, which ADR 0010 leaves unspecified.

## What this means for ADR 0010

- **Field.** A degree-4 KoalaBear extension caps the estimate at about 102 proven / 111 conjectured bits, whatever the query count. Reaching 128 needs degree 5 or more.
- **Trace height.** The hiding PCS needs at least `2 × (queries + 2 × extension degree)` trace rows, which means 256 rows, even though one spend fills only 34. A one-spend proof therefore costs about the same as a four-spend proof. Batching spends amortises well: 16 spends take 276 KB, about 17 KB each.
- **ADR planning range.** The single-spend size of about 218 KB at 128 proven bits sits inside the ADR's 185–330 KB planning range. That holds for the reduced circuit only. Balance, range and authority constraints will add columns and opened values.
- **Verify time.** The earlier `bench` table above is about 10–12 ms single-threaded, close to flat across batch size. The later depth-32 `measure.rs` sample verified in 13.23 ms. Those are different shapes. The block-fee budget's proof-verify cost still needs a figure for the shape that ships.

## Not settled here

[ADR 0011](../../docs/adr/0011-plonky3-prover.md) settles these:

- the prover;
- the 128-bit proven soundness target;
- the degree-5 extension.

These are still Finnian's to decide:

- whether to batch spends per proof;
- the in-circuit hash and its parameters;
- the open items listed under the prototype transfer circuit.

The note and nullifier pattern is settled: Finnian chose Orchard-style on 10 Dec 2026.
