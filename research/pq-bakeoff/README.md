# PQ-3a prover bake-off

Research code for the prover choice that [ADR 0010](../../docs/adr/0010-pq-transaction-model.md) (draft, PR #23) leaves to "the PQ-3a bake-off". This is a separate Cargo workspace, so none of these dependencies enter the main lockfile, `cargo deny` run or consensus crates. Testnet planning only. Nothing here is audited, and nothing here claims security against quantum adversaries.

Measured on 10 Dec 2026 against the crates as published on crates.io: Plonky3 0.8.0, Winterfell 0.13.1 and Stwo 2.3.0.

## Result

Only **Plonky3 (uni-stark with `HidingFriPcs`)** meets ADR 0010's zero-knowledge requirement as released. Winterfell and Stwo are out on zero knowledge, before size or speed come into it. Choosing the prover is still Finnian's call. This page is the evidence for that choice, not the choice itself.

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

## What this means for ADR 0010

- **Field.** A degree-4 KoalaBear extension caps the estimate at about 102 proven / 111 conjectured bits, whatever the query count. Reaching 128 needs degree 5 or more.
- **Trace height.** The hiding PCS needs at least `2 × (queries + 2 × extension degree)` trace rows, which means 256 rows, even though one spend fills only 34. A one-spend proof therefore costs about the same as a four-spend proof. Batching spends amortises well: 16 spends take 276 KB, about 17 KB each.
- **ADR planning range.** The single-spend size of about 218 KB at 128 proven bits sits inside the ADR's 185–330 KB planning range. That holds for the reduced circuit only. Balance, range and authority constraints will add columns and opened values.
- **Verify time.** About 10–11 ms single-threaded, close to flat across batch size. This is the input the block-fee budget's proof-verify cost component was waiting on.

## Not settled here

These choices are Finnian's:

- the prover, which needs a dated amendment to ADR 0010 after the 23 Dec freeze;
- the proven or conjectured soundness target;
- the extension degree;
- whether to batch spends per proof;
- the in-circuit hash and its parameters.
