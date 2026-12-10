# PQ-3a prover bake-off

Research code for the prover choice that [ADR 0010](../../docs/adr/0010-pq-transaction-model.md) (draft, PR #23) leaves to "the PQ-3a bake-off". This is a separate Cargo workspace, so none of these dependencies enter the main lockfile, `cargo deny` run or consensus crates. Testnet planning only. Nothing here is audited, and nothing here claims security against quantum adversaries.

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

Finnian chose Plonky3 at 128 proven bits on 10 Dec 2026 ([ADR 0011](../../docs/adr/0011-plonky3-prover.md)). `transfer-air` then extends the reduced AIR to a whole transfer: `n_in` spent notes and `n_out` new notes in one proof. It is research code, and **its note format, key and nullifier derivations are placeholders** that make the circuit concrete enough to measure. None of them is decided.

For each transfer, the AIR proves:

- **Spend authority.** Knowledge of `sk` with `pk = H(sk || TAG_PK)`, where `pk` is the spent note's owner.
- **Membership.** The spent note's commitment `cm = H(H(pk || value limbs) || rho || TAG_CM)` is in the depth-32 tree under the public root.
- **Nullifier.** `nf = H(sk || rho || TAG_NF)` is public.
- **Outputs.** Each output commitment is public and well formed.
- **Range.** Every value is a `u128`, held as eight 16-bit limbs. Each limb is checked by bit decomposition, four bits per row, with no lookups.
- **Balance.** `sum(in) = sum(out) + fee` holds over the integers. A running sum per limb ends in a carry chain against the public fee limbs. Each carry lies in [-3, 4]. See the carry bound below.

Each spent note takes 36 rows and each new note takes 32. The balance chain adds 8 rows, so a 2-in/2-out transfer uses 144 rows and pads to the 256-row hiding minimum. The trace has 210 columns.

The tests are in `transfer-air/tests/transfer.rs`. All 10 pass in release, and the honest cases also pass Plonky3's debug constraint check. The tests check that:

- 2-in/2-out verifies;
- values above 2^64 verify, including the 1,600,000-coin genesis amount and `u128::MAX`;
- 1-in/1-out, 1-in/3-out and 4-in/1-out verify;
- outputs above inputs are rejected, and so is an unpaid fee;
- a "negative" limb that balances in the field is rejected, and so is a limb of 2^16;
- a wrong spend key is rejected, and so is a note that isn't in the tree;
- each public value is bound: the root, the nullifiers, the output commitments and the fee;
- two proofs of the same transfer differ.

Measured at ADR 0011's parameters (degree-5 extension, blowup 8, 80 queries, 16 grinding bits) with `cargo run --release -p bakeoff-transfer --bin bench 5`, single-threaded:

| Inputs | Outputs | Trace rows | Proof size | Prove | Verify | Proven bits |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 256 | 228 KB | 63 ms | 10 ms | 128 |
| 1 | 2 | 256 | 225 KB | 85 ms | 10 ms | 128 |
| 2 | 2 | 256 | 231 KB | 65 ms | 11 ms | 128 |
| 4 | 2 | 256 | 228 KB | 82 ms | 11 ms | 128 |
| 8 | 2 | 512 | 253 KB | 118 ms | 11 ms | 128 |
| 16 | 2 | 1024 | 288 KB | 229 ms | 12 ms | 127 |

A 2-in/2-out transfer comes to about 231 KB, inside ADR 0010's 185–330 KB planning range. Up to four inputs cost no more, because the 256-row hiding minimum dominates.

These pieces are still open for Finnian, and the prototype only stands in for them:

- **In-circuit hash and its constants.** Poseidon2 here uses fixed-seed constants.
- **Note format and the `rho` rule.** Here `rho` is chosen by the sender, which leaves the "faerie gold" problem: if a sender reuses `rho`, two notes share a nullifier. One fix is to derive `rho` from the transaction's input nullifiers.
- **Key hierarchy.** A single spend key here. ADR 0010 rules out view keys.
- **Binding the proof to the rest of the transaction.** The ML-KEM ciphertexts and a transaction hash should become public inputs. Transaction-id binding is an open item in ADR 0010's threat model.
- **Fee canonicality.** Consensus must reject a fee limb of 2^16 or more. `fee_limbs_canonical` shows the check.
- **Carry bound.** This is a completeness limit, not a soundness one. A carry in [-3, 4] is enough for any values with up to 5 inputs and up to 2 outputs plus the fee. Larger shapes, such as the 1-in/3-out test and the 8- and 16-input bench rows, are only provable when their limb sums happen to stay small, as they do there. A real circuit sizes the carry bound to its maximum fan-in.

## What this means for ADR 0010

- **Field.** A degree-4 KoalaBear extension caps the estimate at about 102 proven / 111 conjectured bits, whatever the query count. Reaching 128 needs degree 5 or more.
- **Trace height.** The hiding PCS needs at least `2 × (queries + 2 × extension degree)` trace rows, which means 256 rows, even though one spend fills only 34. A one-spend proof therefore costs about the same as a four-spend proof. Batching spends amortises well: 16 spends take 276 KB, about 17 KB each.
- **ADR planning range.** The single-spend size of about 218 KB at 128 proven bits sits inside the ADR's 185–330 KB planning range. That holds for the reduced circuit only. Balance, range and authority constraints will add columns and opened values.
- **Verify time.** About 10–11 ms single-threaded, close to flat across batch size. This is the input the block-fee budget's proof-verify cost component was waiting on.

## Not settled here

[ADR 0011](../../docs/adr/0011-plonky3-prover.md) settles these:

- the prover;
- the 128-bit proven soundness target;
- the degree-5 extension.

These are still Finnian's to decide:

- whether to batch spends per proof;
- the in-circuit hash and its parameters;
- the open items listed under the prototype transfer circuit.
