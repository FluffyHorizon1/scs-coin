# ADR 0011: Plonky3 uni-STARK prover at 128 proven bits

- Status: Accepted (Finnian, 10 Dec 2026). Parameters are for testnet only.
- Date: 2026-12-10
- Decision: Finnian chose "Plonky3 at 128 proven bits" after the PQ-3a bake-off. The bake-off results are in [research/pq-bakeoff/README.md](../../research/pq-bakeoff/README.md).

## Context

[ADR 0010](0010-pq-transaction-model.md) proves membership, nullifier correctness, balance, range and spend authority in one hash-based STARK. It leaves the prover to the PQ-3a bake-off. It names three candidates: Plonky3 (uni-stark with hiding FRI), Stwo and Winterfell. The proof must be zero knowledge.

The bake-off ran on 10 Dec 2026 against the crates as published, using a reduced membership-plus-nullifier AIR:

- **Winterfell 0.13.1.** It has no hiding option. A test reads a witness value verbatim from a proof.
- **Stwo 2.3.0.** It has no hiding or blinding, and its prover needs nightly Rust.
- **Plonky3 0.8.0.** It has a hiding PCS (`HidingFriPcs` with `MerkleTreeHidingMmcs`). Its proofs are randomised, and a commitment brute force that recovers a secret from a plain proof fails against a hiding one.
- **Sizes and times.** At 128 proven bits, one spend is about 218 KB and verifies in about 10 ms. Batching 16 spends gives about 276 KB.

## Decision

- **Prover.** The shielded-pool proof uses Plonky3's `p3-uni-stark` with `p3-fri`'s `HidingFriPcs`.
- **Security target.** 128 bits of *proven* soundness, as Plonky3's estimator computes it (`p3-uni-stark` `security`). Collision resistance of the commitment hash is assumed at 128 bits.
- **Testnet parameters** (they meet that target in the bake-off):
  - base field: KoalaBear (p = 2^31 − 2^24 + 1);
  - challenge field: its degree-5 extension (quintic trinomial);
  - FRI: log blowup 3 (blowup 8), 80 queries, 16 query proof-of-work bits;
  - hiding: random codewords equal to at least the extension degree, and trace height at least `2 × (queries + 2 × extension degree)`, rounded up to a power of two (256 rows at these settings).
- **Excluded components.** `p3-batch-stark` and LogUp lookups over private values must not be used while [Plonky3 issue #2590](https://github.com/Plonky3/Plonky3/issues/2590) is open. That issue concerns unmasked lookup terminals. Range checks are therefore built from bit decomposition inside the AIR, not from lookups.
- **Version pin.** Consensus code pins one exact Plonky3 release. The pin is set when consensus code first depends on it, and every bump needs review, because a proof's bytes depend on the release.

## Consequences

- **Excluded candidates.** Winterfell and Stwo are not used. Revisiting them needs a successor ADR.
- **Field.** The degree-4 extension, Plonky3's common default, is not used. The estimator caps it at about 102 proven bits.
- **Planning sizes.** ADR 0010's 185–330 KB planning range holds for the reduced circuit. The full circuit's size must be measured before fee coefficients are set.
- **Open decisions.** This ADR does not choose:
  - the in-circuit hash or its parameters (the bake-off used Poseidon2 with non-standard, fixed-seed round constants);
  - the exact note format, key hierarchy, or hash layout. The *pattern* is decided: on 10 Dec 2026 Finnian chose Orchard-style notes and nullifiers. New notes derive `rho` from the transaction's first nullifier, a separate nullifier key `nk` is used, and the nullifier is computed over `nk`, `rho` and `cm`. The prototype in `research/pq-bakeoff/transfer-air` implements that pattern;
  - whether spends are batched per proof or per block.
  Those stay open for Finnian.
- **Changes after the freeze.** After ADR 0010's design freeze on 23 Dec 2026, a change to the prover or the target needs Finnian's OK and a controlled update.
- **Claims.** Testnet only. Not audited. Nothing here is a claim of security against quantum or classical adversaries. **Not built. Not audited.**
