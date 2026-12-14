# ADR 0001: From-scratch Rust node and wallet

- Status: Accepted
- Date: 2026-11-29
- Decision: D1 in [TECH-INPUT.md](../TECH-INPUT.md)

## Context

SCS Coin needs a private-testnet chain with confidential amounts, stealth addresses, and a transaction id that stays fixed when signatures are attached (so a later swap can pre-sign a refund). Two bodies of existing work could have been the base: the Monero C++ node (`monero-project/monero`, BSD-3-Clause) and a new Rust implementation that calls audited crates (audit scope to be confirmed; no SCS-commissioned audit) for each primitive.

A fork would start from a long-reviewed node and from wallets that already exist. It would also inherit a large C++ tree and the cost of rebasing onto upstream consensus fixes. The design input records Haven's 2024 shutdown as a concrete case of a range-proof check broken during a rebase onto Monero. A new codebase has no battle-tested consensus yet, and it needs an applied-cryptography review before anything leaves a private testnet. That cost is accepted for M1.

An in-between that the design input rejects as the base is a Monero-derived chain with a native asset layer (Haven-style, Zephyr-style, or similar). Confidential Assets (Poelstra et al., 2017) stay research, not the M1 plan.

## Decision

Build `scs-node`, `scs-crypto`, and `scs-wallet` from scratch in Rust.

"From scratch" means the consensus, mempool, storage, and wallet flow are SCS code. It does **not** mean new cryptography. Curve arithmetic, CLSAG, Bulletproofs+, hash-to-curve, and (later) FROST come from audited crates (audit scope to be confirmed; no SCS-commissioned audit). `monero-oxide` (MIT) and `curve25519-dalek` (BSD-3-Clause) are the expected sources, subject to the licence allow-list in [issue #1](https://github.com/FluffyHorizon1/scs-coin/issues/1) and the wrapper boundary in [issue #2](https://github.com/FluffyHorizon1/scs-coin/issues/2).

Published Monero designs (RingCT, CLSAG, Carrot addressing, Bulletproofs+, FCMP++ once it has shipped with audits) are the protocol references. Structure reused from those designs carries the BSD-3-Clause notice in [ATTRIBUTION.md](../ATTRIBUTION.md). GPL-3.0 swap implementations are design reading only.

## Consequences

- M1 can land a workspace, a format spec, and a threat model without forking C++.
- The audit burden sits on SCS consensus and on any glue around the crates, not on a reimplementation of the proofs.
- Transaction bytes are **not** Monero bytes. Differential tests should compare proof verification and known vectors inside the crates, not a shared wire format.
- No new primitive is in scope. If a crate cannot express a requirement (for example a range wider than 64 bits), the options are listed in the transaction spec and chosen explicitly. They are not quietly re-derived in SCS code.
