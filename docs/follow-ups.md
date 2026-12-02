# Follow-ups

Tracked here because this agent cannot open a GitHub issue. Private testnet only.

## Deferred

- **Burn output point.** Section 10 of the transaction spec hashes `scs-coin/burn/v1 || burn_tag` with Monero's `hash_to_ec` (`ge_fromfe_frombytes_vartime`, then multiply by 8). That is the same map as the key image. It must not call `curve25519-dalek`'s Ristretto helpers (`hash_to_ristretto`, `ristretto_from_uniform_bytes`). Implementation waits on the same advisory-clean `monero-oxide` release as the other `hash_to_ec` items (RUSTSEC-2026-0387 and RUSTSEC-2026-0620).
- **Key-image evaluation (N5).** `key_image` returns `HashToPointNotLinked`. The map is Monero `hash_to_ec` at commit `85f036ba7019cd36f08e8a38a27c37ea7b522618` (`crypto.cpp` line 628). Reimplementing `ge_fromfe_frombytes_vartime` is a new primitive. Link it only from a `monero-oxide` release that clears RUSTSEC-2026-0387 and RUSTSEC-2026-0620. The stored `tests/crypto/tests.txt` row is `PINNED_MONERO_KEY_IMAGE`. The test does not recompute it.
- **`generate_key_derivation` (N5).** The `8·r·A` map is specified and not implemented. `tests/crypto/tests.txt` has 272 `generate_key_derivation` rows. The same `hash_to_ec` dependency blocks them. Same `monero-oxide` gate as the key image.
- **Full `tests.txt` coverage (N3).** `hash_to_scalar`, `derive_public_key`, and `derive_view_tag` are checked against a few rows. The 8-byte amount prefix, `genCommitmentMask`, and the subaddress scalar are not in that file. A later pass should either import a Monero-generated vector for those three or run the whole file.
- **Bulletproofs+ commitment scaling (N6).** Version 1 stores full subgroup points, not a 1/8 representative. Monero's Bulletproofs+ verifier takes commitments scaled by 1/8 on the wire. When the prover is linked, the wrapper must say whether it multiplies by 1/8 internally or is given full points, and a Monero-generated vector has to check that choice. The choice is not made yet.
- **Carrot enote fields.** The 3-byte view tag, the encrypted Janus anchor, and the per-enote ephemeral key are deferred to the FCMP++ transaction version ([ADR 0009](adr/0009-v1-classic-ringct.md)).
- **`OPTIONS.md` and `research/ledger-review.md`.** Those files are not in this repository. When they are, do not mark the Ledger blockers closed until the external review below has signed the items.
- **External cryptographer review, not done.** Scope: B1 (classic derivation instead of Carrot), B2 (limb commitments on the wire), M3 (mask and blinding binding), M5 (full-scalar blinding split), M6 (ed25519 subgroup rules), M7 (key-image migration). Listed again in the transaction spec.
