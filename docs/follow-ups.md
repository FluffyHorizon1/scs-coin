# Follow-ups

Tracked here because this agent cannot open a GitHub issue. Private testnet only.

## Deferred

- **Key-image evaluation.** `key_image` returns `HashToPointNotLinked`. The map is Monero `hash_to_ec` at commit `85f036ba7019cd36f08e8a38a27c37ea7b522618` (`crypto.cpp` line 628). Reimplementing `ge_fromfe_frombytes_vartime` is a new primitive. Link it only from a `monero-oxide` release that clears RUSTSEC-2026-0387 and RUSTSEC-2026-0620. The pinned `tests/crypto/tests.txt` row is `PINNED_MONERO_KEY_IMAGE` in `scs-crypto`.
- **Carrot enote fields.** The 3-byte view tag, the encrypted Janus anchor, and the per-enote ephemeral key are deferred to the FCMP++ transaction version ([ADR 0009](adr/0009-v1-classic-ringct.md)).
- **`OPTIONS.md` and `research/ledger-review.md`.** Those files are not in this repository. When they are, do not mark the Ledger blockers closed until the external review below has signed the items.
- **External cryptographer review, not done.** Scope: B1 (classic derivation instead of Carrot), B2 (limb commitments on the wire), M3 (mask and blinding binding), M5 (full-scalar blinding split), M6 (ed25519 subgroup rules), M7 (key-image migration). Listed again in the transaction spec.
