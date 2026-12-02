# ADR 0009: Version 1 uses classic Monero output derivation

- Status: Accepted (tech lead, 2 Dec 2026). Flagged for external cryptographer review.
- Date: 2026-12-02
- Decision: Tech lead, on QA review of pull request #18. Supersedes the version-1 claim that Carrot's legacy-compatible hierarchy is CLSAG-spendable.

## Context

Pull request #18 said version 1 uses Carrot's legacy-compatible key hierarchy because the newer hierarchy cannot be spent with CLSAG on a hardware device. That premise is wrong. Carrot's on-chain output key is

```text
K_o = K_s^j + k_o^g·G + k_o^t·T
```

for every enote, in every hierarchy (Carrot spec §7.4.2, commit `c4c30e8b4720556c23e932586d64e396e341d0ff`). Spending needs both scalars `x` and `y` (§4.2). The legacy hierarchy only changes how `K_s` and `x` are derived (§8.2.1). `k_o^t` is still non-zero. A CLSAG proof over `G` alone cannot authorise a `T` term.

Monero blocks Carrot outputs in CLSAG rings for a second reason: the key image would not match. Legacy `Hp` and Carrot `Hp2` give different images for the same output, so one output could be spent twice. That is `seraphis-migration/monero` pull request #446 (merge `fdb37237cb89ec2e4311ab698751ca3c990292de`) and #499 (merge `55f004d8748744dffaf4f7fac80965c8fb2f7580`).

A two-scalar CLSAG, or a Carrot variant with `k_o^t = 0`, would be a new primitive or an unpublished edit of Carrot. [ADR 0001](0001-from-scratch-rust.md) does not allow that.

## Decision

Version 1 uses classic Monero RingCT / CryptoNote output derivation, as implemented in Monero `v0.18.5.4`, commit `85f036ba7019cd36f08e8a38a27c37ea7b522618`. Carrot, including its Janus anchor and its 3-byte view tag, is deferred to the FCMP++ transaction version.

Pinned source, that commit:

| Piece | Where |
|---|---|
| `8·r·A` derivation | `src/crypto/crypto.cpp` `generate_key_derivation`, line 207 |
| `Hs(derivation \|\| varint(i))` | `derivation_to_scalar`, line 222. `hash_to_scalar` is line 143: Keccak-256 (`cn_fast_hash`) then `sc_reduce32` |
| One-time key `K_o = Hs(8·r·A, i)·G + B` | `derive_public_key`, line 234 |
| View tag | `derive_view_tag`, line 770. First byte of `Keccak("view_tag" \|\| derivation \|\| varint(i))` |
| Subaddress scalar | `src/device/device_default.cpp` `get_subaddress_secret_key`, line 211. Prefix `HASH_KEY_SUBADDRESS` is `"SubAddr"` including the NUL (`src/cryptonote_config.h` line 244). Spend public key is `B + m·G` |
| Subaddress scan | `derive_subaddress_public_key`, `crypto.cpp` line 262 |
| Key image `KI = x·Hp(K_o)` | `generate_key_image`, line 638. `Hp` is `hash_to_ec`, line 628: Keccak of the public key, `ge_fromfe_frombytes_vartime`, then multiply by 8 |
| 8-byte amount mask | `src/ringct/rctOps.cpp` `ecdhHash`, line 674, and `ecdhEncode` v2, line 698. First 8 bytes of `Keccak("amount" \|\| shared)` |
| Commitment mask | `genCommitmentMask`, line 688. `Hs("commitment_mask" \|\| shared)` |
| `H` | `src/ringct/rctTypes.h` line 645. The bytes are pinned in `scs-crypto`. This repository does not recompute `toPoint` |
| Bulletproofs+ aggregation cap | `src/cryptonote_config.h` lines 203–204, `BULLETPROOF_PLUS_MAX_OUTPUTS 16`. `src/ringct/bulletproofs_plus.cc` lines 67–68, `maxN = 64`, `maxM = 16` |

`scs-crypto` implements the Keccak, scalar reduction, one-time key, view tag, subaddress scalar, 8-byte amount prefix, and commitment mask by calling `sha3::Keccak256` and `curve25519-dalek`. `tests/crypto/tests.txt` at that commit is the check for `hash_to_scalar`, `derive_public_key`, and `derive_view_tag` only. That file has no rows for the 8-byte amount prefix, `genCommitmentMask`, or the subaddress scalar. Those three follow the cited functions and are locked to outputs of this crate, not to an upstream vector. `generate_key_derivation` is not implemented. The full `tests.txt` coverage is a follow-up. This crate does not implement `ge_fromfe_frombytes_vartime`. The key-image function returns an error until an advisory-clean `monero-oxide` can be wrapped. One row of `generate_key_image` from that test file is stored. The test checks that the function stays unlinked. It does not recompute the image.

The 16-byte amount field is not Monero's 8-byte field. Its mask and blinding are specified in the transaction spec, bound to the output index and the one-time key, with domains `scs-coin/amount/v1` and `scs-coin/amount-blinding/v1`.

### Key images across the FCMP++ fork

Version 1 key images use Monero `Hp` (`hash_to_ec`), not Carrot `Hp2`. After the FCMP++ version:

- A version-1 output is spent with the same key image. A second image for that output is a double spend and is invalid.
- An output created under the FCMP++ version is not a member of a version-1 CLSAG ring. That is the same separation as pull requests #446 and #499.
- Carrot addressing, the Janus anchor, and the 3-byte view tag arrive with that version. They are not part of version 1.

## Consequences

- Ledger and wallet work for version 1 follow Monero's output derivation, not Carrot.
- The external cryptographer review still covers this decision, the limb-commitment placement, the mask and blinding binding, the blinding split, the group and torsion rules, and this key-image migration. The list is in the transaction spec. The review is not done.
- `monero-oxide` stays unlinked while RUSTSEC-2026-0387 and RUSTSEC-2026-0620 are open. No new hash-to-point is written here.
