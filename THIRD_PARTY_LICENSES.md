# Third-party licences

SCS Coin is BSD-3-Clause. See `LICENSE` and `NOTICE`. `cargo deny check`
enforces the allow-list in `deny.toml`: MIT, Apache-2.0, BSD-2-Clause,
BSD-3-Clause, ISC, Unicode-DFS-2016, Unicode-3.0, Zlib, and CC0-1.0.
GPL, AGPL, and LGPL are absent from that list, so a dependency that can only
be satisfied by one of them fails the check. The same command checks RustSec
advisories (the database `cargo-audit` uses), bans, and crate sources.

Versions below are the ones resolved in `Cargo.lock`. Each crate's own
`LICENSE` file is the notice that must be retained on redistribution.

## Direct dependencies of `scs-crypto`

| Crate | Version | Licence | Review status |
| --- | --- | --- | --- |
| `curve25519-dalek` | 5.1.0 | BSD-3-Clause | Dalek curve library. 5.1.0 is the release that patches RUSTSEC-2026-0620 (AVX-512 scalar-multiplication bug on x86_64; affected range 1.1.0 through 5.0.0). No SCS-commissioned audit. |
| `ed25519-dalek` | 3.0.0 | BSD-3-Clause | Dalek Ed25519 signatures, on `curve25519-dalek` 5.1. No SCS-commissioned audit. |
| `sha2` | 0.11.2 | MIT OR Apache-2.0 | RustCrypto SHA-512, used by dalek's hash-to-Ristretto. No SCS-commissioned audit. |
| `sha3` | 0.11.0 | MIT OR Apache-2.0 | RustCrypto SHA3-256 (FIPS 202). No SCS-commissioned audit. |
| `blake2` | 0.11.0 | MIT OR Apache-2.0 | RustCrypto BLAKE2b-256 and BLAKE2b-512 (RFC 7693). No SCS-commissioned audit. |
| `digest` | 0.11.3 | MIT OR Apache-2.0 | RustCrypto digest trait used by the hashes above. No SCS-commissioned audit. |
| `subtle` | 2.6.1 | BSD-3-Clause | Constant-time comparison. No SCS-commissioned audit. |
| `zeroize` | 1.9.2 | MIT OR Apache-2.0 | Secret zeroization. `ed25519-dalek` clears the signing seed on drop through this crate. No SCS-commissioned audit. |
| `rand_core` | 0.10.1 | MIT OR Apache-2.0 | RNG traits. 0.10 removed `OsRng`. No SCS-commissioned audit. |
| `getrandom` | 0.4.3 | MIT OR Apache-2.0 | `SysRng` reads the operating-system CSPRNG and implements `rand_core::TryCryptoRng`. Wrapped in `rand_core::UnwrapErr` for key generation. No SCS-commissioned audit. |
| `libcrux-ml-kem` | 0.0.13 | Apache-2.0 | ML-KEM-768 (FIPS 203) for ADR 0010 note encryption. Cryspen states that the portable and AVX2 code is formally verified with hax and F* (panic freedom, functional correctness, secret independence). SCS has not reviewed that proof. Checked against NIST ACVP vectors. No SCS-commissioned audit. |
| `libcrux-ml-dsa` | 0.0.13 | Apache-2.0 | ML-DSA-65 (FIPS 204) for ADR 0010 node identity, release signing, and cold-device approval. Cryspen states that field arithmetic, NTT, and serialisation are formally verified; the rest is tested. The crate does not zeroize its signing key, so `scs-crypto` clears it on drop. Checked against NIST ACVP vectors. No SCS-commissioned audit. |
| `slh-dsa` | 0.2.0 | MIT OR Apache-2.0 | RustCrypto SLH-DSA-SHA2-128s (FIPS 205) for ADR 0010 treasury and recovery keys. The crate's README says it has never been independently audited. Checked against NIST ACVP vectors. No SCS-commissioned audit. |
| `p3-koala-bear` | 0.8.0 | MIT OR Apache-2.0 | Plonky3's published width-16 KoalaBear Poseidon2, used for the provisional `nk` and note commitment. No SCS-commissioned audit. |
| `p3-field` | 0.8.0 | MIT OR Apache-2.0 | Plonky3 field traits used by that permutation. No SCS-commissioned audit. |
| `p3-symmetric` | 0.8.0 | MIT OR Apache-2.0 | Plonky3 permutation trait used to call that Poseidon2. No SCS-commissioned audit. |
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | RustCrypto XChaCha20-Poly1305 for the provisional note AEAD. Same crate and review note as the wallet keystore below. No SCS-commissioned audit. |

`fiat-crypto` 0.3.0 (MIT OR Apache-2.0 OR BSD-1-Clause) is a transitive dependency of `curve25519-dalek` 5. The expression is satisfied by MIT or Apache-2.0. It is the formally verified field-arithmetic backend option; this repository does not modify it.

The `libcrux-*` support crates (`libcrux-intrinsics`, `-platform`, `-secrets`, `-sha3`, `-traits`, `-macros`) and `hax-lib` are Apache-2.0 and come from the same Cryspen repository. `libcrux-traits` pulls `rand` 0.10 (MIT OR Apache-2.0).

## Direct dependencies of `scs-miner`

`scs-miner` is the testnet mining setup program. It is not consensus code.

| Crate | Version | Licence | Review status |
| --- | --- | --- | --- |
| `randomx-rs` | 1.6.0 (pinned with `=`) | BSD-3-Clause | Tari's Rust bindings over tevador/RandomX, built with CMake from the RandomX source the crate ships. The default RandomX configuration (the one Monero uses): `scs-miner selftest` and the tests check tevador/RandomX's published vectors with the JIT, the interpreter, and the full dataset. Does not check `randomx_create_vm` for NULL; `scs-miner` guards against that (see `docs/mining.md`), which is why the version is pinned exactly. Its cache and dataset are not `Send`, so each miner thread builds its own. RandomX itself has published audits (Trail of Bits, X41 D-Sec, Kudelski, QuarksLab, 2019). No SCS-commissioned audit. |
| `toml` | 1.2.3 | MIT OR Apache-2.0 | Reads the miner's configuration and job files. Default features off; `parse` and `serde` only. No SCS-commissioned audit. |
| `serde` | 1.0.230 | MIT OR Apache-2.0 | Derives the file structures. No SCS-commissioned audit. |

`randomx-rs` brings `bitflags` 1.3.2, `libc`, and `thiserror` 1.0.69, and at build time `cmake` 0.1.58 and `cc` 1.13.0 (all MIT OR Apache-2.0). `toml` brings `toml_parser`, `toml_datetime`, `serde_spanned`, and `winnow` (MIT OR Apache-2.0, or MIT).

## Direct dependencies of `scs-wallet`

`scs-wallet` also uses `scs-crypto`, `scs-emission`, `zeroize` and `getrandom` (above).

| Crate | Version | Licence | Review status |
| --- | --- | --- | --- |
| `argon2` | 0.6.0 | MIT OR Apache-2.0 | RustCrypto Argon2id (RFC 9106) for the keystore passphrase KDF. Built with `alloc` and `zeroize`; the wallet supplies and zeroizes Argon2's working memory itself, because the crate frees its own allocation without clearing it. The pinned keystore vector was reproduced with argon2-cffi (the reference C implementation). No SCS-commissioned audit. |
| `chacha20poly1305` | 0.11.0 | Apache-2.0 OR MIT | RustCrypto XChaCha20-Poly1305 for the keystore. XChaCha20 has no NIST or RFC standard; the construction follows the expired IETF draft `draft-irtf-cfrg-xchacha` and is libsodium's. The pinned keystore vector was reproduced with libsodium. The crate's README reports one NCC Group audit with no significant findings, of an earlier release; SCS has not checked how much of it carries to 0.11. No SCS-commissioned audit. |

Transitive RustCrypto support crates (`aead`, `cipher`, `chacha20`, `poly1305`, `universal-hash`, `inout`, `base64ct`) are MIT OR Apache-2.0.

## Direct dependencies of `scs-ledger`

`scs-crypto` and `scs-emission` only. No third-party crate.

## Test data

`crates/scs-crypto/tests/data/acvp/` holds NIST ACVP known-answer vectors for ML-KEM-768, ML-DSA-65 and SLH-DSA-SHA2-128s, from `usnistgov/ACVP-Server` at commit `c719d09ba78c58c8a2083f0967c23fafb2e088bc`. NIST-developed software is not subject to copyright protection in the United States; the NIST notice, the acknowledgement NIST asks for, and the date and nature of the format change are in that directory's `README.md`.

## Evaluated and not linked

| Crate | Version considered | Licence | Decision |
| --- | --- | --- | --- |
| `monero-clsag` | 0.1.0 | MIT | Licence matches the allow-list. Not suitable: it depends on `monero-ed25519` 0.1.0. |
| `monero-bulletproofs` | 0.1.0 | MIT | Licence matches the allow-list. No longer planned: ADR 0010 supersedes the Bulletproofs+ range proofs of ADR 0008. |
| `monero-ed25519` | 0.1.0 | MIT | Requires `crypto-bigint` ^0.5, which is RUSTSEC-2026-0387 (constant-time defects; patched in `crypto-bigint` >= 0.7.6). Also requires `curve25519-dalek` ^4, which on x86_64 is RUSTSEC-2026-0620 (patched in >= 5.1.0). A tree that included these crates failed `cargo deny check advisories`. |
| `monero-oxide` | 0.1.0 | MIT | Umbrella crate over the same 0.1.0 line, including the two crates above. Not linked. The upstream repository publishes a Cypher Stack audit of the Serai `/networks/monero` tree (PDF dated May 2025, published August 2025). SCS has not reviewed that PDF against crates.io 0.1.0, and the advisory failure is enough to keep the crates out. |
| `ml-kem` | 0.3.7 | MIT OR Apache-2.0 | RustCrypto ML-KEM. Not linked: its README says it has never been independently audited, and `libcrux-ml-kem` carries a published formal-verification claim. Either would sit behind the same `scs_crypto::pq::ml_kem` API. |
| `ml-dsa` | 0.1.3 | MIT OR Apache-2.0 | RustCrypto ML-DSA. Not linked, for the same reason as `ml-kem`. |
| `rust-randomx` | 0.7.6 | MIT | Not used. It marks its VM wrapper `Send + Sync` and hashes through `&self`, so two threads could drive one RandomX VM at once, and it does not check allocations for NULL. `randomx-rs` is used instead. |
| `xmr-btc-swap`, eigenwallet | — | GPL-3.0 | Design references only. No code is copied. The licence allow-list rejects GPL-3.0. |

CLSAG and 64-bit Bulletproofs+ are typed placeholders in `scs-crypto`. ADR 0010 supersedes [ADR 0008](docs/adr/0008-two-limb-range-proofs.md)'s range proofs; the uninhabited Bulletproofs+ placeholder remains, and the integer limb split and the carry-aware balance check stay. `scs-crypto` does not implement Bulletproofs+, it does not implement a native 128-bit proof, and it does not fork `monero-oxide`.

The `multisig` feature of `monero-clsag` (FROSTLASS) was not enabled during the evaluation. A separate FROSTLASS audit folder exists upstream and was not taken as a dependency.

## Specifications and test data

These are not Cargo dependencies, so `cargo deny check` does not see them.

| Item | Licence | Use |
| --- | --- | --- |
| aserti3-2d specification, <https://upgradespecs.bitcoincashnode.org/2020-11-15-asert/> | Dual: CC0 1.0 Universal and GNU All-Permissive | `scs-node` implements the difficulty rule from it. No text of the specification is copied. |
| aserti3-2d test vectors, `run01` to `run12`, from <https://gitlab.com/bitcoin-cash-node/bchn-sw/qa-assets> at commit `e1a6a9d4b0cc701b9fdd57204a4d611af419b3d0` | MIT | Copied unmodified into `crates/scs-node/tests/data/aserti3-2d/` and read by one test file. That repository's `LICENSE` file is beside them. `README.md` in the same directory records the source and the SHA-256 of each file. |
