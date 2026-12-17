# Attribution

SCS Coin is a from-scratch Rust design. It follows published designs. Linked crates are dependencies, not copied source.

Two notice files at the repository root already cover the code, and this document does not replace them or add a second licence allow-list:

- [`LICENSE`](../LICENSE) and [`NOTICE`](../NOTICE): SCS Coin is BSD-3-Clause, Copyright (c) 2026, Secured Cyber Solutions Ltd. `NOTICE` lists the copyright lines for the crates the workspace actually links (curve25519-dalek, ed25519-dalek, subtle, RustCrypto, rand_core, getrandom).
- [`THIRD_PARTY_LICENSES.md`](../THIRD_PARTY_LICENSES.md): versions, the `cargo deny` allow-list, and the evaluation that kept some crates out. `cargo deny check` is the enforcement. Policy for that allow-list lives in `deny.toml`, from the workspace work, not in `docs/`.

## What this file adds

The transaction documents reuse the **structure** of a published Monero transaction: a prefix separate from prunable proofs, key images, Pedersen commitments, stealth outputs, an `extra` field, CLSAG spend authorisation, and Bulletproofs+ range proofs. That structure is used under the Monero Project's BSD-3-Clause licence. The byte codec in [the transaction-format spec](specs/tx-format.md) is SCS's own fixed-width layout, not Monero's portable-storage codec.

No Monero, CryptoNote, or Boolberry source file is in this repository. `NOTICE` records the same fact for the code. The name "Monero" and the names of its contributors are used only to identify those published designs. They are not used to endorse or promote SCS Coin.

## BSD-3-Clause licence notice

The following notice applies to the transaction structure adapted from the Monero Project (Copyright (c) 2014-2024, The Monero Project), including parts originally copyright (c) 2012-2013 The CryptoNote developers. Source: <https://github.com/monero-project/monero/blob/master/LICENSE>.

```
Copyright (c) 2014-2024, The Monero Project

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
this list of conditions and the following disclaimer in the documentation
and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
may be used to endorse or promote products derived from this software without
specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

Parts of the project are originally copyright (c) 2012-2013 The Cryptonote
developers
```

Boolberry components in the Monero tree are MIT (Copyright (c) 2014 The Boolberry developers). None of that source is copied here. A dependency that later shipped it would be recorded in `THIRD_PARTY_LICENSES.md` and `NOTICE`, which already exist.

## Designs and crates

| Design or crate | How SCS uses it | Where the notice lives |
|---|---|---|
| CLSAG, RingCT, view keys, tail-emission rationale | Protocol shape cited in the 29 Nov docs. View keys are history, not the current design (superseded by [ADR 0010](adr/0010-pq-transaction-model.md)). The numeric tail rate is SCS's own decision ([ADR 0005](adr/0005-tail-emission.md)), not another chain's rate. | Monero code is BSD-3-Clause, quoted above. Cite the papers. Do not paste them. |
| Carrot addressing | Published addressing design (key tiers, view tags, Janus protection). Not linked in the workspace. | <https://github.com/jeffro256/carrot>. Follow that repository's licence if code is linked later. |
| Bulletproofs+ | Named in the 29 Nov transaction notes. [ADR 0008](adr/0008-two-limb-range-proofs.md) planned a two-limb proof. [ADR 0010](adr/0010-pq-transaction-model.md) retired that plan. Not implemented. The placeholder module has been removed. | Paper: Chung, Han, Kim, Seo, ePrint 2020/735. <https://eprint.iacr.org/2020/735> |
| FCMP++ | Later membership proofs, behind a versioned interface. Not a dependency. | <https://github.com/kayabaNerve/fcmp-plus-plus-paper>. Do not depend on it until Monero has activated it and published integration audits. |
| `curve25519-dalek`, `ed25519-dalek`, `subtle`, RustCrypto, `rand_core`, `getrandom` | Linked from `scs-crypto`. Not vendored. | Copyright lines in `NOTICE`. Versions in `THIRD_PARTY_LICENSES.md`. |
| `monero-oxide`, `monero-clsag`, `monero-bulletproofs`, `monero-ed25519` | Evaluated and **not linked**. The design-input diagrams still say "CLSAG (from monero-oxide)". That label is the sketch, not the Cargo graph. | `THIRD_PARTY_LICENSES.md`: advisory failures (RUSTSEC-2026-0387, RUSTSEC-2026-0620) and 64-bit Bulletproofs+ that cannot cover a 15-decimal `u128`. The CLSAG and Bulletproofs+ placeholders have been removed. ADR 0010 supersedes the Bulletproofs+ plan. |
| RandomX | The proof-of-work hash. Linked into `scs-miner` through `randomx-rs` 1.6.0, unmodified, and not copied into this repository. | BSD-3-Clause (tevador/RandomX, The Monero Project; bindings by The Tari Project). The copyright lines are in `NOTICE`. |
| ASERT (`aserti3-2d`) | The difficulty rule. `scs-node` implements it from the published Bitcoin Cash specification. The specification's 12 test-vector files are copied unmodified as test data. | Specification: CC0 1.0 Universal and GNU All-Permissive, dual. Vectors: MIT, with the licence text beside them in `crates/scs-node/tests/data/aserti3-2d/`. `NOTICE` and `THIRD_PARTY_LICENSES.md` carry the lines. |
| Bitcoin–Monero atomic swap papers, DLEQ (MRL-0010), FROST (RFC 9591) | Design requirements only. | `eigenwallet/core` and `xmr-btc-swap` are GPL-3.0. `deny.toml` rejects GPL. No code is copied. |

## Where the borrowed structure appears

[docs/specs/tx-format.md](specs/tx-format.md) is the document that reuses Monero's transaction structure. [docs/architecture.md](architecture.md) describes the same designs at system level. Both point here. The threat model, exchange, conversion, and stabiliser documents are SCS design input. They cite Monero research where a mitigation comes from that work, and they do not reuse Monero source.
