# Attribution

SCS Coin is a from-scratch Rust design. It reuses **published designs** and, later, audited libraries. It does not copy Monero source into this repository.

Where a document in `docs/` follows the structure of a Monero transaction (a prefix separate from prunable proofs, key images, Pedersen commitments, stealth outputs, an `extra` field, CLSAG spend authorisation, Bulletproofs+ range proofs), that structure is used under the Monero Project's BSD-3-Clause licence. The byte codec in [the transaction-format spec](specs/tx-format.md) is SCS's own fixed-width layout, not Monero's portable-storage codec. No Monero, CryptoNote, or Boolberry source file is copied here.

The name "Monero" and the names of its contributors are used only to identify those published designs. They are not used to endorse or promote SCS Coin.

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

Boolberry components in the Monero tree are MIT (Copyright (c) 2014 The Boolberry developers). This docs pack does not copy those components. When a later crate does, the notice belongs in the third-party licence file owned by [issue #1](https://github.com/FluffyHorizon1/scs-coin/issues/1), not in a second policy invented here.

## Other published designs we follow, without copying their code

| Design | How SCS uses it | Licence note |
|---|---|---|
| CLSAG, RingCT, view keys, tail-emission rationale | Protocol shape. Papers and Moneropedia are the references. | Monero code is BSD-3-Clause, as above. Cite the papers; do not paste them. |
| Carrot addressing | Adopt the published addressing design (key tiers, view tags, Janus protection). Pin a reviewed implementation in the crypto-wrapper work. | Follow the Carrot repository's licence when code is linked. <https://github.com/jeffro256/carrot> |
| Bulletproofs+ | Aggregated range proofs. | Paper: Chung, Han, Kim, Seo, ePrint 2020/735. <https://eprint.iacr.org/2020/735> |
| FCMP++ | Later membership proofs, behind a versioned interface. | Paper repository: <https://github.com/kayabaNerve/fcmp-plus-plus-paper>. Do not depend on it until Monero has activated it and published integration audits. |
| curve25519-dalek, monero-oxide, RandomX | Intended library dependencies, not vendored here. | dalek and RandomX are BSD-3-Clause; monero-oxide is MIT. Retain notices when those crates are wrapped ([issue #1](https://github.com/FluffyHorizon1/scs-coin/issues/1), [issue #2](https://github.com/FluffyHorizon1/scs-coin/issues/2)). |
| Bitcoin–Monero atomic swap papers, DLEQ (MRL-0010), FROST (RFC 9591) | Design requirements for later swap and threshold work. | `eigenwallet/core` and `xmr-btc-swap` are GPL-3.0. Read the papers. Do not copy that code. |

## What "borrowed structure" means in this pack

[docs/specs/tx-format.md](specs/tx-format.md) is the document that reuses Monero's transaction structure. [docs/architecture.md](architecture.md) describes the same designs at system level. Both point here. The threat model, exchange, conversion, and stabiliser documents are SCS design input; they cite Monero research where a mitigation comes from that work, and they do not reuse Monero source structure.
