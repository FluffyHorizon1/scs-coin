# Conversion: SCS Coin, GBP, XMR, and BTC

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

This document is the conversion design from TECH-INPUT v4 §6. It states what the SCS chain must be able to do so a swap can be written later. It does not specify a swap state machine, and it does not move money. The in-house exchange, which is the default GBP path, is [exchange.md](exchange.md). Transaction bytes are [specs/tx-format.md](specs/tx-format.md).

**5 Dec 2026.** Any SCS view key, view-only key, or shareable output view key below is history. [ADR 0010](adr/0010-pq-transaction-model.md) decides there are no view keys and no per-note or selective disclosure. A sentence that describes Monero's own view key is a description of that other chain. The SCS ↔ BTC swap relies on a shareable lock view key in the published design. ADR 0010 decides there is no view key. How that swap can work without one is open. This document does not add a view key. Exchange proof of reserves is undecided. The earlier private reserve proof is superseded history, not a current method.

## 1. Two paths

| Path | What it is | Status in this phase |
|---|---|---|
| Atomic swap | Non-custodial exchange of SCS against XMR or BTC, using adaptor signatures. | Design requirements only. No protocol implementation in M1. |
| In-house exchange | Custodial conversion, including GBP, on a central limit order book. | Architecture only, testnet and sandbox. See the exchange document. |

A licensed partner ramp remains a fallback sketch: the partner would hold SCS deposit subaddresses, receive view-only keys or transaction proofs for **those** addresses, and credit accounts off chain (superseded by ADR 0010). It is not the chosen path (decision D3).

## 2. Atomic swaps for XMR and BTC

The reference protocols are Gugger, "Bitcoin–Monero Cross-chain Atomic Swap" (<https://eprint.iacr.org/2020/1126>), and Hoenisch and Soriano del Pino, "Atomic Swaps between Bitcoin and Monero" (<https://arxiv.org/abs/2101.12332>). A cross-group DLEQ, proving the same scalar against an ed25519 generator and a secp256k1 generator, is Monero Research Lab MRL-0010 (<https://www.getmonero.org/resources/research-lab/pubs/MRL-0010.pdf>).

Implementations exist (`xmr-btc-swap`, now archived, and `eigenwallet/core`). Both are **GPL-3.0**. Reading them to understand the papers is fine. Copying their code into an SCS crate would put GPL obligations on that crate if it were ever distributed. SCS implements from the papers, and from permissively licensed primitives, or it does not implement yet. This PR does not add swap code.

### How the published BTC ↔ XMR swap splits the work

Bitcoin holds the scripts: a 2-of-2 lock, and cancel, refund, and punish paths with timelocks, using adaptor signatures. Monero is scriptless. The XMR output pays a one-time address whose spend key is the sum of two secret shares. Both parties learn the **private view key of that output** so both can see the lock. Completing the Bitcoin redeem reveals, through the adaptor, the share the other side needs to take the XMR. A Bitcoin refund reveals the share needed to take the XMR back.

SCS is in Monero's seat when the other chain is Bitcoin. SCS is in Bitcoin's seat when the other chain is Monero, because Monero remains scriptless. That second case is why the SCS format reserves a narrow swap output.

### What the SCS format reserves

| Requirement | Why it exists | Where it is specified |
|---|---|---|
| Joint-key outputs (2-of-2) | Lock coins to `s_a + s_b` with no custodian. | Ed25519 point addition. A FROST or MuSig2-style protocol is later, and only from an audited implementation. |
| A shareable lock view key | The published BTC ↔ XMR design uses one so both parties can see the lock. [ADR 0010](adr/0010-pq-transaction-model.md) decides there is no view key. How the SCS ↔ BTC swap can work without one is open. This row does not add a view key. | Not specified. |
| Cross-curve DLEQ | Show that an ed25519 point and a secp256k1 point hide the same scalar. | Reuse a reviewed implementation. Never write a DLEQ in-house. |
| Adaptor signatures on an SCS spend | Needed when SCS is the scripted side (SCS ↔ XMR). | Open research: adaptor signatures over CLSAG or FCMP++ are not a settled construction. The reserved path is a dedicated swap output spent with a plain Schnorr/EdDSA signature by the aggregate key, where adaptor signatures are understood. |
| A timelocked refund path | The scripted side must be able to cancel after a timeout. | Reserved output type in the transaction spec: spendable by the aggregate key, or by the refund key after a height. These outputs are distinguishable. That cost is accepted because the type is opt-in. The feature stays minimal. Monero's experience with arbitrary unlock times is that they fingerprint; we do not add a general unlock time on ordinary outputs. |
| A transaction id that signatures cannot change | A refund signed in advance names the lock transaction's id. | Signature and proof bytes are outside `txid`. See the transaction spec. This is a requirement, not an option. |
| Fees that a pre-signed refund can still pay | The fee is fixed when the refund is signed. | Fee policy has to include a stable floor. The floor's numeric value is **pending TECH-INPUT v4** ([#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)). Child-pays-for-parent or anchor outputs are a later design on the scripted side. On Bitcoin, use existing descriptor tooling. Do not invent a fee number here. |

### Which chain holds the scripts

| Pair | Scripted side | What SCS needs |
|---|---|---|
| SCS ↔ BTC | Bitcoin (Taproot or segwit), same split as BTC ↔ XMR, with SCS in Monero's role. | Joint keys and a DLEQ. The published design also uses a shareable lock view key. [ADR 0010](adr/0010-pq-transaction-model.md) decides there is no view key. How this swap can work without one is open. This row does not add a view key. Lowest-risk first swap. |
| SCS ↔ XMR | SCS, because XMR is scriptless. | The reserved swap output, timelocks, adaptor signatures, and non-malleable ids. This is the reason those fields exist. |
| Via the exchange | Neither chain. | Custodial conversion. The simple default for this phase. |

Whether the first implementation is SCS ↔ BTC only, or also SCS ↔ XMR, is an open product decision. The format reserves the SCS-scripted shape either way, and version 1 consensus rejects it until a later fork turns it on. Specifying the shape is in scope. Executing a swap is not.

## 3. GBP

GBP does not appear on the SCS chain. There is no tokenised pound and no oracle price ([ADR 0003](adr/0003-no-hard-peg.md)).

The chosen rail is the in-house exchange: a customer holds a GBP balance on the exchange ledger and an SCS balance on the same ledger, and the matching engine trades one for the other. Chain transactions happen only when SCS, XMR, or BTC actually move into or out of custody. The exchange document specifies the ledger, the signing zone, and the sandbox bank connector.

The stabiliser, if it is running, is one more participant on that book. It is specified separately and it is not a redemption desk.

## 4. Out of scope

- A swap state machine, watchtowers, or punish transactions.
- Any mainnet, public mempool, or real BTC/XMR.
- Copying GPL swap code.
- A partner-exchange integration beyond the one-paragraph fallback above.
