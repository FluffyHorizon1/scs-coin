# SCS Coin architecture

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

This document is the system picture for M1. Decisions are the ADRs. The transaction byte layout is [specs/tx-format.md](specs/tx-format.md). Adversaries are the [threat model](threat-model.md). The source write-up, including proposed numeric schedules, is [TECH-INPUT.md](TECH-INPUT.md) v4.

Emission-schedule arithmetic and consensus parameters (block interval, halving length, subsidy formula, tail rate, difficulty parameters, coinbase maturity) are **pending TECH-INPUT v4** ([#4](https://github.com/FluffyHorizon1/scs-coin/issues/4), [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)). This document does not restate the superseded v3 figures (12 decimal places, `u64` amounts, a hard 18,000,000 cap, no tail). Proposed figures stay in TECH-INPUT §2A until those issues adopt them.

Diagrams below are the ones from TECH-INPUT v4. Sentinel PayCheck is marked **proposed** in both.

## 1. Decisions this picture rests on

|  | Decision | Record |
|---|---|---|
| D1 | From-scratch Rust node and wallet; audited crates for primitives | [ADR 0001](adr/0001-from-scratch-rust.md) |
| D2 | Conversion between SCS Coin, GBP, XMR, and BTC | [Conversion](conversion.md) |
| D3 | SCS runs its own exchange; a partner ramp is only a fallback sketch | [Exchange](exchange.md) |
| D4 | Fully private; disclosure is user- or operator-initiated | [ADR 0002](adr/0002-fully-private.md) |
| D5 | No hard peg; soft stabiliser outside consensus | [ADR 0003](adr/0003-no-hard-peg.md), [Stabiliser](treasury-stabiliser.md) |
| D6 | 18,000,000 emission-curve target; 1,600,000 genesis pre-mine | [ADR 0004](adr/0004-emission-target-and-premine.md) |
| D7 | Perpetual tail; supply may pass 18,000,000 | [ADR 0005](adr/0005-tail-emission.md) |
| D8 | 15 decimal places; amounts are `u128` | [ADR 0006](adr/0006-fifteen-decimals-u128.md) |
| D9 | Treasury and custody keys follow a zero-trust design | [Exchange § Custody](exchange.md#5-custody-and-zero-trust-keys) |

Threshold, key holders, tail rate, range-proof construction, public-phase mining, and Sentinel PayCheck's placement are open. See [the ADR index](adr/README.md).

## 2. Node, cryptography, and wallet

```mermaid
flowchart LR
  subgraph Node["scs-node (Rust)"]
    P2P["P2P layer<br/>Dandelion++ relay, Tor/I2P transport,<br/>peer scoring / spy-node hygiene"]
    MP["Mempool<br/>(fee policy, tx-relay v2-style)"]
    CONS["Consensus<br/>PoW (RandomX via FFI) or PoA on private testnet;<br/>block & tx validation"]
    STATE["Chain state<br/>outputs set, key images, tree (FCMP later)"]
    DB[("Storage<br/>LMDB/redb")]
    RPC["RPC (local only on testnet)<br/>daemon + wallet APIs"]
  end
  subgraph Crypto["scs-crypto (thin wrappers, no new primitives)"]
    C1["curve25519-dalek / Ed25519"]
    C2["CLSAG (from monero-oxide) → FCMP++ later"]
    C3["Bulletproofs+ range proofs"]
    C4["Carrot-style addressing, view tags"]
    C5["Adaptor sigs, DLEQ ed25519/secp256k1,<br/>2-of-2 aggregation (FROST/MuSig2-style)"]
  end
  subgraph Wallet["scs-wallet"]
    W1["Key hierarchy: spend / view / (Carrot) tiers"]
    W2["Scanner, view-only & cold-signing"]
    W3["Tx proofs / selective disclosure"]
    W4["Swap module"]
  end
  P2P --> MP --> CONS --> STATE --> DB
  CONS --> Crypto
  Wallet --> RPC
  Wallet --> Crypto
  subgraph Company["SCS company systems (context, proposed)"]
    EX["In-house exchange (§7)"]
    SENT["Sentinel PayCheck (proposed)<br/>GBP payment gate: dual-control approvals,<br/>bank-detail change call-backs.<br/>No chain access, no XMR/BTC"]
    SIEM["SecureSeaHorse SIEM"]
  end
  EX -->|"wallet RPC: deposits / withdrawals"| RPC
  EX -->|outbound GBP payment requests| SENT
  SENT -.->|"alerts + audit stream"| SIEM
```

Sentinel PayCheck is SCS's own product. In this picture it sits on the exchange's GBP back office. It has no connection to the SCS chain and no connection to XMR or BTC. That placement is **proposed** by the Sentinel PM. Finnian has not confirmed it. The product must not be treated as part of consensus, and the node must not call it.

| Component | Design choice | Where the numbers live |
|---|---|---|
| Consensus / PoW | RandomX-family CPU proof of work when a public phase exists. The private testnet may use a proof-of-authority or trivial-difficulty proof of work so the format can be tested. | Algorithm family is this document. Difficulty function, timestamp rules, and any public-phase merge-mining choice are **pending TECH-INPUT v4** ([#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)). RandomX itself is BSD-3-Clause (<https://github.com/tevador/RandomX>). |
| P2P | Rust networking with Dandelion++ stem/fluff relay, Tor and I2P as first-class transports, peer diversity, and ban lists. | Dandelion++: <https://arxiv.org/abs/1805.11060>. Enforcement is a later multi-node milestone, not M1 code in this PR. |
| Transactions | Versioned. Inputs carry a membership proof and a key image. Outputs carry a one-time stealth key, a Pedersen commitment, a view tag, and an encrypted amount. An aggregated Bulletproofs+ range proof sits in the witness. Signatures stay out of the transaction id. | [Transaction spec](specs/tx-format.md). RingCT and Bulletproofs+ as published designs: see [ATTRIBUTION.md](ATTRIBUTION.md). Bulletproofs+: <https://eprint.iacr.org/2020/735>. |
| Membership | Version 1 is CLSAG over a fixed ring, behind a proof-system field. A later version is FCMP++ over the whole output set (Helios/Selene cycle), switched by hard fork. | FCMP++ paper: <https://github.com/kayabaNerve/fcmp-plus-plus-paper>. Do not ship a dependency on FCMP++ until Monero has activated it and the integration audits are published. |
| Addresses | Carrot-style: spend and view tiers, view tags, Janus-attack protection. Forward-secrecy claims in the Carrot write-up are to be checked in our own review before we rely on them. | <https://github.com/jeffro256/carrot> |
| View keys | Full view, incoming-only view, and per-transaction keys for payment proofs. | [ADR 0002](adr/0002-fully-private.md). Moneropedia view-key article: <https://www.getmonero.org/resources/moneropedia/viewkey.html> |
| Wallet | Rust library and CLI, deterministic seed, view-only wallet, offline cold signing. | Needed by exchange custody. The `monero-wallet` crate is a reference, not code we copy. |
| RPC | JSON-RPC and a typed Rust client. On the testnet, bind to localhost or a private network only. | No public endpoint in this phase. |

Storage is local to a node (LMDB or redb). Chain state is the set of outputs, the set of spent key images, and, once FCMP++ exists, the membership tree. The host filesystem is not a durability story for the exchange ledger; that ledger is specified separately and lives in the exchange's own store.

## 3. Exchange context

The exchange is off the consensus path. Deposits and withdrawals cross the wallet RPC. Matching, GBP, and custody policy do not enter block validation. The diagram is repeated and specified in [exchange.md](exchange.md). It is included here so the architecture page carries both pictures from the design input.

```mermaid
flowchart TB
  subgraph Edge["Edge zone"]
    UI["Web/API gateway<br/>auth, rate limits, WAF"]
  end
  subgraph Core["Core zone"]
    OMS["Order mgmt + risk checks"]
    SEQ["Sequencer<br/>(total order, sequence numbers)"]
    ME["Matching engine<br/>(single-threaded per market, deterministic)"]
    LED[("Event log + double-entry ledger")]
    REC["Reconciliation<br/>(chain ↔ ledger ↔ bank)"]
  end
  subgraph Wallets["Wallet zone"]
    WS["Wallet services per chain<br/>SCS / XMR / BTC (watch-only)"]
    SWAP["Atomic swap maker service"]
  end
  subgraph Sign["Signing zone (isolated)"]
    POL["Policy engine<br/>limits, allow-lists, approvals"]
    HSM["HSM / MPC signers"]
  end
  subgraph Fiat["Fiat zone"]
    BANK["Bank/EMI connector (sandbox)<br/>Faster Payments, named accounts"]
    SENT["Sentinel PayCheck (proposed)<br/>payee & bank-detail checks, call-back,<br/>2 Ed25519 approvals → signed payment CSV"]
  end
  subgraph Mon["Company monitoring"]
    SIEM["SecureSeaHorse SIEM"]
  end
  UI --> OMS --> SEQ --> ME --> LED
  LED --> REC
  WS --> LED
  BANK -->|inbound credits| LED
  LED -->|"outbound GBP: supplier payments,<br/>large / first-time withdrawals to new bank details"| SENT
  SENT -->|"dual-approved signed payment file<br/>(human uploads to bank)"| BANK
  SENT -.->|"alerts + tamper-evident audit stream"| SIEM
  WS -->|"unsigned tx + metadata"| POL --> HSM -->|signed tx| WS
  SWAP --> WS
```

Sentinel PayCheck in this second diagram is the same **proposed** gate. It never moves money itself: a person uploads a signed file to a bank portal. It does not see SCS, XMR, or BTC keys. Routine small withdrawals to an already-checked account can stay on the automated sandbox path. Anything the proposed gate holds is released only as that file. Open points (how the ledger hands it a payment, how a rejection unwinds a pending debit, and whether a human upload meets a withdrawal time target) are in the exchange document and are not decided here.

## 4. What we are borrowing, and how far it has got

Status below is the design input's reading as of 29 November 2026, not a fresh check performed for this PR.

- **FCMP++ and Carrot.** A beta stressnet (v0.19.0.0-beta.3, then v3.1 on 26 October 2026) has run. v3.1 fixed a detectable inflation bug that was exposed for about a day after the stressnet fork. Hardware wallets, multisig, and transaction proofs were listed as not yet functional in that build. An integration audit phase 2 was reported, second-hand, as started. There is **no mainnet height and no mainnet date**. Sources named in the design input: the stressnet release, the Monero research meeting notes, and a secondary summary. Treat the secondary summary as secondary.
- **Seraphis.** The earlier research line. The migration repository now hosts the FCMP++/Carrot work. Treat Seraphis itself as superseded unless research-meeting notes say otherwise. That check is still open.
- **Implication.** Prototype with CLSAG. Keep the proof-system field so FCMP++ is a hard-fork switch. Do not ship a build whose consensus depends on FCMP++ before Monero has activated it and the audits are public.

No new primitive is introduced to "bridge the gap". Missing pieces (a range proof that covers `u128`, adaptor signatures on a spend proof) are open questions in the transaction spec and the conversion document.

## 5. Supply, without putting a peg in the node

Issued supply is public because the genesis pre-mine is public, every later coinbase is public, and every burn that should reduce supply is a provably unspendable output with a public amount. Ordinary transfers prove `sum(inputs) = sum(outputs) + fee` with Pedersen commitments and carry a range proof so an output cannot be negative. Key images make a second spend of the same output fail.

The numeric schedule those coinbases must match is **pending TECH-INPUT v4** ([#4](https://github.com/FluffyHorizon1/scs-coin/issues/4)). The invariant #4 has to implement is "this block's coinbase equals `reward(height)`", with `reward` including the tail from [ADR 0005](adr/0005-tail-emission.md), not "issued supply is at most 18,000,000".

What the chain cannot show is how many coins are lost. That is inherent to hidden amounts and is one reason the tail exists.

Defence in depth, recorded here so M2 does not skip it: a second verifier or differential tests against the audited crate, fuzzing of proof verification, and a supply monitor that recomputes the schedule. Haven 2024 is the reminder that a single flawed range check can mint coins the privacy rules then hide.

## 6. Selective disclosure

Disclosure is scoped to a key the holder already has, or to a proof they generate for one transaction. There is no protocol-wide master key ([ADR 0002](adr/0002-fully-private.md)).

| Mechanism | What it reveals | Who it is for |
|---|---|---|
| Incoming view key | Incoming outputs and amounts. Not spends. | An auditor, or the exchange watching its own deposit wallets. |
| Full view key (Carrot tier) | Incoming and outgoing activity for that account. | Treasury and exchange hot/cold wallets, for internal audit. |
| Transaction proof | That a given transaction paid a stated amount to a stated address. | A sender showing that a payment happened. |
| Inbound proof | That an address received a stated amount in a given transaction. | The recipient. |
| Spend / reserve proof | That the wallet controls outputs totalling at least a stated amount. | The exchange proving reserves to an auditor, in private. |
| Exchange records | Off-chain identity checks and a deposit subaddress per customer. | The exchange's own books. Not a chain feature. |

## 7. Workspace shape

M1's code workspace is [issue #1](https://github.com/FluffyHorizon1/scs-coin/issues/1): `scs-node`, `scs-crypto`, and `scs-wallet`, with formatting, lint, tests, and `cargo-deny`. This docs PR does not add that workspace, so it does not collide with a branch that does. Licence handling for crates is that issue's third-party file. The notice for protocol structure reused in prose is [ATTRIBUTION.md](ATTRIBUTION.md).

## 8. Out of scope

Mainnet, token issuance, a public release, public nodes, real funds, real banking, a new cryptographic primitive, and FCMP++ before Monero has activated it with published audits.
