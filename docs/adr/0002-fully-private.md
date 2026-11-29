# ADR 0002: Fully private, with no view-key hybrid

- Status: Accepted
- Date: 2026-11-29
- Decision: D4 in [TECH-INPUT.md](../TECH-INPUT.md)

## Context

A chain with stealth addresses and confidential amounts hides sender, receiver, and amount from the public ledger. Operators and users still need a way to prove a payment, to show a balance to an auditor, or to let the exchange credit a deposit. One design sometimes proposed for that is a hybrid: a transparent mode, or a protocol-level view key that a third party holds for every wallet.

SCS Coin's recorded decision is to match Monero's published privacy model. Disclosure exists. It is initiated by the holder of the key, for a scope they choose.

## Decision

Every ordinary transfer is private: unlinkable, untraceable within the membership proof, and amount-confidential.

There is no transparent account mode in the protocol, and no escrow or master view key baked into consensus. The disclosure tools are the ones the holder can already produce:

| Tool | What the holder reveals |
|---|---|
| Incoming view key | Incoming outputs and amounts for that account. Spends stay hidden. |
| Full view key (Carrot tier) | Incoming and outgoing activity for that account. |
| Transaction proof | That one transaction paid a stated amount to a stated address. |
| Inbound proof | That an address received a stated amount in a stated transaction. |
| Spend / reserve proof | That a wallet can spend at least a stated total. |

The exchange may give auditors view keys or reserve proofs for **its own** wallets. That is operator disclosure of SCS-held keys, the same class of action as any other user revealing their own view key. It is not a backdoor into customer wallets.

Coinbase amounts and the genesis pre-mine are public so supply can be checked. That is a property of issuance, defined in [ADR 0004](0004-emission-target-and-premine.md) and the transaction spec. It is not a hybrid transfer mode.

FCMP++ stressnet notes, as recorded in the design input, list transaction proofs as not yet functional. Proof formats for a later membership version have to be re-specified when that version is actually adopted. Version 1 of the format still requires the proof types above for CLSAG-era transactions.

## Consequences

- Wallet work includes view-only scanning and cold signing from the start, because the exchange custody design depends on them.
- Compliance evidence is exported by the user or by the exchange about itself. The protocol does not grow a selective-transparency flag.
- A small anonymity set on a new test chain is a residual privacy risk. It is recorded in the [threat model](../threat-model.md). The mitigation path is uniform transaction shape now and full-chain membership later, after published audits. It is not a transparent fallback.
