# In-house exchange

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

Decision D3: SCS builds the exchange that converts SCS Coin, GBP, XMR, and BTC. A partner ramp is only the fallback sketched in [conversion.md](conversion.md). Regulatory permission is not decided here. The PM owns that work. This document is the testnet architecture those later milestones would implement. It does not implement them.

The matching engine and the GBP connector are off the SCS consensus path. Block validation never reads the order book.

## 1. Zones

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

Sentinel PayCheck is **proposed** by the Sentinel PM and is not confirmed by Finnian. Boundaries, if the proposal is accepted:

- It sits between the fiat ledger and the bank-payment step.
- It is the gate for supplier payments, for large or first-time GBP withdrawals to new bank details, and for payee or bank-detail changes.
- Alerts and the audit stream go to company monitoring (SecureSeaHorse SIEM).
- It does not move money. A person uploads the signed payment file to the bank.
- The automated sandbox path remains available for routine small withdrawals to accounts that have already been checked. Payments the gate is holding leave only as its file.
- It is not chain surveillance, and it does not replace the exchange's own customer-due-diligence controls. It does not connect to SCS, XMR, or BTC wallets or to the signing zone.

Open points on that proposal: how a ledger row becomes a payment request (API or file), how a rejection reverses a pending debit, and whether the human upload is acceptable for a customer withdrawal target. None of those are settled by drawing the box.

## 2. Order book

|  | Central limit order book, custodial | AMM |
|---|---|---|
| Fit with a chain that has no scripts | Trading is off chain, on the ledger. The chain sees deposits and withdrawals. | An on-chain AMM needs contract state this chain does not have. An off-chain AMM inside a custodian is a pricing curve with worse prices. |
| Privacy | Trades stay off chain. Customer privacy is then an exchange data-protection problem. | An on-chain AMM publishes every trade. |
| Liquidity | Needs makers. Early on that may be SCS itself, which is a conflict the PM has to address. | Passive liquidity, impermanent loss, and thin pools on a new coin. |
| Front-running | There is no public chain mempool of the trades. The risk is an insider who sees the book. Controls and the audit log are the mitigation. | A public mempool can be sandwiched. |
| GBP | A fiat ledger balance. | Needs a tokenised pound, which [ADR 0003](adr/0003-no-hard-peg.md) does not create. |

**The exchange is a central limit order book** with price-time priority. A simple convert screen can sit on top for GBP ↔ SCS. Atomic swaps stay available as the non-custodial path for XMR and BTC ([conversion.md](conversion.md)).

## 3. Matching and the ledger

- One deterministic, single-threaded matching engine per market. Every input passes a sequencer that assigns a monotonic sequence number.
- The append-only event log is the source of truth. Books and balances are projections, rebuilt by replay. Snapshots are an optimisation.
- The ledger is double-entry. Minor units are integers. For SCS those units are the chain's atomic unit ([ADR 0006](adr/0006-fifteen-decimals-u128.md)): `10^-15` coin, stored as `u128`. GBP minor units are that currency's own minor unit on the sandbox ledger. A v3 assumption of 12 decimal SCS units must not be coded into the ledger.
- Every event balances. A continuous check: the sum of customer liabilities for an asset is at most the assets the exchange holds (on chain, on the sandbox bank, or in a swap lock), with an explicit suspense account for items in flight.
- Determinism is what makes a hot standby, a replay test, and a forensic replay the same program.

The numeric fee schedule charged to customers is an exchange policy, not a consensus parameter. Consensus fee quantisation is **pending TECH-INPUT v4** ([#5](https://github.com/FluffyHorizon1/scs-coin/issues/5)).

## 4. Wallets and the swap maker

Wallet services, one per chain, watch SCS testnet, XMR testnet or stagenet, and BTC regtest or signet. They submit unsigned transactions to the signing zone and broadcast what comes back. They do not hold a spend key in the wallet zone.

The atomic-swap maker is a separate process. It quotes SCS against XMR or BTC, holds a dedicated hot inventory, and hedges on the book. Its state machine is durable. Watchers on each chain broadcast cancel, refund, or punish transactions when the protocol says so, from more than one node. Alerts fire before a timelock expires. Refunds follow the protocol, not an operator's discretion. Taker deposits or fees exist to make a free option expensive. Inventory caps are the same policy engine as any other hot wallet.

That service is a later milestone. [conversion.md](conversion.md) is the requirement list. This document only places the box.

## 5. Custody and zero-trust keys

Decision D9. Applies to the genesis treasury, the stabiliser account, and exchange warm and cold wallets. **The threshold (t-of-n) and the key holders are open.** Testnet keys only.

| Tier | Role |
|---|---|
| Hot | Automated withdrawals under strict caps. |
| Warm | Top-ups of hot, policy-gated, more than one approver. |
| Cold | Offline, multi-person ceremony. |

Percentages and caps are SCS policy. No figure is proposed here.

| Principle | What it requires |
|---|---|
| No whole key in one place | SCS and XMR-style ed25519 keys use FROST (RFC 9591) with distributed key generation. BTC uses Taproot FROST or descriptor multisig (`BDK` / `rust-bitcoin`). Library: an audited FROST implementation. Confirm the audit scope before use. No in-house threshold cryptography. |
| A spend is a request | Amount, destination, purpose, ticket id, expiry. The policy engine checks limits, allow-lists, time windows, velocity, and required approvers before any signer is asked. Approval is per request. |
| Signers re-check | Each signer runs the policy check itself and verifies the approvers' signatures before it releases a share. A compromised coordinator cannot push an unapproved transaction. |
| Hardware | Shares live in an HSM or enclave (FIPS 140-3 validated where that is possible). Where an HSM cannot compute ed25519 FROST natively, the share stays wrapped and the signing happens in an enclave. Approver keys are on hardware tokens. |
| Separate signers | Separate hosts, ideally separate operators and sites. No shared credentials. Minimal images. No inbound internet. One signer offline for cold and treasury quorums. |
| Mutual authentication | Service-to-service traffic is mTLS with short-lived certificates from an internal CA. A signer accepts a request only from the coordinator, and only with a policy-engine attestation. Network location is not a credential. |
| Least privilege | No standing admin access to signers. Just-in-time, time-boxed, two-person access, with the session recorded. |
| Audit | Every request, approval, policy decision, share, and broadcast transaction is appended to a hash-chained log, copied to separate storage, and streamed to the SIEM. Alerts on a policy override, a failed mTLS handshake, or an unusual quorum. |
| GBP | Movements of GBP reserves use two Ed25519 approvals from two people. Sentinel PayCheck is the proposed gate ([§1](#1-zones)). |
| Recovery | A written refresh and reshare procedure (confirm the library actually supports it), a lost-share ceremony, and rehearsals on the testnet. |

Chain-specific notes:

- **BTC.** Descriptor or miniscript multisig for warm and cold. Taproot FROST can come later.
- **XMR.** Monero-style multisig is the less mature option (FCMP++ stressnet listed multisig as not functional). Prefer an air-gapped cold signer with a view-only online wallet, and HSM or MPC for hot and warm. That view-only wallet is a Monero wallet. SCS has no view key ([ADR 0010](adr/0010-pq-transaction-model.md)).
- **SCS.** We control the format, so FROST over ed25519 is the plan, from an audited library (ZF FROST is the example named in the design input; its audit scope is not yet reviewed).
- Many HSMs do not implement Monero-style derivation. That gap is filled by MPC or by the offline signer, not by a new derivation invented here.

Withdrawal controls: per-user and global velocity limits, an address allow-list with a cool-down, a second person above a threshold, and a circuit breaker when reconciliation breaks. The threshold amounts are policy, unset here.

An earlier note said proof of reserves would use the private reserve proof in [ADR 0002](adr/0002-fully-private.md), given to auditors. That note is superseded history. Publishing exchange addresses would mark the exchange's flows on a chain whose whole point is that flows are not marked. [ADR 0010](adr/0010-pq-transaction-model.md) decides there is no selective disclosure. How an exchange would show reserves is undecided.

Flow on the testnet: a requester submits a spend request; the policy engine evaluates it; the required approvers sign with hardware tokens; the coordinator collects `t` shares over mTLS; each signer re-checks policy and approvals; the signature is aggregated; the transaction is broadcast; the log and the SIEM have the whole trail.

## 6. GBP rails

Sandbox or local mock only.

- A bank or EMI API offering Faster Payments, named accounts or payment references, Confirmation of Payee, and webhooks for inbound credit.
- Inbound: webhook, then an idempotent credit, pending, then cleared after the checks.
- Outbound: withdrawal request, risk and limits, payment instruction, status webhooks, ledger finality. The proposed Sentinel gate covers the cases in §1.
- Reconciliation: a three-way match of the bank statement, the ledger, and the client-money record, daily and intra-day. A break stops withdrawals.

Client-money safeguarding, customer due diligence, and transaction monitoring constrain this design. Those are PM items. This document does not claim they are satisfied.

## 7. Boundaries

- Zones: edge, core, wallet, signing, fiat, admin. Default deny between them. The signing zone has no inbound internet and accepts only a structured signing request.
- The policy engine re-validates every request on its own, ignoring the caller's claim that the request was already checked.
- Admin: SSO and a hardware key, just-in-time privilege, session recording, no standing production access.
- The audit log is append-only and hash-chained, shipped off the exchange host. It covers admin actions, key operations, and ledger adjustments.
- Proprietary trading and market making are functionally separate from client execution. SCS listing and stabilising its own coin on its own venue is a conflict the PM must address (the design input points at FCA PS26/11). The local copy of that paper is not in this repo. Not legal advice.

## 8. Build order, when implementation starts

These are scope steps from the design input, not a commitment to build them in this PR.

| Step | Scope |
|---|---|
| E0 | Threat model (this repo, [threat-model.md](threat-model.md)), plus a data model and ledger invariants. |
| E1 | Ledger, sequencer, and matching engine, with replay tests and property tests. |
| E2 | Wallet services against BTC regtest/signet, XMR testnet/stagenet, and the SCS private testnet. Watch-only wallets. Signing zone with a software HSM stand-in. |
| E3 | GBP connector against a provider sandbox or a local mock, and the reconciliation jobs. |
| E4 | Swap maker on BTC regtest, XMR stagenet, and SCS testnet. |
| E5 | Internal red team, failure tests (node loss, reorgs, stuck swaps), and an external review before any further phase. |

## 9. Out of scope

Live funds, a real bank, production custody, and any rule in the SCS node that reads exchange state.
