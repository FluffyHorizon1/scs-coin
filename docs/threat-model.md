# Threat model

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

Version 1, built from TECH-INPUT v4 §5. Every adversary has an owner role, a mitigation, and a residual risk. Mitigations that land after M1 point at that later work. This document does not specify the exchange build.

**Review:** The SCS Coin Tech Lead reviewed this document on [pull request #10](https://github.com/FluffyHorizon1/scs-coin/pull/10#pullrequestreview-6105081593) on 29 November 2026 and signed it off as v1. The five updates from that review are in this revision.

The tail rate is decided in [ADR 0005](adr/0005-tail-emission.md) (0.3 coins per block). It is not pending. Fee steps and confirmation depth cited by a mitigation remain open for [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5). This model does not restate superseded v3 figures.

Holder-initiated view keys and a treasury view key are not the current design. [ADR 0010](adr/0010-pq-transaction-model.md) superseded those parts of [ADR 0002](adr/0002-fully-private.md) and [ADR 0004](adr/0004-emission-target-and-premine.md) on 5 Dec 2026. This file does not specify a view key. Coinbase and genesis values are visible on entry. Later treasury movements are private, and off-chain attestation of them is open for Finnian.

## 1. Assets

| Asset | Why it is in the model |
|---|---|
| User funds and spend keys | Theft and loss. |
| Transaction-graph privacy: sender, receiver, amount, and (if a later asset existed) asset type | The chain's purpose. Version 1 has a single asset ([ADR 0003](adr/0003-no-hard-peg.md)). |
| Supply integrity | A hidden-amount chain can hide a mint if a proof check is wrong. |
| Exchange custody wallets and the GBP ledger | Custodial conversion. Testnet balances only, in this phase. |
| Swap counterparty funds | Locked inventory if a swap is later built. |
| Build and release pipeline | A malicious dependency spends the keys the binary holds. |
| Genesis treasury key | The 1,600,000 pre-mine. This is a threshold spend key under the zero-trust design, not an issuer mint key. |

An issuer mint key is an asset **only if** a later decision adds a second asset. Version 1 is a floating coin and has no mint key. Do not create one "for later".

## 2. Privacy goals

These are the properties an honest node and wallet are built to provide. They are the published goals of a Monero-style confidential transaction, credited in [ATTRIBUTION.md](ATTRIBUTION.md). They are not a claim that a fresh chain with few users already achieves them against a global adversary.

| Goal | Meaning on SCS Coin |
|---|---|
| Unlinkability | A third party should not be able to show that a given input paid a given output. |
| Untraceability | A third party should not be able to show which ring member (and, later, which output in the whole set) was spent. |
| Amount confidentiality | A third party sees a commitment, not the amount. Coinbase and explicit burns are public on purpose, so supply stays auditable. |
| Asset-type confidentiality | Reserved. Version 1 has one asset, so the goal is vacuous until a second asset exists. |
| Network-level origin hiding | The peer that first announces a transaction should not be reliably the IP address of its author. |
| Verifiable supply | Anyone can recompute issued supply from public coinbases and public burns without opening ordinary amounts. |

## 3. Attack classes

The adversary table in §4 is the normative list. The classes below are only a map.

| Class | Adversaries |
|---|---|
| Ledger heuristics | Chain analysts |
| Network observation and topology | Network observers, spy nodes |
| Consensus faults | Malicious miners, inflation-bug authors |
| Economic feeds | Oracle manipulators (no oracle in consensus) |
| Cross-chain locks | Swap counterparties |
| Custodial systems | Exchange insiders |
| Build pipeline | Supply-chain attackers |
| Long-horizon cryptography | A future discrete-log breaker |

## 4. Adversaries

### 4.1 Chain analysts

- **Capability.** Decoy and ring heuristics, output-age analysis, fee and wallet fingerprinting, and Eve-Alice-Eve flows where one party sits at both ends. Published starting points include Möser et al. 2018 (<https://arxiv.org/abs/1704.04299>) and the Kumar et al. 2017 analysis cited in the design input.
- **Owner.** Wallet and cryptography. Uniform transaction shape is a requirement of the [transaction spec](specs/tx-format.md) now. Decoy selection is M2 wallet work. FCMP++ is a later hard fork, and only after Monero's own activation and published audits.
- **Mitigation.** Fixed fee tiers once #5 sets the tier, a uniform ring size, gamma-style decoy selection as in the published Monero wallet research, and no exchange-to-exchange pattern that puts one operator on both ends of a user's payment. Full-chain membership removes decoys entirely when it is adopted.
- **Residual risk.** Until FCMP++, rings leak probabilistically. On a new chain the anonymity set is small. That is the largest practical privacy weakness in this phase, including on a private testnet if logs and a handful of nodes are later treated as a privacy claim.

### 4.2 Network observers and ISPs

- **Capability.** Link a peer's IP address to a transaction by timing or by being the first hop.
- **Owner.** Node networking, in the multi-node testnet milestone (M3 in the design input). Not this PR.
- **Mitigation.** Dandelion++ relay, Tor and I2P transports, relay delay, and RPC bound to localhost or a private network. No public RPC in this phase.
- **Residual risk.** A global passive observer is outside what Dandelion++ claims to stop.

### 4.3 Malicious and spy nodes

- **Capability.** Sybil identities, eclipse of a peer, first-seen timing.
- **Owner.** Node networking (M3).
- **Mitigation.** Peer diversity, a cap on inbound influence, ban lists, Dandelion++. Monero research has published spy-node guidance; follow that rather than inventing a new scoring formula in this document.
- **Residual risk.** On a small testnet, a Sybil set is cheap. Treat testnet peer privacy as unproven.

### 4.4 Malicious miners

- **Capability.** Invalid blocks (the design input cites the Haven 2021 miner-reward bug), selfish mining, and a majority of hash power.
- **Owner.** Consensus validation, M2 and M3. A public-phase response to rented hash power is explicitly later (the design input's small-chain security study). It is not decided here.
- **Mitigation.** Strict validation, differential fuzzing of the verifier, and checkpoints only on the private testnet where the operators already trust the genesis they created. Private-testnet consensus parameters are published in [consensus-parameters.md](specs/consensus-parameters.md) (#12, `95a7c35`). Merge-mining versus a RandomX-family variant stays an open decision for Finnian, before any public phase.
- **Residual risk.** If the chain were ever public with little hash power, a majority attack is realistic. This phase does not run a public chain, which is the actual mitigation in force today.

### 4.5 Inflation-bug exploiter

- **Capability.** A transaction that passes a wrong range or balance check and creates coins the ledger then hides.
- **Owner.** Cryptography wrappers ([issue #2](https://github.com/FluffyHorizon1/scs-coin/issues/2)) and consensus validation (M2). The supply monitor follows the emission spec ([issue #4](https://github.com/FluffyHorizon1/scs-coin/issues/4)).
- **Mitigation.** Only audited proof crates (audit scope to be confirmed; no SCS-commissioned audit). No in-house curve, range-proof, or ring-signature code. A second verifier or differential tests. A per-block supply check against `reward(height)` in `crates/scs-emission` (`Schedule::subsidy` and `Schedule::scheduled_issuance`, merged in #12). Public coinbase and public burns. The 15-decimal width makes one 64-bit proof insufficient. [ADR 0008](adr/0008-two-limb-range-proofs.md)'s two-limb Bulletproofs+ plan is superseded by [ADR 0010](adr/0010-pq-transaction-model.md) and will not be built; the limb split stays as integer plumbing. The prover is not linked, and the combination argument is flagged for external audit.
- **Residual risk.** Hidden inflation is the catastrophic case (Haven 2024, as summarised in the design input). Privacy then prevents listing the bad outputs. Detection has to happen at verification time, not by inspecting amounts afterwards.

### 4.6 Oracle manipulators

- **Capability.** Move a price that consensus trusts, to mint cheaply or to force a liquidation.
- **Owner.** None in the node. [ADR 0003](adr/0003-no-hard-peg.md) puts no oracle in consensus. Exchange-side pricing, if the testnet exchange is built, belongs to that later milestone (exchange steps E1–E3), which must use more than one price source for its own risk limits.
- **Mitigation.** Do not add an oracle, a peg, or a liquidation rule to the protocol. Reject any proposal that needs one as a change to ADR 0003, not as a patch.
- **Residual risk.** A thin off-chain book can still be pushed around. That is an exchange risk, and it is one of the stabiliser failure modes. It does not become a consensus input.

### 4.7 Swap counterparties

- **Capability.** Lock the maker's funds and walk away (a free option), race a refund, or exploit a fee that moved after a refund was signed.
- **Owner.** Swap design, a later milestone. M1 only reserves the output shape and requires a non-malleable transaction id ([conversion.md](conversion.md), [transaction spec](specs/tx-format.md)).
- **Mitigation, when a swap is built.** Timelocks sized to confirmation risk, a taker deposit or fee, and monitoring. The design input cites an eigenwallet incident in May 2026 (a "burn Bitcoin to burn the maker's Monero" pattern, patched quickly, per that project's CCS write-up) as a lesson to read the papers and the postmortems before coding. GPL code from those projects is not copied.
- **Residual risk.** A halted counterparty still locks funds until the timelock. That is a property of the atomic protocol, not something the format removes.

### 4.8 Exchange insiders and attackers

- **Capability.** Steal a custody key, edit the ledger, or trade ahead of a customer.
- **Owner.** Exchange operators, at the exchange milestones (E1 onwards). Not built in this PR.
- **Mitigation.** The zero-trust custody rules in [exchange.md](exchange.md): threshold signing, hardware-backed shares, a policy engine that signers re-check, separation of duties, an append-only hash-chained log, and functional separation of any proprietary trading. The stabiliser account is just another account under those rules.
- **Residual risk.** Collusion above the threshold. The threshold is itself still an open decision, so the residual cannot be quantified yet.

### 4.9 Supply-chain attackers

- **Capability.** A malicious crate, a tampered build, a signed release that is not the reviewed tree.
- **Owner.** [Issue #1](https://github.com/FluffyHorizon1/scs-coin/issues/1) (workspace and CI). This threat model does not define a second licence or pinning policy.
- **Mitigation.** [#1](https://github.com/FluffyHorizon1/scs-coin/issues/1) is merged (`9589296`). CI (`.github/workflows/ci.yml`) enforces `rustfmt`, `clippy`, tests, and `cargo-deny` (licence allow-list, bans, sources, and RustSec advisories). Pinned dependencies and `THIRD_PARTY_LICENSES.md` are in the tree. This threat model does not add a second allow-list.
- **Residual risk.** A compromised upstream of an allowed crate. `cargo-deny` does not detect a malicious update inside a still-allowed licence.

### 4.10 A future discrete-log breaker

- **Capability.** Break ed25519 and secp256k1 discrete logs.
- **Owner.** Tech Lead research watch. No protocol change in M1.
- **Mitigation.** Track post-quantum work. Record the asymmetry we already have: Pedersen commitments hide amounts with information-theoretic hiding and only computational binding, so a quantum attacker who can break the binding could try to forge inflation; stealth keys could be linked after the fact. Carrot's forward-secrecy claims need our own review before anyone relies on them. There is no practical post-quantum privacy-coin construction adopted here.
- **Residual risk.** Accepted and documented. No claim of quantum resistance.

## 5. What M1 actually reduces

M1, including this docs PR, reduces risk only by writing the rules down: private-only disclosure, no oracle, non-malleable ids, audited crates rather than new primitives (audit scope to be confirmed; no SCS-commissioned audit), and a pointer from the supply-chain threat to issue #1. It does not run a node, a wallet, or an exchange, and it must not be described as if those mitigations were already in force.

## 6. Out of scope

Building the exchange, choosing a range-proof option, and any mainnet or real-funds control. The tail rate is decided (0.3 coins per block, [ADR 0005](adr/0005-tail-emission.md)).
