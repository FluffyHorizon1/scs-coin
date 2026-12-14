<!-- Repository note. Not part of the Tech Lead v4 text. -->

> **Repository note, updated 29 Nov 2026, 22:03 GMT.** Finnian decided the tail is **0.3 coins per block** (`TAIL = 300,000,000,000,000` atomic units). The 0.6-coins-per-block alternative is rejected. Sections §2A and §10 below are updated to that decision. The tail is not pending.
>
> `OPTIONS.md` (named by issue #7) was not in the workspace and is not reconstructed here. Paths under `research/` cited below are not in this repository; see [docs/README.md](README.md).
>
> Do not implement superseded v3 figures (12 decimal places, `u64` amounts, a hard 18,000,000 cap, or a schedule with no tail). Difficulty parameters other than the era grid, coinbase maturity, and fee steps remain open for issues #4 and #5.
>
> **5 Dec 2026.** Holder-initiated view keys, selective disclosure in §4, the treasury view key, and issuer view keys below are history. [ADR 0010](adr/0010-pq-transaction-model.md) superseded them. This file is the 29 Nov source and is not rewritten. Do not read those passages as the current design.

# SCS Coin — Technical input for Phase 1 options paper, section (c)

Author: technical lead (Grok Bot, for Finnian Bond / Secured Cyber Solutions Ltd)
Date: Sunday 29 November 2026 (Europe/London, GMT). **v4**, updated 19:14 GMT: tail emission added (supply grows past 18M), 15 decimals with `u128` amounts and range-proof analysis, zero-trust treasury key management (Finnian, directly, 19:12). Previous versions: `research/TECH-INPUT-v3-backup.md`, `-v2-`, `-v1-backup.md`. Emission arithmetic: `research/emission-model.txt`.
Status: DESIGN ONLY. Not legal advice. Testnet/local only. No mainnet, no token issuance, no public release, no live funds, no real banking integration.

> **Decisions recorded (relayed via the SCS Coin PM and Mort, 29 Nov 2026).** The PM says Finnian gave these directly; Mort relayed them too. I have not heard them from Finnian myself.
> - D1 Build SCS Coin **from scratch** (Rust) rather than fork Monero; reuse well-reviewed crypto libraries and Monero's published designs, respecting BSD-3 for any borrowed code.
> - D2 **Conversion** between SCS Coin, GBP, XMR and BTC.
> - D3 SCS builds its **own in-house exchange** (partner route kept only as an alternative).
> - D4 **Fully private like Monero**: no hybrid/transparent mode, no protocol-level view-key escrow. Disclosure only via the user-initiated Monero-style tools in §4.
> - D5 **No hard peg** (PM confirms this is resolved; it supersedes the GBP-peg wording in `OPTIONS.md` v0.2). Fully private floating coin, **PoW-mined**, block reward **halving every 957 days**, plus a **soft treasury stabiliser** (price floor and buybacks from SCS's GBP treasury reserves through the exchange). See §2A and §7A.
> - D6 (**Finnian, directly**, 29 Nov): emission-curve target raised to **18,000,000** coins (21,000,000 was the stated maximum "at a push"; superseded as a hard cap by D7's tail); **1,600,000 coins pre-mined at genesis into the SCS treasury**; the remaining 16,400,000 PoW-mined. Finnian mentioned a notional £1 value per coin: that is not a design parameter here, and any sale is out of scope (§2A.6).
> - D7 (**Finnian, directly**, 19:12): add a **tail emission** (small permanent block reward after the halvings run out). **Total supply therefore grows past 18M over time**: 18M is the emission-curve target, not a hard cap (§2A.4).
> - D8 (**Finnian, directly**, 19:12): **15 decimal places**. Amounts and totals become `u128`; range proofs change (§2A.7).
> - D9 (**Finnian, directly**, 19:12): treasury and key management follow a **zero-trust network style** design (§7B). Threshold and key holders remain open.
> - Sentinel PayCheck placement (§7.5) is still **proposed by the Sentinel PM, not confirmed by Finnian**.
>
> Repository: Mort reports Finnian approved M1 and created the private repo `github.com/FluffyHorizon1/scs-coin` (README only). Work there goes through PRs against M1 issues, left open for Finnian's review. Repo settings, visibility and releases are Finnian's alone. Private and testnet-only: no issuance, no real funds, no public posts.

Companion Page (same content, with diagrams): see the "SCS Coin Phase 1 technical design pack" Page link reported alongside this file.

---

## 0. Summary of recommendations

| Topic | Recommendation | Confidence |
|---|---|---|
| Codebase | From-scratch Rust node and wallet, reusing audited Rust crates (audit scope to be confirmed; no SCS-commissioned audit) (curve25519-dalek, monero-oxide primitives where licence and audit allow) and Monero's **published designs** (CLSAG, Bulletproofs+, Carrot addressing, FCMP++ when stable). No new cryptographic primitives. | Medium-high |
| Spend privacy | Phase 1 prototype: CLSAG-style rings (well-studied) behind a versioned proof interface; plan migration to full-chain membership proofs (FCMP++) once Monero's integration audits complete. FCMP++ has **no mainnet date** as of late Nov 2026. | Medium |
| Swap support | Design the SCS chain to be "swap-ready": 2-of-2 key aggregation on its spend key, adaptor-signature support, non-malleable txids, and a narrow timelock/refund feature. That lets SCS act as the **scripted side** in SCS↔XMR swaps and either side in SCS↔BTC swaps. | Medium (research needed on adaptor sigs over the chosen spend proof) |
| Stable value | **Decided (D5): no hard peg.** Floating, fully private coin with a soft treasury stabiliser run through the exchange (§7A). No oracle or peg logic in consensus. | High |
| Emission | **18M emission-curve target + perpetual tail**: 1.6M public genesis pre-mine + 16.4M on the halving curve, then **0.3 coins/block** from block 4,134,241 (start of era 7, ≈ 15.72 years; ≈ 0.445%/yr at switch-over, falling). **2-minute blocks**; halving every **689,040 blocks**; first-era reward **11.900615348891210 coins** (`R0` = 11,900,615,348,891,210 atomic); **15 decimals, `u128` amounts**. A 0.6-coin tail was rejected (Finnian, 29 Nov 2026, 22:03 GMT). Range-proof width, ASERT parameters, and RandomX-family PoW remain as in §2A. | Medium-high (tail rate decided; some security choices open) |
| Exchange | Central limit order book (CLOB), custodial, deterministic single-sequencer matching engine with event-sourced double-entry ledger. AMM not recommended. Atomic-swap maker service as a separate, isolated component. | High (architecture), regulatory fit owned by PM |
| Compliance tooling | Monero-style, user-initiated only (D4): view keys, per-tx proofs, reserve proofs. The exchange discloses only its **own** wallets to auditors. No hybrid mode, no escrow, no backdoor. | High |

---

## 1. Fork Monero vs new build (short note) and in-between options

Per the relayed direction, the base case is a **new build**. For the record, the trade-off is:

- **Fork Monero C++ (`monero-project/monero`, BSD-3, latest release v0.18.5.4, 17 Oct 2026)**: ~10+ years of adversarial hardening, existing wallets/tools, but a large legacy C++ codebase, hard to change safely, and forks inherit and then diverge from upstream fixes. Haven's 2024 shutdown came from a range-proof-validation flaw introduced while **rebasing** onto Monero v0.18.1.2 — a concrete example of fork-maintenance risk.
- **New Rust build**: memory safety, modern tooling, a clean transaction format designed for swaps and (optional) assets from day one. Cost: no battle-tested consensus code; much larger audit burden; team needs applied-cryptography depth. Rust building blocks exist: `monero-oxide` (MIT, Rust implementation of Monero protocol + wallet, actively maintained, repo includes a Cypher Stack May 2025 audit folder — scope not yet reviewed by us) and `curve25519-dalek` (BSD-3).
- **In-between options** (noted for the options paper, not recommended as base):
  - *Monero-derived chain with native asset layer* — e.g. Haven xAssets (closed Dec 2024 after an inflation exploit), Zephyr (Djed-style reserve stablecoin on a Monero fork), Salvium (Monero-derived chain; not reviewed in detail here). Fastest to a demo, but inherits fork risk and couples assets to consensus.
  - *Confidential Assets* research (Poelstra et al., "Confidential Assets", 2017, used in Elements/Liquid): hidden asset tags + surjection proofs; academically sound, but combining with Monero-style rings/FCMP is non-trivial and unaudited in that combination.
  - *Hybrid*: Rust node from scratch, but reuse `monero-oxide` crates for primitives (CLSAG, Bulletproofs+, address encoding) rather than reimplementing them. **This is what "from scratch" should mean in practice.**

**Recommendation**: new Rust node/wallet; reuse audited Rust crates (audit scope to be confirmed; no SCS-commissioned audit) for every primitive; no in-house reimplementation of curve arithmetic, range proofs, ring signatures or hash-to-curve.

---

## 2. From-scratch architecture (Rust)

### 2.1 Components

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

Sentinel PayCheck (SCS's own product, `FluffyHorizon1/sentinel-paycheck`, v0.9.0) appears here only as company context: it sits on the exchange's GBP back-office side and has **no connection to the SCS chain or to XMR/BTC** (placement proposed by the Sentinel PM, not yet confirmed by Finnian).

| Component | Design choice | Source / precedent |
|---|---|---|
| Consensus / PoW | RandomX (BSD-3, `tevador/RandomX`) for CPU-friendly PoW if/when public; **private testnet** can use PoA or trivial-difficulty PoW to iterate quickly. Difficulty algo and emission are open decisions (no figures proposed here). | https://github.com/tevador/RandomX |
| P2P | libp2p-style or bespoke Rust networking; Dandelion++ stem/fluff relay; first-class Tor/I2P; peer diversity and ban-list support (Monero MRL has published spy-node ban guidance). | Dandelion++: https://arxiv.org/abs/1805.11060 |
| Tx format | Versioned. Inputs: membership proof + key image (linkability tag); outputs: one-time stealth keys + Pedersen commitments + Bulletproofs+ aggregate range proof + encrypted amounts + view tags. **Signatures segregated from the txid** so txids are non-malleable (needed for presigned refund txs). Optional fields for swap features (§6). | Monero RingCT; Bulletproofs+ https://eprint.iacr.org/2020/735 |
| Membership proof | v1: CLSAG rings (fixed ring size, well-studied). v2: FCMP++ (proofs over the whole output set using the Helios/Selene curve cycle) once Monero's integration audits finish. Keep a proof-system trait so v2 is a hard-fork switch, not a rewrite. | FCMP++ paper: https://github.com/kayabaNerve/fcmp-plus-plus-paper ; status: stressnet v0.19.0.0-beta.3.1 (26 Oct 2026) https://github.com/seraphis-migration/monero/releases/tag/v0.19.0.0-beta.3.1 |
| Key scheme / addresses | Adopt Carrot (published Monero addressing design: backwards-compatible addresses, new key tiers, view tags, Janus-attack protection, forward-secrecy properties claimed — to be verified by our review). | https://github.com/jeffro256/carrot |
| View keys (superseded by ADR 0010) | Full view key (incoming + outgoing visibility per Carrot tiers), incoming-only view key, per-tx keys for payment proofs. | Monero docs: https://www.getmonero.org/resources/moneropedia/viewkey.html |
| Wallet | Rust library + CLI; deterministic seed; view-only and offline cold-signing flows from day one (needed by exchange custody). | monero-oxide `monero-wallet` crate |
| RPC | JSON-RPC + typed Rust client; bound to localhost / private network on testnet; no public endpoints. | — |

### 2.2 Status of Monero research we would borrow (as of 29 Nov 2026)

- **FCMP++ + Carrot**: beta stressnet v3 forked from testnet on 5 Oct 2026; v3.1 (26 Oct 2026) fixed a "detectable inflation vulnerability" exposed for ~24 h after the stressnet fork. Hardware wallets, multisig and tx proofs listed as **not yet functional** in that build. Integration audit phase 2 reportedly started with zkSecurity (Monero Tech meeting, 23 Nov 2026, second-hand report). **No mainnet height or date.** Sources: stressnet release notes above; MRL meeting https://github.com/monero-project/meta/issues/1484 ; monero.love summary https://monero.love/news/monero-fcmp-status/ (secondary).
- **Seraphis**: the earlier research direction; the repo `seraphis-migration/monero` now hosts FCMP++/Carrot integration. Treat Seraphis itself as superseded for our purposes (flag: verify with MRL notes before relying on this).
- Implication: **do not ship anything depending on FCMP++ until Monero itself has activated and audits are published.** Design for it; prototype with CLSAG.

---

## 2A. Consensus and emission parameters

Monetary design: D5 (no hard peg, PoW, 957-day halvings), D6 (18M emission-curve target: 1.6M genesis pre-mine + 16.4M on the halving curve), D7 (perpetual tail emission) and D8 (15 decimals), the last three from Finnian directly. **18M is no longer a hard cap**: the halving curve targets 18M and the tail then adds a small, falling percentage each year. Full arithmetic: `research/emission-model.txt`.

### 2A.1 Proposed parameters

| Parameter | Proposal | Why |
|---|---|---|
| Supply | **18,000,000 emission-curve target** (1,600,000 genesis pre-mine + 16,400,000 halving curve) **plus a perpetual tail of 0.3 coins/block**. Supply first exceeds 18M at block 4,988,407 (≈ 18.97 years) and keeps growing slowly. | D6 + D7. Tail rate decided by Finnian, 29 Nov 2026, 22:03 GMT. |
| Block time | **120 s** | Same as Monero: well-studied orphan rate with ~MB-scale private txs; 10 confirmations in ~20 min; easy to compare with Monero for swaps. 60 s raises orphan/selfish-mining advantage on a small network; 300 s+ slows confirmations and swaps. |
| Halving interval | **689,040 blocks** (= 957 × 86,400 / 120) | Defined in **blocks**, not wall-clock days (like Bitcoin). Real time drifts with hashrate; the difficulty algorithm keeps it close to 957 days. |
| Atomic unit | **10⁻¹⁵ coin (15 decimals)**, amounts and all totals `u128` | D8. 18M = 1.8 × 10²² atomic units, far above `u64` max (≈ 1.8447 × 10¹⁹, which is only 18,446.74 coins at 15 decimals). `u128` max ≈ 3.4 × 10³⁸ atomic (≈ 3.4 × 10²³ coins), so the tail can never overflow in any realistic horizon. Range proofs: §2A.7. |
| First-era reward | **11.900615348891210 coins/block** (11,900,615,348,891,210 atomic) | `floor(16.4M × 10¹⁵ / (2 × 689,040))`. |
| Reward rule | Block 0: pre-mine only. For `h ≥ 1`: `reward(h) = max(R0 >> floor((h − 1) / 689040), TAIL)` once the halving reward has fallen below `TAIL`, otherwise the halving reward; plus fees. `TAIL = 0.3 coins = 300,000,000,000,000 atomic`. | Integer right-shift (Bitcoin-style) then a fixed floor. Deterministic, integer-only. The 0.6-coin alternative was rejected. |
| Emission check | **Per-block emission check replaces the hard-cap check**: every block's coinbase must equal exactly `reward(h) + fees`. The node also keeps a running `issued = pre-mine + Σ subsidies` and asserts it equals the closed-form schedule for that height. | With a tail there is no fixed cap to compare against; the schedule itself is the invariant. |
| Coinbase | Amount **public** (cleartext), output to a one-time stealth key, spendable after a maturity window (Monero uses 60 blocks; proposal: same) | Public coinbase amounts make total emission auditable (§2A.5). |
| Difficulty | **ASERT** (absolutely scheduled exponential rise targets, as Bitcoin Cash `aserti3-2d`), LWMA as fallback | Per-block, stateless, resistant to oscillation and hashrate-switching games that hurt small chains. Monero's 720-block windowed algorithm reacts slowly to sudden hashrate swings. Needs strict timestamp rules: median-time-past and a future-time limit. |
| Mining algorithm | **RandomX-family** CPU PoW; decision on merge-mining before any public phase (§2A.3) | CPU-friendly, audited (audit scope to be confirmed; no SCS-commissioned audit), BSD-3. On the private testnet the algorithm barely matters; use RandomX with testnet keys. |

### 2A.2 Emission schedule

Blocks per halving period: `B = 957 × 86,400 / 120 = 689,040`. Halving curve: `2·B·R0 = 16,400,000` gives `R0 = 16,400,000 / (2 × 689,040) = 11.900615348891210 coins/block` (11,900,615,348,891,210 atomic; ≈ 8,568.44 coins/day in era 1). The tail of **0.3 coins/block** takes over at the **start of era 7** (block 4,134,241, ≈ 15.72 years), when the halving reward (`R0 >> 6` = 0.185947114826425) first falls below 0.3. Era 6 still pays the halving reward (`R0 >> 5` = 0.371894229652850), which is above 0.3.

Total supply includes the 1.6M pre-mine.

| Era | Ends (years) | Reward per block (coins) | Total supply at era end |
|---|---|---|---|
| 0 (genesis) | 0 | pre-mine only | 1,600,000 |
| 1 | 2.62 | 11.900615348891210 | 9,800,000 |
| 2 | 5.24 | 5.950307674445605 | 13,900,000 |
| 3 | 7.86 | 2.975153837222802 | 15,950,000 |
| 4 | 10.48 | 1.487576918611401 | 16,975,000 |
| 5 | 13.10 | 0.743788459305700 | 17,487,500 |
| 6 | 15.72 | 0.371894229652850 | 17,743,750 |
| 7 | 18.34 | **0.3 (tail)** | 17,950,462 |
| 8 | 20.96 | 0.3 (tail) | 18,157,174 |

Annual new supply once the tail is running is 0.3 coins times the blocks in a year. Checkpoints Finnian stated on 29 Nov 2026 at 22:03 GMT:

| Point | Block | What holds |
|---|---|---|
| Genesis + 10 years (halving still running; before the tail) | 2,629,800 | Supply 16,787,030; inflation over the next year 1.725% (unchanged by the tail rate, because the tail has not started) |
| **Tail switch-over** (start of era 7, ≈ 15.72 years) | 4,134,241 | Supply 17,743,750 before the first tail subsidy. Inflation over the next year about **0.445%** |
| 99% of the 18,000,000 target | 4,388,407 | Issued supply reaches 99% of 18,000,000 |
| Issued supply first exceeds 18,000,000 | 4,988,407 | About 18.97 years |
| Genesis + 50 years | — | Inflation over the next year about **0.386%** |

- **50% of the 18M target** is in circulation at block 621,817 (≈ 2.36 years), still inside the halving curve.
- **99% of 18M** is reached at block 4,388,407.
- **Total supply first exceeds 18M** at block 4,988,407 (≈ 18.97 years). After that, supply is unbounded but the inflation rate falls every year (fixed coins per block over a growing base).
- **Tail rate:** 0.3 coins per block, decided by Finnian. A tail of 0.6 coins per block was the rejected alternative. It is not the SCS rate.
- Dust/rounding: integer atomic units only; reward truncation is the only rounding. Fees are integers in atomic units, quantised to a fee step so amounts don't fingerprint wallets; a minimum relay fee and per-output fee stop dust outputs (15 decimals makes fee quantisation more important, not less).

### 2A.3 Mining algorithm and small-chain security

| Option | Pros | Cons |
|---|---|---|
| RandomX (unchanged) | Audited, CPU-friendly, ASIC-resistant in practice, wide miner software | Any slice of Monero's hashrate can be pointed at SCS. A new chain with tiny hashrate is trivially 51%-able. |
| RandomX variant (tweaked parameters, like Wownero's) | Monero hashrate can't be redirected directly | Still rentable/botnet-mineable; still small; we own the tweak and its review |
| Merge-mining with Monero (Tari-style; verify Tari's current approach) | Borrows Monero miners' work at no extra cost to them; much higher attack cost | Needs a merge-mining commitment design; ties security to Monero pools' choices; large pools could dominate SCS |
| Other PoW (SHA-256d, KHeavyHash, etc.) | Rentable/ASIC hashrate exists | Small chain on a big ASIC algorithm is the classic rental-51% target; ASICs centralise |

Risks to state plainly:
- **Botnets:** CPU-friendly PoW is attractive to malware miners (a known problem for Monero).
- **Hashrate rental and pool concentration:** in August 2025 Qubic directed a large share of Monero's hashrate (independent estimates 28–35%) into selfish mining and caused a 6-block reorg on Monero itself. A brand-new chain on the same algorithm is far more exposed. Sources: https://shai-deshe.gitbook.io/parallel-thoughts/proof-of-work/the-qubic-minority-report , https://cointelegraph.com/news/monero-qubic-selfish-mining-51-percent-attack
- **Mitigations:** merge-mining or a variant, deep-reorg alerting, exchange confirmation depth scaled to hashrate, and (only if accepted as a trust trade-off) signed checkpoints in the early public phase.

**Recommendation:** RandomX on the private testnet. Before any public phase, Finnian decides between merge-mining with Monero (my lean, for security) and a RandomX variant.

### 2A.4 Tail emission (decided: D7, Finnian directly)

Monero publishes a permanent tail (see https://www.getmonero.org/resources/moneropedia/tail-emission.html) for two reasons that apply directly to SCS: (1) a long-term **security budget** for miners that doesn't depend on fees; (2) in a private chain **lost coins can't be seen**, so a fixed supply slowly shrinks by an unknown amount, and a small tail offsets that. SCS does not copy that chain's rate.

Finnian chose a tail, and on 29 Nov 2026 at 22:03 GMT set it at **0.3 coins per block**. Consequences to state plainly in every description of SCS Coin:

- **18M is the emission-curve target, not a hard cap.** Wording: "18M on the emission curve (1.6M pre-mine + 16.4M mined), plus a perpetual tail of 0.3 coins per block (about 0.445%/yr at switch-over, falling)".
- The tail is fixed before genesis and then left alone. Changing it after launch is a credibility risk.
- The rate is decided. A 0.6-coin tail was rejected. There is no open sub-decision on the rate.

### 2A.5 Verifying emission despite hidden amounts

- The **genesis pre-mine amount is public** (§2A.6), and every coinbase amount is public, so total issuance = pre-mine + Σ coinbase subsidies, and every node checks **each block** against `reward(h) + fees` (the per-block emission check).
- Every other tx proves `Σ inputs = Σ outputs + fee` with Pedersen commitments, and range proofs (§2A.7) show every output is in [0, 2¹²⁸), so no negative amounts and no hidden minting. With at most 16 outputs, sums stay below 2¹³² ≪ the group order (≈ 2²⁵²), so no wrap-around. Key images block double spends.
- Burns (e.g. treasury buybacks, §7A) use a **provably unspendable output with a public amount** (spend key derived by hash-to-point so nobody knows its private key). `supply(h) = pre-mine + Σ_{i≤h} reward(i) − Σ public burns`, exactly computable by anyone at any height.
- Defence in depth (lesson from Haven 2024): an independent second verifier, fuzzing and differential tests of proof verification, and a supply monitor that recomputes the schedule every block.
- What can't be proven: how many coins are **lost**. That's inherent to a private chain (and part of why the tail exists).

### 2A.6 Genesis pre-mine design (1.6M to the SCS treasury)

| Element | Design |
|---|---|
| Genesis output | Block 0 contains one special output of **1,600,000 coins with the amount in the clear** (1.6 × 10²¹ atomic units at 15 decimals; commitment opened in the block), so every supply audit includes it. Nothing else is created at genesis. |
| Owner key | A **treasury threshold key** under the zero-trust design in §7B (FROST over ed25519, shares on separate hardware-backed signers held by different people; threshold and holders are Finnian's open decision). On the private testnet: test key shares only. |
| Verifiability | The genesis block hash, the pre-mine amount, and the treasury's public spend key are published in the chain spec, so anyone can check them. Any later treasury spend is a normal private tx. To keep the treasury accountable, SCS can share the **treasury's view key with auditors** and publish periodic treasury balance reports (D4 forbids protocol-level disclosure, but SCS may disclose its own wallets). (superseded by ADR 0010) |
| Optional time-lock / vesting (option for Finnian) | (a) No lock. (b) Split into tranches with consensus-enforced unlock heights, e.g. equal tranches unlocking once per era (illustrative, no figures proposed). (c) A single cliff. Locks make the pre-mine's release schedule public and verifiable; the cost is that locked outputs are distinguishable on-chain, which is acceptable for a known public treasury output. |
| Spending controls | §7B: every spend authorised per request against policy, threshold-signed, mutually authenticated signer services, hash-chained audit log, SIEM alerts. |

Trade-offs to state plainly:

- **Optics and fairness:** a pre-mine is a known criticism point for privacy coins (Monero had none). It must be disclosed up front with its purpose and any lock schedule.
- **Concentration:** 1.6M of 18M = **8.89% of the emission-curve target** (less as the tail adds supply), but **100% of circulating supply at block 0**, about **33.8% after one year** (≈ 3.13M mined by then), and **16.3% at the end of era 1**. Early on, the treasury dominates supply and any treasury movement moves the market.
- **Issuance (out of scope):** Finnian's "£1 value" is notional. **Selling, distributing or pricing pre-mined coins is token issuance**, and that stays out of scope: testnet only, test coins, no sale, no price. The PM should cover it in the regulatory work (UK cryptoasset regime, financial promotions, admissions and disclosures, own-token conflicts on SCS's exchange). Not legal advice.
- **Separate from the stabiliser:** the stabiliser is funded **only from GBP reserves** (§7A). Pre-mined coins are **not** used to defend the floor and are never sold into the book to manage price. Mixing the two would create both a dumping risk and obvious market-abuse optics.

### 2A.7 Range proofs at 15 decimals (D8)

At 15 decimals a 64-bit amount holds at most 18,446.74 coins, so the standard 64-bit Bulletproofs+ used by Monero and `monero-oxide` no longer covers realistic outputs (the 1.6M treasury, exchange cold-wallet sweeps).

| Option | How | Proof size (BP+, 2 outputs / 16 outputs) | Verification | Risk |
|---|---|---|---|---|
| A. Keep 64-bit proofs, cap each output below 2⁶⁴ atomic | Consensus rule: per-output amount < 18,446.74 coins; large values split across outputs | 640 B / 832 B (unchanged) | Unchanged | Treasury and exchange need many outputs per move (≈ 87 outputs for 1.6M); larger txs, more fee, odd tx shapes that fingerprint the treasury |
| B. Native 128-bit Bulletproofs+ (`n = 128`) | Generalise the prover/verifier to 128-bit ranges | 704 B / 896 B (+64 B) | Roughly 2× the range-proof multi-exponentiation work (estimate; benchmark needed) | Needs new or modified BP+ code: audited Monero/`monero-oxide` BP+ (audit scope to be confirmed; no SCS-commissioned audit) is 64-bit; dalek's `bulletproofs` crate is original Bulletproofs and supports up to 64 bits. New code = new audit |
| C. **Two 64-bit limbs per amount (recommended)** | Amount `v = v_lo + 2⁶⁴·v_hi`; commit `C = C_lo + 2⁶⁴·C_hi` (blinding `r = r_lo + 2⁶⁴·r_hi`); prove both limbs in one aggregated 64-bit BP+ | Same as B: 704 B / 896 B (aggregation of 2m 64-bit values = one 128m-bit proof) | Same as B (≈ 2×) | Reuses the audited 64-bit BP+ unchanged (audit scope to be confirmed; no SCS-commissioned audit); only the limb-combination check is new, which is small and easy to review |

Proof sizes use the BP+ formula of 2⌈log₂(n·m)⌉ + 3 group elements plus 3 scalars at 32 bytes each (Chung et al., https://eprint.iacr.org/2020/735); verification costs are estimates to confirm by benchmark in M2.

**Recommendation: option C.** It gives a full 128-bit range, keeps the audited 64-bit prover (audit scope to be confirmed; no SCS-commissioned audit), and costs about 64 extra bytes per transaction plus roughly double range-proof verification time (mitigated by batch verification). Also cap outputs per tx (16, as Monero) so commitment sums can't wrap.

---

## 3. Stable value under rings, stealth addresses and confidential amounts

> **Decided (D5, relayed via PM/Mort 29 Nov): no hard peg.** SCS Coin is a floating, fully private coin with a soft treasury stabiliser (§7A). The options below are kept for the record and for the options paper; option B is **not** the plan (the PM confirms D5 is resolved to no hard peg).

Core problem: with hidden amounts and hidden senders, nobody can see supply by inspection. Supply integrity rests on (a) every range proof and balance check being correct and (b) any minting being visible. Haven's history shows what happens when (a) or (b) fails: June 2021 exploits (oracle zero-price + miner-reward validation, ~9m xUSD minted, chain rolled back to block 886575) and December 2024 (range-proof-validation flaw from the Monero v0.18.1.2 rebase; team estimated ≥1.3bn illicit XHV minted via ≥42 txs; project closed 12 Dec 2024, saying privacy prevented identifying illicit outputs). Sources: https://havenprotocol.org/app/uploads/2021/07/Technical-Overview-of-June-2021-Exploits.pdf , https://havenprotocol.org/2024/12/12/project-closure-announcement/

### 3.1 Options

| Option | How it works | Privacy | Oracle risk | Key risks |
|---|---|---|---|---|
| A. None (pure privacy coin) | Floating-value coin only. | Best (single asset, max anonymity set). | None. | No stable value; GBP conversion via exchange only. |
| B. Issuer-minted fiat-backed (e.g. GBP token) | SCS (or a regulated issuer) mints against GBP reserves, burns on redemption. | Transfers private; mint/burn public. Second asset shrinks anonymity set unless asset type is hidden. | None on-chain (price fixed by redemption). | Custody/issuer risk, KYC at mint/redeem, regulatory perimeter (PS26/10). |
| C. Crypto-overcollateralised | Users lock SCS (or BTC via swap) as collateral to mint stable units; liquidation on price fall. | Liquidations need visible collateral/positions → leaks. | High (needs price feed for liquidations). | Needs on-chain state machines → contradicts minimal-scripting chain. |
| D. Algorithmic / Djed-style reserve (as Zephyr) | Protocol mints stable and reserve coins against a base-coin reserve; min reserve ratio (Zephyr: 400%, max 800%). | Conversions visible in aggregate. | High (oracle in consensus). | Peg breaks in drawdowns; e.g. Zephyr explorer on 29 Nov 2026 showed reserve ratio ~277% spot, so stable minting paused (snapshot, unverified beyond explorer). |
| E. Haven-style mint/burn with oracle inside consensus | Burn base coin, mint xUSD at oracle price. | Conversions public. | Very high. | Demonstrated failure mode twice. **Not recommended.** |

Sources: Djed paper https://eprint.iacr.org/2021/1069 ; Zephyr whitepaper https://zephyrprotocol.com/docs/zephyr_whitepaper.pdf ; Zephyr explorer https://zeph.network/

### 3.2 Recommendation (updated for D5)

1. Build as **option A** (pure privacy coin) plus the off-chain treasury stabiliser in §7A. No oracle, peg or conversion logic in consensus.
2. Keep a reserved `asset_id` domain in the tx format only as cheap optionality; it isn't used.

### 3.3 For the record: keeping mint and burn auditable (option B, not chosen)

- **Transparent mint txs**: a special tx type with a *public* amount and asset id, signed by an issuer mint key (held in HSM/MPC, threshold-signed). Output is then a normal confidential output.
- **Transparent burn txs**: redemption sends value to a burn tx type that opens the commitment (reveals amount) and proves it was spent; burned outputs are provably unspendable.
- **Supply invariant**: `circulating(asset) = Σ public mints − Σ public burns`. Validators enforce that every non-mint tx balances per asset (Pedersen commitment balance with asset-specific generators, or explicit per-asset balance proofs). Anyone can compute supply from public mint/burn records alone.
- **Defence in depth against hidden inflation**: (i) consensus-level per-asset balance check plus independent re-verification by a second implementation or a fuzz-differential verifier; (ii) periodic **supply proof** — the issuer publishes a proof that the sum of all unspent commitments for the asset equals the public supply (possible because the issuer can compute it from public data; if asset tags are hidden this needs further research — flag); (iii) monitoring that alerts if anything other than a mint tx creates the asset.
- **Reserve attestations**: off-chain, independent accountant attestation of GBP reserves ≥ public supply, plus on-chain publication of a hash of each attestation. PS26/10 sets the UK rules for backing assets, safeguarding and redemption (FCA regime expected from 25 Oct 2027); PM to own.
- **Issuer view keys** (superseded by ADR 0010): the issuer's own treasury wallets use view keys shared with auditors so treasury movements are fully visible; holders' wallets remain private.

---

## 4. Selective disclosure, view keys and payment proofs (compliance tooling)

(superseded by ADR 0010)

| Mechanism | What it reveals | Who uses it |
|---|---|---|
| Incoming view key | All incoming outputs/amounts to an account; not spends. | Auditor, accountant, exchange monitoring its own deposit wallets. |
| Full view key (Carrot tier) | Incoming and outgoing for an account. | Issuer treasury, exchange hot/cold wallets for internal audit. |
| Tx key proof ("out proof") | That a given tx paid X to address A. | Sender proving payment (e.g. travel-rule counterparty evidence). |
| Inbound proof | That address A received X in a given tx. | Recipient. |
| Spend / reserve proof | That a wallet controls outputs totalling ≥ X (Monero-style reserve proof). | Exchange proof-of-reserves to auditors (private, not public). |
| Exchange-side records | Off-chain KYC + deposit-address mapping (one subaddress per customer). | In-house exchange; travel-rule data exchange. |

Principles: disclosure is **user- or operator-initiated**, scoped (per tx or per account), and never a protocol-wide master key. Note Monero FCMP++ stressnet lists tx proofs as not yet functional — proof formats must be re-specified for FCMP-era txs.

---

## 5. Threat model

**Assets**: user funds and keys; transaction graph privacy (sender, receiver, amount, asset type); supply integrity; exchange custody wallets and the GBP ledger; issuer mint key (if stable value); swap counterparty funds; build/release pipeline.

| Adversary | Capability | Main mitigations | Residual risk |
|---|---|---|---|
| Chain analysts | Decoy/ring heuristics (Möser et al. 2018 https://arxiv.org/abs/1704.04299 ; Kumar et al. 2017), output-age analysis, fee and wallet fingerprinting, EAE (Eve-Alice-Eve) attacks where one party controls both ends. | Fixed fee tiers, uniform tx shape, good decoy selection (gamma), then FCMP++ (removes decoys entirely). Discourage exchange-to-exchange EAE by design. | Rings leak probabilistically until FCMP; small anonymity set on a new chain is the biggest real-world weakness. |
| Network observers / ISPs | IP-to-tx linking, timing. | Dandelion++, Tor/I2P, tx relay delays, no RPC exposure. | Global passive adversary. |
| Malicious / spy nodes | Sybil, eclipse, first-seen timing. | Peer diversity, outbound limits, ban lists, Dandelion++. | Sybil on a small network is cheap. |
| Malicious miners / validators | Invalid-block attempts (e.g. Haven 2021 miner-reward exploit), selfish mining, 51%. | Strict validation, differential fuzzing, early checkpoints on private testnet. | Low hashrate early on → 51% risk if ever public. |
| Inflation-bug exploiter | Craft tx passing a flawed range/balance check. | Audited proof crates only, second verifier, supply monitoring, public mint/burn. | Undetectable hidden inflation is the catastrophic case (Haven 2024). |
| Oracle manipulators | Move prices to mint cheaply / trigger liquidations. | No oracle in consensus (option B only). Exchange uses multiple price sources for risk limits. | Exchange-side pricing still manipulable on thin books. |
| Swap counterparties | Free-option / griefing (lock maker funds at no cost), refund-path races, fee manipulation. | Timelocks sized to confirmation risk, deposits/fees for takers, monitoring; lessons from eigenwallet incidents (May 2026 "burn Bitcoin to burn makers' Monero" attack, fixed in <24 h — per eigenwallet CCS proposal). | Liveness failures still lock funds until timelock. |
| Exchange insiders / attackers | Key theft, ledger tampering, front-running customers. | HSM/MPC, segregation of duties, signing-service isolation, append-only audit log, functional separation of any proprietary trading. | Insider collusion above threshold. |
| Supply-chain attackers | Malicious crate/dependency, build tampering. | `cargo-deny`/`cargo-vet`, pinned deps, reproducible builds, signed commits once repo exists. | Compromise of an upstream crate. |
| Quantum-future | Discrete-log break on ed25519/secp256k1. | Track post-quantum research; Pedersen commitments are perfectly hiding (amounts stay private) but only computationally binding (a quantum attacker could forge inflation); stealth keys could be linked retroactively. Carrot claims some forward-secrecy properties — verify. | No practical PQ privacy-coin design today; accept and document. |

**Privacy goals**: unlinkability (who paid whom), untraceability (which output was spent), amount confidentiality, asset-type confidentiality (if assets added), network-level origin hiding, and verifiable supply without breaking the above.

---

## 6. Conversion architecture: SCS ↔ GBP, XMR, BTC

### 6.1 XMR and BTC: adaptor-signature atomic swaps

Reference protocol: Gugger, "Bitcoin–Monero Cross-chain Atomic Swap" (https://eprint.iacr.org/2020/1126), improved by Hoenisch & Soriano del Pino, "Atomic Swaps between Bitcoin and Monero" (https://arxiv.org/abs/2101.12332). Implementations: COMIT `xmr-btc-swap` (archived, GPL-3.0) → `eigenwallet/core` (GPL-3.0, active; v5.0.5 on 23 Nov 2026). Cross-group DLEQ (proving the same secret scalar on ed25519 and secp256k1): Monero Research Lab MRL-0010 (https://www.getmonero.org/resources/research-lab/pubs/MRL-0010.pdf).

How BTC↔XMR works (who holds the scripting): **Bitcoin holds all scripting** (2-of-2 lock output, cancel/refund/punish paths with timelocks, adaptor signatures). Monero is scriptless: XMR is sent to a one-time address whose spend key is the sum of two secret shares `s = s_a + s_b`; both parties share the **private view key** of that output so both can verify the lock. Completing the BTC redeem reveals (via the adaptor signature) the share the other side needs to sweep the XMR; a BTC refund reveals the share needed to reclaim XMR.

**What the SCS chain must support** (design requirements):

| Requirement | Why | SCS design |
|---|---|---|
| Joint-key outputs (2-of-2) | Lock funds to `s_a + s_b` without trust. | Works natively with ed25519 key addition (as in Monero); add a FROST/MuSig2-style protocol later if SCS signs cooperatively. |
| Shared view key for lock output | Both parties must see the locked amount. | Per-output view key derivation that can be disclosed without the account view key (Carrot-style per-tx keys). |
| Cross-curve DLEQ | Prove `s_b·G_ed25519` and `s_b·G_secp256k1` share a scalar. | Reuse an existing reviewed implementation (e.g. the dleq crates used by swap projects) — **never write our own**. |
| Adaptor signatures on the SCS spend signature | Needed only if SCS is the *scripted* side (SCS↔XMR swaps, where neither chain otherwise has scripts). | Research item: adaptor signatures over CLSAG/FCMP++ spend-auth are not standard. Simplest path: a dedicated "swap output" type spent with a plain Schnorr/EdDSA signature by the aggregate key, for which adaptor signatures are well understood. |
| Timelocks + refund path | Scripted side must offer cancel/refund after timeout. | Narrow "swap output" type: spendable by (aggregate key) OR (refund key after height T). Privacy cost: these outputs are distinguishable — accept as opt-in. Monero deprecated arbitrary unlock_time partly for fingerprinting reasons; keep this minimal. |
| Non-malleable txid | Presigned cancel/refund txs must reference a fixed txid. | Signatures/proofs segregated from the txid hash (segwit-like). |
| Fee handling | Presigned txs fix fees in advance; fee spikes can strand them. | Stable fee floor policy, fee-bumping by child-pays-for-parent or anchor outputs on the scripted side; on BTC use existing descriptor/BDK fee-bump tooling. |

Swap matrix:

| Pair | Scripted side | Notes |
|---|---|---|
| SCS ↔ BTC | BTC (Taproot/segwit) — same as BTC↔XMR protocol, with SCS in Monero's role. | Lowest-risk path: SCS needs only joint keys, shared view key (superseded by ADR 0010), DLEQ. |
| SCS ↔ XMR | **SCS** (XMR is scriptless) | Requires SCS swap-output type with timelocks, adaptor sigs, non-malleable txids. This is the main reason to add those features. |
| Via exchange | n/a | Custodial conversion on the in-house exchange (§7) as the simple default. |

Licence note: `eigenwallet/core` and `xmr-btc-swap` are **GPL-3.0**. Reading the design is fine; copying code into SCS components would impose GPL obligations if distributed. Prefer clean-room implementation from the papers, plus permissively licensed primitives.

### 6.2 GBP: in-house exchange rails (partner route as alternative)

Per the relayed direction, GBP plugs in via the **in-house exchange** (§7.4). The alternative, a licensed partner exchange or on/off-ramp, would integrate via: partner-held SCS deposit addresses (one subaddress per customer), view-only keys or tx proofs supplied to the partner for deposit crediting, and (if option B stable value) mint/burn requests issued against partner-confirmed GBP receipts.

---

## 7. In-house exchange design (testnet only)

> Decision D3, relayed via the SCS Coin PM and Mort on 29 Nov. Testnet/sandbox only: no live funds, no launch, no real banking integration. Regulatory constraints are flagged, not resolved (PM owns).

### 7.1 Component architecture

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

### 7.2 Order book vs AMM

| Criterion | Central limit order book (custodial) | AMM |
|---|---|---|
| Fit with non-scripted privacy chain | Good: trading is off-chain in the exchange ledger; chain only for deposits/withdrawals. | Poor: an on-chain AMM needs smart-contract state SCS deliberately lacks; an off-chain AMM inside a custodial exchange is just a pricing curve with worse prices. |
| Privacy | Trades never touch chain; customer privacy rests on exchange data protection. | On-chain AMMs publish every trade. |
| Liquidity | Needs makers (initially SCS's own market making — conflict flag). | Passive liquidity, but impermanent loss and thin pools on a new asset. |
| MEV / front-running | No public mempool to front-run; risk is **insider** front-running → controls and audit log. | Public mempool sandwiching on-chain. |
| GBP support | Natural (fiat ledger balance). | Requires tokenised GBP. |

**Recommendation: CLOB**, with price-time priority, plus an RFQ/convert UX on top for simple GBP↔SCS conversions. Atomic swaps remain available as a non-custodial alternative for XMR/BTC users.

### 7.3 Atomic swap maker service

- Separate service (like eigenwallet's ASB maker role) that quotes SCS↔XMR/BTC, holds a dedicated hot inventory and hedges against the order book.
- Liveness: persistent swap state machine in durable storage; watchers on each chain; automatic cancel/refund/punish broadcasting with independent redundant nodes; alerting before timelocks expire.
- Refund handling: refunds are protocol-driven, not discretionary; ops runbook for stuck swaps; taker deposits/fees to deter free-option griefing.
- Inventory limits enforced by the signing-zone policy engine, same as any hot wallet.

### 7.4 Custody and key management

- **Tiering**: hot (automated withdrawals, strict caps), warm (policy-gated, multi-approver top-ups of hot), cold (offline, multi-person ceremony). Percentages and caps are a policy decision for SCS; no figures proposed.
- **BTC**: native multisig via descriptors/miniscript (BDK / rust-bitcoin, well-reviewed) for warm/cold; Taproot FROST threshold signing possible later.
- **Zero-trust key management** for all warm/cold and treasury keys: see §7B (D9).
- **SCS / XMR**: Monero-style multisig is less mature (FCMP++ stressnet lists multisig as not functional yet), so prefer: cold = offline air-gapped signer with view-only online wallet (cold-signing workflow); hot/warm = HSM-held or MPC keys. For SCS we control the format, so plan FROST (RFC 9591, https://www.rfc-editor.org/rfc/rfc9591) over ed25519 using an audited implementation (audit scope to be confirmed; no SCS-commissioned audit; e.g. ZF FROST).
- **HSM**: FIPS 140-3 validated HSMs (PKCS#11) for hot/warm policy keys; note many HSMs do not natively support Monero-style key derivation → MPC or offline signer for SCS/XMR.
- **Withdrawal controls**: per-user and global velocity limits, address allow-listing with cool-down, 4-eyes approval above thresholds, automatic circuit breakers on reconciliation mismatch.
- **Proof of reserves**: private reserve proofs (§4) to auditors; avoid public address disclosure that would de-anonymise exchange flows.

### 7.5 GBP rails (architecture only)

- Bank/EMI provider API (sandbox only) offering Faster Payments, named virtual accounts per customer (or payment references), Confirmation of Payee, webhooks for inbound credits.
- Inbound: webhook → idempotent credit event → ledger (pending) → cleared after checks.
- Outbound: withdrawal request → risk + limits → payment instruction via API → status webhooks → ledger finalisation.
- Reconciliation: daily (and intraday) three-way match of bank statement ↔ ledger ↔ client money / safeguarding records; breaks halt withdrawals.
- Regulatory flag: client fiat safeguarding, KYC and transaction monitoring constrain this design (PM to own).

**Sentinel PayCheck integration point (proposed by the Sentinel PM; not yet confirmed by Finnian).** Sentinel PayCheck is SCS's own invoice mandate-fraud detection and dual-control payment approval product (public repo https://github.com/FluffyHorizon1/sentinel-paycheck , v0.9.0: Python backend, TypeScript frontend, PostgreSQL with database-enforced invariants, a C++17 native scorer; per-field AES-256-GCM for bank details; two Ed25519-signed approvals by different people before a signed payment CSV is produced; verified call-back for bank-detail changes; tamper-evident audit chain; log shipping to a SIEM per its OPERATIONS doc). Proposed placement: on the exchange's GBP treasury/back-office side, **between the fiat ledger and the bank-payment step**, gating (a) supplier/vendor payments, (b) large or first-time GBP customer withdrawals to new bank details, and (c) payee/bank-detail changes; its alerts and audit stream feed company monitoring (SecureSeaHorse SIEM). Boundaries: Sentinel **never moves money itself** (a human uploads the signed file to the bank portal), so in this design the automated Faster Payments path stays for routine small withdrawals to already-verified accounts, and anything Sentinel holds is released only via its file. It is **not** crypto AML or transaction monitoring, does not touch SCS/XMR/BTC wallets or the signing zone, and does not replace the exchange's own KYC/transaction-monitoring controls. Open design questions: how the ledger exports a payment request to Sentinel (API vs file), how a Sentinel rejection reverses a pending ledger debit, and whether the human-upload step is acceptable for customer withdrawal SLAs.

### 7.6 Matching engine and ledger

- One deterministic, single-threaded matching engine per market; all inputs pass through a sequencer that assigns monotonic sequence numbers.
- Event-sourced: the append-only event log is the source of truth; order books and balances are projections rebuilt by replay; periodic snapshots.
- Double-entry ledger with integer minor units per asset; every event balances; invariants checked continuously (sum of customer balances ≤ assets held).
- Determinism enables hot-standby replicas, replay testing and forensic audit.

### 7.7 Security boundaries

- Network zones: edge, core, wallet, signing, fiat, admin; default-deny between zones; signing zone has no inbound internet and accepts only structured signing requests.
- Signing-service isolation: policy engine re-validates every request independently of the requesting service.
- Admin access: SSO + hardware keys, just-in-time privileged access, session recording, no standing production access.
- Audit logging: append-only, hash-chained, shipped to separate storage; covers admin actions, key operations, ledger adjustments.
- Separation of proprietary trading/market making from client execution (FCA PS26/11 expects at least functional separation; PS26/11 also permits a platform to admit tokens in which the operator has a financial interest subject to conflict rules — **SCS listing its own coin on its own exchange is a conflict the PM must address**).

### 7.8 Exchange engineering path (to private testnet)

| Step | Scope |
|---|---|
| E0 | Threat model + data model + ledger invariants spec (docs). |
| E1 | Ledger + sequencer + matching engine with deterministic replay tests and property tests. |
| E2 | Wallet services against BTC regtest/signet, XMR testnet/stagenet, SCS private testnet; watch-only + signing zone with software-HSM (SoftHSM) stand-in. |
| E3 | GBP connector against a provider **sandbox** or a local mock; reconciliation jobs. |
| E4 | Atomic swap maker on BTC regtest + XMR stagenet + SCS testnet. |
| E5 | Internal red-team, chaos tests (node loss, chain reorgs, stuck swaps), external review before any further phase. |

---

## 7A. Treasury stabiliser (testnet only)

> D5 (relayed via PM/Mort): a **soft** price floor and buybacks funded from SCS's **GBP** treasury reserves, run through the in-house exchange. The 1.6M genesis pre-mine (§2A.6) is a separate account and is **not** used to defend the floor. **Not a hard peg**: there is no redemption promise, and the floor is explicitly abandoned when its budget runs out. Testnet only: test GBP and test coins, no live funds.

### 7A.1 Mechanism

| Element | Proposal |
|---|---|
| Floor and band | A floor price `P_floor` (GBP per SCS) and a band below it, set by a published rule (e.g. a fraction of a trailing time-weighted average price, reviewed on a fixed schedule) rather than ad hoc. No figures proposed; Finnian sets policy. |
| Resting bids vs triggered buybacks | **Resting bids** (a ladder of visible bids at and below the floor) are simple and transparent but give everyone a free put and a known level to trade against. **Triggered buybacks** (when the TWAP stays below the floor for a set period, buy in small randomised slices up to a daily cap) are harder to game. **Proposal: triggered buybacks with a small resting bid only at the bottom of the band.** |
| Budget limits | A hard total budget (a share of treasury reserves), a daily cap and a per-order cap, all set in the signing policy engine. When the budget is spent the floor stops, with no top-ups without a new two-person approval and public notice. |
| Bought-back coins | **Burn (recommended):** send to a provably unspendable output with a public amount (§2A.5); supply falls verifiably and there is no overhang. **Hold:** keep in treasury cold storage; avoids permanent loss but creates an overhang and a temptation to resell (worse conflict optics). |

### 7A.2 How it runs on the exchange

- A **separate treasury account** that trades through the same public API as any participant: no privileged view of the order book, no fee discounts, no priority.
- Same custody and signing controls as §7.4: treasury wallets in the hot/warm/cold tiers, every crypto move through the signing policy engine with two approvers.
- **GBP funding moves** from SCS reserves into the treasury account go through Sentinel-style dual approval (two Ed25519-signed approvals by different people; Sentinel PayCheck is the proposed gate on GBP payments, §7.5).
- **Information barrier:** the stabiliser runs as a rules-based bot with pre-committed parameters. Exchange operations staff and market-making staff can't see or change its pending orders. Every parameter change is logged in the hash-chained audit log and sent to the SIEM.
- Orders are tagged internally as treasury orders so surveillance can tell them apart from client and market-making flow.

### 7A.3 Transparency

- Published stabiliser rules (floor formula, band, budget caps, burn vs hold) **before** they are used.
- Periodic independent attestation of treasury reserves (GBP and crypto), with a hash of each attestation published.
- Public buyback reports per period: date range, quantity bought, average price, GBP spent, remaining budget, and burn txids so anyone can check burns on-chain.

### 7A.4 Failure modes

| Failure | What happens | Mitigation |
|---|---|---|
| Reserve depletion / death spiral | Sustained selling drains the budget; once the floor visibly fails, confidence drops and selling speeds up | Hard caps, no "defend at all costs", publicly stated exit rule; never call it a peg |
| Front-running a known floor | Traders sell into the floor or buy just above it for a free option | Triggered, randomised buybacks; only a small resting bid; rules that don't reveal exact timing |
| Operator conflict of interest | SCS runs the venue, is the issuer's group, may be market maker, and now trades its own coin | Functional separation, information barriers, independent oversight, full disclosure (PM to assess) |
| Wash-trading optics | Treasury and market-maker trades with each other look like fake volume | Self-trade prevention across all SCS-controlled accounts; exclude treasury trades from published volume stats |
| Manipulation by large holders | Push the price below the floor to force buybacks, then dump | TWAP triggers, daily caps, surveillance alerts |

### 7A.5 Testnet simulation plan

1. **Agent-based simulation** (offline, Python or Rust): noise traders, momentum traders, informed sellers, floor front-runners, a large holder who dumps, wash traders, plus the stabiliser bot.
2. **Scenarios:** steady market, slow bleed, sudden crash, coordinated attack on the floor, budget exhaustion, liquidity drought.
3. **Metrics:** time to budget exhaustion, how long the floor holds, slippage, GBP spent per coin burned, treasury P&L, attacker profit.
4. **Then on the testnet exchange:** the same bots run against the real matching engine with test GBP and test coins, checking that caps, approvals, audit logs and burn proofs behave as designed.
5. **Exit criteria** before any further phase: an attacker can't profit reliably in the sims, budget caps always hold, and every burn is verifiable on-chain.

### 7A.6 Regulatory flag for the PM (not legal advice)

An issuer-run price floor and buybacks of the issuer's own coin, on the issuer's own exchange, raises **market-abuse** questions under the UK Market Abuse Regime for Cryptoassets (FCA PS26/9; local copy `research/ps26-9.txt`): possible market manipulation, and stabiliser plans that may count as inside information. It also raises **own-token conflict-of-interest** questions under PS26/11 (own tokens may be admitted subject to conflict rules; functional separation of proprietary trading from client execution). The design above is built to make those controls possible, not to answer whether the activity is allowed. The PM and counsel own that answer.

---

## 7B. Treasury and key management: zero-trust design (D9)

> Finnian, directly (19:12): treasury and key management follow a **zero-trust network style** design. Design level only; testnet keys only. **Threshold (t-of-n) and key holders are open decisions for Finnian.** Applies to the 1.6M genesis treasury (§2A.6), the stabiliser account (§7A) and exchange warm/cold wallets (§7.4).

| Principle | Design |
|---|---|
| No single trusted holder | Keys never exist whole anywhere. SCS/XMR-style ed25519 keys use **FROST** threshold signing (RFC 9591) with distributed key generation; BTC uses Taproot FROST or descriptor multisig (BDK/rust-bitcoin). Library: an audited FROST implementation (audit scope to be confirmed; no SCS-commissioned audit; e.g. ZF FROST `frost-ed25519` / `frost-secp256k1`). No in-house threshold crypto. |
| Per-request authorisation | Every spend is a signed **spend request** (amount, destination, purpose, ticket id, expiry). A **policy engine** checks it against rules (limits, allow-listed destinations, time windows, velocity, required approvers) before any signer is contacted. Approvals are per request, never standing. |
| Independent re-verification | Each signer node runs its own copy of the policy check and verifies the approvals' signatures itself before producing a share, so a compromised coordinator can't push an unapproved tx. |
| Hardware-backed keys | Each share sealed in an HSM or secure enclave (FIPS 140-3 validated where possible); for ed25519 FROST shares that HSMs can't compute natively, use enclave-isolated signers or HSM-wrapped share storage with in-enclave signing. Approver keys on hardware tokens. |
| Separate signer environments | Signers on separate hosts, ideally separate providers/locations and administrators; no shared credentials; minimal OS images; no inbound internet; one signer offline (air-gapped) for cold/treasury quorums. |
| Mutual authentication | All service-to-service traffic uses **mTLS** with short-lived certificates from an internal CA; signers accept requests only from the coordinator identity and only with a valid policy-engine attestation. No network location is trusted on its own. |
| Least privilege and JIT access | No standing admin access to signers; just-in-time, time-boxed, two-person access with session recording. |
| Audit logging | Every request, approval, policy decision, share produced and broadcast tx goes to a **hash-chained, append-only log**, replicated to separate storage and streamed to the SecureSeaHorse SIEM; alerts on any policy override, failed mTLS, or unusual quorum activity. |
| GBP side | Funding moves in GBP use Sentinel-style dual approval (two Ed25519-signed approvals by different people; Sentinel PayCheck proposed, §7.5). |
| Recovery and rotation | Documented share refresh/resharing (FROST supports changing participants with a new key or refresh protocols; verify library support), lost-share recovery ceremony, and regular rehearsals on testnet. |

Flow (testnet): requester submits spend request → policy engine evaluates → required approvers sign with hardware tokens → coordinator collects t signer shares over mTLS → each signer re-checks policy + approvals → aggregated signature → tx broadcast → full trail in audit log and SIEM.

Open decisions for Finnian: threshold (e.g. 3-of-5 for treasury, lower for hot), who holds shares (people, roles, any external custodian), signer hosting split, and spend limits per tier.

---

## 8. Licence compliance checklist

- Monero (`monero-project/monero`): BSD-3-Clause, "Copyright (c) 2014-2024, The Monero Project", plus CryptoNote (2012-2013) and Boolberry (MIT) notices. If any code is borrowed: retain copyright notice + licence text in source and in binary distribution docs; **do not use "Monero" or contributor names to endorse/promote SCS Coin**.
- monero-oxide crates: MIT — retain notice.
- curve25519-dalek: BSD-3-Clause — retain notice, no endorsement.
- RandomX: BSD-3-Clause.
- xmr-btc-swap / eigenwallet: GPL-3.0 — do not copy into SCS code; design reference only.
- Maintain `THIRD_PARTY_LICENSES` + `cargo-deny` licence allow-list once a repo exists.

---

## 9. Engineering path to a private testnet (chain)

| Milestone | Deliverable | Gate |
|---|---|---|
| M0 (now) | This design pack; decisions from Finnian (§10). | Finnian sign-off. |
| M1 (approved via Mort; repo `FluffyHorizon1/scs-coin` created by Mort) | Rust workspace + CI with `cargo-deny`; crypto wrapper crate around audited libs (audit scope to be confirmed; no SCS-commissioned audit); tx format spec; emission + genesis spec with reference implementation and test vectors matching `research/emission-model.txt`; test vectors from Monero/monero-oxide. | Code review via open PRs; licence check. |
| M2 | Single-node devnet: block production (PoA or trivial PoW), CLSAG + Bulletproofs+ validation, wallet send/receive, view keys. | Property tests, fuzzing of validation, supply-invariant tests. |
| M3 | Multi-node private testnet (local/VPN only): P2P, Dandelion++, Tor transport, RPC (localhost). | Adversarial tests: invalid blocks, double spends, malformed proofs. |
| M4 | Swap-ready features: swap-output type, timelocks, non-malleable txid; SCS↔BTC regtest swap. | External cryptography review of swap design. |
| M5 | Optional: asset-tag + transparent mint/burn prototype (only if stable value chosen). | Independent audit before anything beyond private testnet. |

Test strategy: unit + property tests (proptest), fuzzing (cargo-fuzz) on all deserialisation and validation, differential testing against monero-oxide/Monero test vectors, deterministic simulation of network partitions, continuous supply-invariant checker.

**Out of scope**: mainnet, token issuance, public release or public nodes, real funds, real banking integration, novel cryptographic primitives, FCMP++ before Monero has activated it with published audits.

---

## 10. Decisions

**Recorded (29 Nov 2026):** relayed via the SCS Coin PM and Mort: D1 from-scratch build; D2 conversion between GBP, XMR and BTC; D3 in-house exchange; D4 fully private like Monero (no hybrid view-key mode); D5 no hard peg (resolved), PoW, halving every 957 days, soft treasury stabiliser. From Finnian directly: D6 18M emission-curve target (1.6M genesis pre-mine to the SCS treasury + 16.4M PoW); D7 perpetual tail emission (so supply grows past 18M), and at 22:03 GMT the tail rate **0.3 coins per block** (a 0.6-coin tail was rejected); D8 15 decimal places; D9 zero-trust treasury key management. At 22:02 GMT, Finnian also decided a **15% discount** when paying for SCS products in SCS Coin (design only; see ADR 0007 in this repo). M1 approved (via Mort) and private repo created by Mort.

**Open, for Finnian:**

1. Treasury threshold (t-of-n), share holders and signer hosting (§7B); pre-mine lock/vesting (none, tranches, or cliff).
2. Product-payment discount (15%, decided): eligibility, how it is applied, refunds, VAT, and FCA treatment. Nothing goes live before FCA registration.
3. Confirm range-proof option C (two 64-bit limbs) for 15 decimals. The 120-second block and 689,040-block era are the grid the decided tail height sits on (ADR 0005).
4. Mining: merge-mine with Monero vs a RandomX variant, before any public phase.
5. Stabiliser: floor rule and band, budget caps, and whether bought-back coins are burned (my lean) or held.
6. Swap scope: SCS↔BTC only first (recommended) or also SCS↔XMR (requires SCS scripted-side features).
7. Repo access list (repo now exists; settings and visibility are Finnian's).
8. Budget for external cryptography and security audits (no figure proposed).
9. Confirm Sentinel PayCheck's proposed placement on the GBP payment path and which outbound payments it gates.

## 11. Sources

- Monero repo + LICENSE: https://github.com/monero-project/monero , https://github.com/monero-project/monero/blob/master/LICENSE
- Monero releases (v0.18.5.4, 17 Oct 2026): https://github.com/monero-project/monero/releases
- FCMP++/Carrot stressnet v3.1: https://github.com/seraphis-migration/monero/releases/tag/v0.19.0.0-beta.3.1
- MRL meeting 4 Nov 2026: https://github.com/monero-project/meta/issues/1484
- FCMP++ paper: https://github.com/kayabaNerve/fcmp-plus-plus-paper
- Carrot spec: https://github.com/jeffro256/carrot
- monero-oxide: https://github.com/monero-oxide/monero-oxide
- curve25519-dalek: https://github.com/dalek-cryptography/curve25519-dalek
- RandomX: https://github.com/tevador/RandomX
- Bulletproofs+: https://eprint.iacr.org/2020/735
- Djed: https://eprint.iacr.org/2021/1069
- Zephyr whitepaper / explorer: https://zephyrprotocol.com/docs/zephyr_whitepaper.pdf , https://zeph.network/
- Haven 2021 exploits: https://havenprotocol.org/app/uploads/2021/07/Technical-Overview-of-June-2021-Exploits.pdf
- Haven closure 2024: https://havenprotocol.org/2024/12/12/project-closure-announcement/
- Confidential Assets: https://blockstream.com/bitcoin17-final41.pdf
- Gugger swap paper: https://eprint.iacr.org/2020/1126
- Hoenisch & Soriano del Pino: https://arxiv.org/abs/2101.12332
- MRL-0010 cross-group DLEQ: https://www.getmonero.org/resources/research-lab/pubs/MRL-0010.pdf
- eigenwallet: https://github.com/eigenwallet/core , https://eigenwallet.org/ccs/
- Dandelion++: https://arxiv.org/abs/1805.11060
- Möser et al. traceability: https://arxiv.org/abs/1704.04299
- FROST RFC 9591: https://www.rfc-editor.org/rfc/rfc9591
- FCA PS26/10 stablecoin issuance: https://www.fca.org.uk/publication/policy/ps26-10.pdf
- FCA crypto regime overview: https://www.fca.org.uk/publications/policy-statements/cryptoasset-regime
- FCA PS26/11 regulated cryptoasset activities (local copy: /workspace/scs-coin/research/ps26-11.txt)
- Monero tail emission: https://www.getmonero.org/resources/moneropedia/tail-emission.html
- Bitcoin Cash ASERT difficulty (aserti3-2d): https://upgradespecs.bitcoincashnode.org/2020-11-15-asert/
- Qubic / Monero selfish-mining analysis (Aug 2025): https://shai-deshe.gitbook.io/parallel-thoughts/proof-of-work/the-qubic-minority-report , https://cointelegraph.com/news/monero-qubic-selfish-mining-51-percent-attack
- FCA PS26/9 admissions, disclosures and market abuse (local copy: /workspace/scs-coin/research/ps26-9.txt)
- Sentinel PayCheck (SCS product, read only): https://github.com/FluffyHorizon1/sentinel-paycheck

Flags / uncertainty: FCMP++ timelines are unofficial; Zephyr ratios are a point-in-time explorer read; audit scopes of monero-oxide and FROST implementations not yet reviewed; Carrot's quantum forward-secrecy claims need our own review; Salvium not reviewed in detail.
