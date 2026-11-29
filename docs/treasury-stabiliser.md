# Treasury stabiliser

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

The stabiliser is a soft bid for SCS Coin, funded from SCS's **GBP** reserves, running through the in-house exchange. It is decision D5. It is not a peg and not a redemption promise ([ADR 0003](adr/0003-no-hard-peg.md)). When its budget is gone, the floor stops.

The 1,600,000 genesis pre-mine ([ADR 0004](adr/0004-emission-target-and-premine.md)) is a different account. Those coins are not sold to defend a price and are not the stabiliser's inventory.

No floor price, band width, or budget figure is set in this document. Finnian sets policy. Inventing a number here would pretend that a testnet sketch is a market commitment.

## 1. Mechanism

| Element | Rule |
|---|---|
| Floor and band | A floor `P_floor` in GBP per SCS, and a band under it, set by a published rule (a stated fraction of a trailing average, reviewed on a fixed calendar). The rule is published before it is used. The inputs to the rule are not in this pack. |
| How it buys | Resting bids at a known floor hand everyone a free option. Triggered buybacks (the average stays under the floor for a defined time; then small randomised clips, under a daily cap) are harder to lean on. **Proposal:** triggered buybacks, plus a small resting bid only at the bottom of the band. This remains a proposal until Finnian adopts the rule. |
| Budget | A total budget (a share of GBP reserves), a daily cap, and a per-order cap, all enforced in the signing policy engine. When the budget is spent, the floor stops. Topping it up takes a fresh two-person approval and a public notice on the testnet's own record. There is no silent refill. |
| Coins bought | **Burn, as the recommendation:** pay them to a provably unspendable output with a public amount, as the transaction spec defines, so issued supply falls and anyone can check. **Hold** is the alternative: cold storage, no permanent reduction, and an inventory that can be sold later. Hold is worse for conflict optics. The choice is open. The format supports burn either way. |

## 2. How it sits on the exchange

- The stabiliser uses a **separate treasury account** and the same public API as any other participant. No private view of the book, no fee discount, and no queue priority.
- Crypto movements use the same hot, warm, and cold tiers and the same signing policy as other exchange wallets, including two approvers. See [exchange custody](exchange.md#5-custody-and-zero-trust-keys).
- GBP that moves from SCS reserves into that account goes through dual approval: two Ed25519 signatures from two people. Sentinel PayCheck is the **proposed** gate for that payment, not a confirmed one. See the exchange document.
- The process is a rules bot with parameters committed in advance. Exchange operations staff and any market-making staff cannot read or edit its pending orders. Every parameter change is appended to the hash-chained audit log and sent to the SIEM.
- Orders are tagged inside the exchange as treasury orders so surveillance can separate them from customer flow and from market-making flow. The tag is an internal ledger field. It is not an on-chain marker on ordinary transfers. Burns, if used, are public on purpose.

## 3. What is published

Before a rule is switched on, publish the floor formula, the band, the caps, and the burn-or-hold choice.

Periodically, an independent attestation of the treasury's GBP and coin balances, with a hash of the attestation recorded where operators can point at it.

Per period, a buyback report: date range, quantity bought, average price, GBP spent, budget left, and burn transaction ids when the burn path is the one in force. The ids are the non-malleable ids from the transaction spec, so a reader can find the public burn.

Testnet reports use test GBP and test coins. They are not a financial promotion.

## 4. Failure modes

| Failure | What it looks like | What the design does about it |
|---|---|---|
| Reserves run out | Selling continues, the floor visibly stops, and further selling can speed up. | Hard caps. No rule of the form "defend at any cost". The published exit is "the budget ended". Never describe the floor as a peg. |
| Trading the known floor | Sellers hit the bid, or buyers sit just above it, because the level is an option. | Randomised triggered clips. Only a small resting bid. The published rule must not announce the exact clip time. |
| Operator conflict | SCS would be running the venue, sponsoring the stabiliser, and possibly market-making the same coin. | Separate duties, an information barrier, independent oversight, and disclosure. Whether that is sufficient is a regulatory question for the PM and counsel. This document does not answer it. |
| Wash-trade appearance | Treasury and a market-maker account trade with each other and print volume. | Self-trade prevention across SCS-controlled accounts. Treasury trades are excluded from any published volume figure. |
| Forcing the bid | A large holder pushes the price through the floor to make the bot buy, then sells. | A trailing-average trigger, a daily cap, and a surveillance alert. |

## 5. Testnet simulation, before any wider phase

1. An offline agent simulation: noise, momentum, informed sellers, floor front-runners, a large holder who sells, wash-trade attempts, and the stabiliser bot.
2. Scenarios: a quiet market, a slow decline, a gap down, a coordinated push through the floor, an empty budget, and an empty book.
3. Metrics: time to an empty budget, how long the floor still prints, slippage, GBP spent per coin burned, treasury result, and whether an attacker shows a reliable profit.
4. The same bots against the testnet matching engine, with test GBP and test coins, checking caps, approvals, the audit log, and burn proofs.
5. Exit before any further phase: the simulations do not show a reliable attacker profit, the caps hold, and every burn checks on chain.

## 6. Regulatory flag

An issuer-group bid for the issuer's coin, on the issuer's venue, raises market-abuse and own-token conflict questions under the UK regime the design input names (FCA PS26/9 and PS26/11). Local copies of those papers cited by TECH-INPUT are **not in this repo**. This section is a flag for the PM. It is not legal advice, and it is not a conclusion that the activity is permitted. The design only tries to make separation, logs, and disclosure possible.

## 7. Out of scope

Live GBP, a real bank, a production matching engine, and any use of the genesis pre-mine as bid inventory.
