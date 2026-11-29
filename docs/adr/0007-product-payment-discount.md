# ADR 0007: 15% discount when paying for SCS products in SCS Coin

- Status: Accepted as a design decision. Not implemented. Nothing in this decision is live.
- Date: 2026-11-29 (22:02 GMT)
- Decision: Finnian, directly
- Backlog: [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13)

## Context

SCS Coin is a private testnet design. Secured Cyber Solutions also sells its own products. Finnian decided that paying for those products in SCS Coin should cost less than paying another way. That is a commercial utility of the coin. It is not a consensus rule, not a peg, and not an on-chain script.

Using the coin to pay for goods makes it a means of payment. That raises questions under the UK financial-promotions and cryptoasset regime that this repository does not answer. VAT treatment is a tax question. This ADR is not legal advice and not tax advice.

The chain, the wallet, and the exchange described elsewhere do not know about invoices. No checkout, invoice, or payment code is in scope for this repository.

## Decision

A buyer who pays for an SCS product in SCS Coin receives a **15% discount**, applied at checkout or on the invoice.

This is design only:

- No service in this repository implements the discount.
- No price, invoice, or product catalogue is added.
- Nothing goes live before FCA registration. Testnet coins are not a way to pay for real products.

The chain does not encode the discount. A later billing system, if one is built outside this phase, would apply it off chain.

## Open

The decision is the rate and the fact of the discount. The spec is not written. The open rows below are tracked in [#13](https://github.com/FluffyHorizon1/scs-coin/issues/13).

| Topic | What is unset |
|---|---|
| Eligibility | Which products, which buyers, and whether any testnet stand-in exists. |
| How the 15% is applied | A lower invoice price, a credit, or some other reduction. The base the percentage multiplies is unset. |
| Refunds | Whether a refund uses the discounted amount or the pre-discount amount, and whether it is paid in SCS Coin or in GBP. |
| VAT | How the discount interacts with VAT. Open. Not decided here. |
| FCA | Paying with the coin makes it a means of payment. Whether that activity is permitted, and what registration it needs, is open. The PM and counsel own that question. Live use waits for FCA registration. |

## Consequences

- Architecture describes the discount as a company-side commercial rule ([architecture](../architecture.md)). Consensus, the transaction format, and the treasury stabiliser do not change.
- A future implementation has to close the open rows above before it charges anyone. Closing them is a later decision, not a coding task on this branch.
- Describing the discount in a testnet document is not an offer to sell products and is not a financial promotion.
