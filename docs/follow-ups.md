# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only.

## Coinbase and fees

`emission.md` and `docs/specs/consensus-parameters.md` say the public coinbase is the scheduled subsidy plus the block's fees. `docs/specs/tx-format.md` and ADR 0005 say the public amount is the subsidy alone, and that how fees reach the miner is open.

**This conflict is PROVISIONAL, pending Finnian's decision.** `SupplyLedger` takes [`CoinbaseFeeRule`](../crates/scs-node/src/supply.rs): `SubsidyPlusFees` (the default, matching `emission.md`) or `SubsidyOnly` (matching `tx-format.md`). Neither reading is frozen. `SubsidyOnly` does not say where the fees go. They are not minted and they are not burned. That is the open question of how fees reach the miner.
