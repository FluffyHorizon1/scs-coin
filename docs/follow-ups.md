# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only.

## Coinbase maturity

`COINBASE_MATURITY_BLOCKS` is **60**. **This is PROVISIONAL, pending Finnian's decision.**

The ledger enforces the delay as the consensus parameter `LedgerParams::coinbase_maturity`, and that parameter defaults to 60. A coinbase or genesis note created at height `h` enters the tree in block `h + maturity - 1` and is first spendable in block `h + maturity`. With 60, that is not spendable at `h+59` and first spendable at `h+60`. The node must place those notes in `BlockDelta.coinbase`; the ledger cannot tell them from an ordinary commitment. Rollback restores the queue. The journal header is version 2 and records the parameter, so two delays do not open each other's files.

`docs/specs/consensus-parameters.md` states 60 blocks. `docs/specs/tx-format.md` still says the window is pending and must not be copied in as accepted. Those two documents disagree. The code follows the consensus-parameters figure as a provisional default until Finnian decides.
