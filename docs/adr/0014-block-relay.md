# ADR 0014: Block relay by inventory

**Private testnet only. PQC M2-3. Not a mainnet network.**

A block is announced with `Inv(Block, id)` after it has been validated and connected as the best-chain tip. A peer that does not have it asks with `GetData(Block, id)` and receives `Block`. The announcement is not sent back to the peer that provided the block, not sent to a peer already known to have that id, and not sent for a side branch that did not become the tip.

**PROVISIONAL.** Each peer remembers 4,096 block ids. The node remembers 4,096 recently rejected ids. Rejection is only for a failure the header commits to: invalid proof of work, an invalid header field, or a consensus failure of a body whose `tx_root` matches. A body that does not match `tx_root`, size, or coinbase is dropped and the honest header stays usable. One proof-of-work budget, 1,024 hashes in a burst and 8 restored per second, is spent before `HeaderHasher`.

Compact blocks in the BIP-152 style are out of scope.

`devnet_params_digest` in the version handshake complements `genesis_id`. It does not replace it. Peers must match both.

The chain may live in memory or in the PQC M2-0c chain file and ledger journal. A reorg of the stored chain goes through `rollback_together_with_store`. Connected blocks are written to both files together.
