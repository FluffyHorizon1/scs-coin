# ADR 0013: Headers-first initial block download

**Status: PROVISIONAL. Private testnet and local development only.** No mainnet, no token issuance, no public release. PQC M2-2. Finnian has not closed B-N5, B-N6, or B-N18.

## Context

Two devnet processes need to catch up without downloading a block body before its header is valid. The node crate must stay free of tokio and RandomX. Reorgs must keep the header chain, the shielded ledger, and the chain store on one tip.

## Decision

`scs-node::sync` holds the header tree, the block locator, the orphan pool, and the reorg planner. It is generic over `HeaderHasher` and does not open a socket. `scs-p2p::sync` turns that into `GetHeaders` / `Headers` and `GetData(Block)` / `Block`, with a moving download window.

A header is rejected in this order, and the hasher is not called until the last step: decode and size, version, parent known, height is the parent's plus one, timestamp past median time and inside the future limit, target equal to the ASERT target, then proof of work. **B-N5, PROVISIONAL.** The compare is `le-at-most` (`meets_target`). There is no other order.

**B-N18, PROVISIONAL.** The work of a block is `floor(2^256 / (target + 1))`. The tip is the header with the most cumulative work. A tie keeps the first header that reached that work.

**B-N6, PROVISIONAL.** The reorg depth is the depth the chain was opened with. `devnet_only` still sets none. A heavier fork within that depth rolls back through `rollback_together` or `rollback_together_with_store`, then connects the new branch in height order. If a block on the new branch fails, the same entry restores the old tip and the failing block is marked so the branch is not tried again. A deeper fork is logged, flagged `reorg_refused` on `GET /status`, and the old tip stays.

The download window is 16 blocks in flight and 4 per peer. A request that outlives its timeout is assigned to another peer. **PROVISIONAL.**

An orphan body, whose header is not known yet, is kept up to 32 bodies, 16 MiB, and 4 from one peer, and the node asks that peer for headers. **PROVISIONAL.**

The phase is `Idle`, then `HeadersSync`, then `BlocksSync`, then `Synced`, on `GET /status`.

## Consequences

RandomX stays behind `HeaderHasher` in `scs-miner`. A test hasher that counts calls can show a bad target or timestamp never reaches it. The chain file and the ledger journal move only through the joint rollback, so a failed side chain does not leave them on different tips.
