# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only.

## Proof-of-work byte order (B-N5)

The proof-of-work comparison reads the RandomX hash as a little-endian 256-bit integer and accepts it when it is at most the target (`le-at-most`, `scs_node::meets_target`). **This is PROVISIONAL, pending Finnian's decision on B-N5.** The miner does not keep a second comparison. A job or a devnet config that names another order, including `be-at-most`, is refused. The devnet sample [`devnet/scs-devnet.toml`](../devnet/scs-devnet.toml) sets `le-at-most` and the node refuses to start if the field is missing or is anything else. That is not a consensus default hiding in the header: every process on one devnet must be given the same value.

## RandomX key rotation

`RANDOMX_TESTNET_KEY` (`scs-testnet-v1`) does not rotate. **Whether it should, and on what interval, is Finnian's call.** Monero rotates every 2,048 blocks. This testnet does not copy that schedule. The devnet uses that same key.

## Devnet scaffolding

These are local values so one node can run. They are not consensus parameters and not mainnet defaults. Nothing here authorises a mainnet, a release, a tag, or a change to repository settings.

| | Topic | What the devnet does meanwhile |
| --- | --- | --- |
| B-N6 | Note-tree hash, tree depth, anchor age, and reorg depth | Header-chain rollback and shielded-ledger rollback share one depth (`rollback_together` / `DevnetState::rollback`). A failure restores both, so they cannot drift. `devnet_only` and [`devnet/scs-devnet.toml`](../devnet/scs-devnet.toml) still set no depth. The `scs-devnet` process uses tree depth 32, the prototype circuit's depth, and a SHA3 stand-in (`ProvisionalDevnetTree`), not the circuit hash. **PROVISIONAL, pending Finnian's decision on B-N6.** Anchor age still has no `Default`. |
| | Naming | No default added. |
| | Keystore policy | No default added. The wallet keystore is unchanged. |
| | Treasury ceremony | No default added. Genesis still uses the existing testnet placeholder treasury record. |
| | Audits | No default added. Nothing here is audited. |
| | Required checks | No default added. CI is unchanged. |
| | 21M supply | No default added. The schedule stays the existing 18,000,000 curve target and the 0.3-coin tail. |
| | Legal review | No default added. |
| | 15% product-payment discount | No default added. It stays design-only. |

1. **Header layout.** Version 1 is 118 bytes: version `u16`, height `u64`, parent block id `[32]`, timestamp `u64`, target `[32]` big-endian, nonce `u32` little-endian at offset 82, transaction root `[32]`. A different header would be a new version.

2. **Block id.** Domain-separated SHA3-256 of the header bytes (`scs-coin/testnet/devnet-block-id/v1`). It is not the RandomX output. Proof of work is RandomX over the same bytes, compared by `meets_target`.

3. **Coinbase placeholders.** The public amount follows the existing emission schedule, including the pre-mine at height 0. The one-time key starts with the bytes `DEVNETCB` and the height. The commitment, the encrypted-amount field and the transaction public key are a domain-separated SHA3 mark, not keys and not a shielded note. The blinding is the canonical scalar 1 so the version-1 codec accepts the transaction.

4. **Genesis is not mined.** The process builds it. Its target is `U256::MAX`, the existing testnet trivial target.

5. **Listen address.** `127.0.0.1:18332` when the config omits `listen`. Any address that is not loopback is refused. Each request's `Host` must be `127.0.0.1`, `localhost`, or `::1`. A port on that header, when present, must be the bound port. A public name is refused, including one that rebinds to loopback.

6. **Genesis timestamp.** A multi-node config must set `genesis_timestamp`. The process clock is used only when `single_node = true`, and when `scs-devnet` is started with no config file (that binary is the single-node runner). `genesis_id` is the genesis block id. Two processes with the same timestamp derive the same id. A different timestamp derives a different id. PQC M2-0b.

7. **Transaction root.** Header v1 still stores one 32-byte `tx_root`. PQC M2 writes **tx_root v2**: a domain-separated SHA3-256 Merkle root over the coinbase txid and the ordered shielded-transaction txids (`scs-coin/testnet/devnet-tx-root/v2`). **PROVISIONAL, pending Finnian's decision on B-N19.** The v1 tag (`scs-coin/testnet/devnet-tx-root/v1`) is the earlier flat hash of the coinbase leaf. New blocks do not write it.

8. **Where RandomX runs.** `scs-node` does not link RandomX or CMake. It recomputes a header's proof-of-work hash through `HeaderHasher` after the cheap header checks, and it does not take a caller-supplied hash. `scs-miner` depends on `scs-node` and implements that trait with RandomX. `/submit` has a five-second deadline and does not hash after it. The devnet binary is `scs-devnet` in that crate.

9. **Reorg depth.** The public reorg entry is `rollback_together` / `DevnetState::rollback`. `Chain::rollback` is crate-private: it refuses to move the tip unless `with_reorg_depth` named a limit, and it will not roll back further than that limit or past genesis. That call restores the `SupplyLedger` snapshot stored with the tip. `SupplyLedger` has no undo method. `LedgerState::undo_tip` is crate-private. Two different limits move neither side. That pairing is not a consensus rule. Coinbase maturity stays the provisional 60 (`PROVISIONAL_COINBASE_MATURITY_BLOCKS`); a test may pass a smaller `LedgerParams::coinbase_maturity`.

10. **Block body.** A devnet block is a version-1 header, the devnet coinbase, and shielded transactions that carry nullifiers, anchors, and note commitments. The encoded body must be at most **4,194,304** bytes. Proofs are not checked. **PROVISIONAL, pending Finnian's decision on B-N19.** See `docs/specs/tx-format.md`.

11. **Chain store.** The devnet chain is an append-only file next to the ledger journal (`std::fs`, no embedded database). A torn tail is cut off. A chain record the journal does not have is cut off. A digest mismatch that is not that suffix refuses to start. Cumulative work is provisional. **PROVISIONAL, PQC M2.** See `docs/specs/ledger-storage.md`.

12. **Peer transport.** `scs-p2p` is tokio, not libp2p (**B-N14, PROVISIONAL**). The devnet session is plaintext, with a `Transport` seam (**B-N15, PROVISIONAL**). Loopback only unless `allow_private_lan` (**B-N16, PROVISIONAL**). No `Addr` message (**B-N17, PROVISIONAL**). Block cap 4,194,304 (**B-N19, PROVISIONAL**). Default port `127.0.0.1:18340` (**B-N22, PROVISIONAL**). **B-N20, B-N21, and B-N23 are PROVISIONAL and have no value.** See `docs/adr/0012-p2p-transport.md`.

13. **Headers-first sync (PQC M2-2).** A header is checked in cost order, and `HeaderHasher` runs only after the ASERT target matches. **B-N5** stays `le-at-most`. Fork choice is most cumulative work, `floor(2^256 / (target + 1))`, and a tie keeps the first-seen tip (**B-N18, PROVISIONAL**). A reorg goes through `rollback_together` / `rollback_together_with_store`. A fork deeper than the configured depth is refused, logged, and flagged on `GET /status` (**B-N6, PROVISIONAL**). The download window is 16 blocks in flight and 4 per peer (**PROVISIONAL**). The orphan pool holds at most 32 bodies, 16 MiB, and 4 from one peer (**PROVISIONAL**). See `docs/adr/0013-headers-first-sync.md`.

14. **Block relay (PQC M2-3).** A new best-chain tip is announced as `Inv(Block, id)`. **PROVISIONAL.** Known inventory is 4,096 ids per peer. The recently-rejected cache is 4,096 ids and stores only failures the header commits to (bad proof of work, bad header fields, or a consensus failure of a body whose `tx_root` matches). A body that does not match its header is not cached and does not mark the header invalid. The per-peer proof-of-work budget is 1,024 hashes in a burst, refilling 8 per second. **PROVISIONAL.** Compact blocks (BIP-152 style) are out of scope. `devnet_params_digest` in the handshake complements `genesis_id` and does not replace it. See `docs/adr/0014-block-relay.md`.
