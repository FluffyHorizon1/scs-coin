# Ledger state and storage

**Private testnet and local use only. Not audited.** No mainnet. This describes `crates/scs-ledger`, the shielded-pool state that [ADR 0010](../adr/0010-pq-transaction-model.md) (draft PR #23) implies: note commitments in a Merkle tree, and a nullifier per spend.

## 1. State

| Part | Content |
| --- | --- |
| Commitment tree | Fixed depth, filled left to right, empty leaves hold the hasher's empty value. Kept as one node per level, so append and root are `O(depth)`. |
| Nullifier set | Every nullifier ever published. |
| Anchors | The tree root after each block, with the first and last height it held. |
| Chain digest | `SHA3-ds(chain, previous ‖ SHA3-ds(block-delta, encoding))`, starting from a digest of the parameters and the tree-hash id. |
| Undo records | The last `max_reorg_depth` blocks' nullifiers, tree frontier and prior digests. |

The **state digest** hashes the next height, tree size, root, nullifier count and chain digest. Two nodes that applied the same blocks under the same parameters have the same state digest.

## 2. Block rules

A block's ledger effect is a `BlockDelta`: height, spends, and new commitments (coinbase and genesis included). A spend is a pair, nullifier and anchor. `LedgerState::apply` checks all of it before changing anything:

1. The height is the next height.
2. Every nullifier, commitment and anchor is the canonical encoding for the tree hash. Lookup of a nullifier uses that encoding, so a second encoding of a spent nullifier is not a new spend. The block that carries the second encoding is rejected.
3. Every spend names an anchor, and that anchor is a root the tree had after an earlier block, within the anchor rule. A block cannot anchor to its own new root. An anchor cannot appear without the spend that names it.
4. No nullifier appears twice in the block, and none is already spent.
5. The tree has room for every commitment.

A rejected block leaves the state unchanged. `undo_tip` rolls back the tip exactly, which frees its nullifiers and removes its root from the anchors.

The node must still verify each spend's proof against the nullifier and anchor it publishes. That is not built.

## 3. Journal

Every change is checked in memory, written to the journal and flushed, then applied. A rejected block never reaches the file. An acknowledged block survives a crash.

```text
file   = header record*
header = "SCSLDGR\0" | u16 version=1 | u32 body_len | body | [32] header_link
body   = network magic | u16 id_len | tree-hash id | u8 depth
         | u8 has_max_age | u64 max_age | u64 max_reorg_depth
record = u32 len | u8 kind | [8] head_tag | payload | [32] link

header_link = SHA3-ds(".../journal/header/v1", header bytes)
head_tag    = SHA3-ds(".../journal/head/v1",   prev_link | len | kind)[..8]
link        = SHA3-ds(".../journal/record/v1", prev_link | len | kind | payload)
```

Kind `1` is a block (delta encoding, then the 32-byte state digest after it). Kind `2` is an undo (height, then the state digest after it). On open the journal is replayed through the same rules, and each stored digest must equal the recomputed one.

A version-1 block record still stores a nullifier list and an anchor list. Replay zips them by index into spends. Equal lengths are paired. Unequal lengths are rejected and are not applied. A journal written before that pairing, with the same number of nullifiers and anchors, is read as if each nullifier named the anchor at the same index. Private testnet journals are not carried across this change.

| Situation | Result |
| --- | --- |
| File ends mid-record, or the final record fails its link, or the tail is all zeros | Torn write from a crash. Cut off, flushed, and reported in `OpenReport::tail`. |
| A record before the final one fails its tag or link | `Corrupt { offset }`. The file is not truncated. |
| Header from another network, tree hash or parameter set | `HeaderMismatch`. |
| Replay gives a different state digest | `DigestMismatch { height }`. |
| Another process has the file open | `Locked` (exclusive OS file lock). |
| A write fails part-way | The partial record is cut off. If that fails too, the journal refuses further writes until reopened. |

**Limits.** Anyone who can write the data directory can rewrite the whole journal and recompute every link. The journal head (`LedgerStore::journal_head`) commits to every record, so tampering is evident only against a head value kept elsewhere. Snapshots, compaction, and the storage engine (LMDB or redb in the architecture) are later work. The journal grows without bound.

## 4. Open decisions

These are constructor parameters with no default.

1. **Tree hash.** Must match the circuit. Poseidon2 or a conservative hash is open (ADR 0010).
2. **Tree depth.** The prototype circuit uses 32.
3. **Anchor rule.** Any earlier root (Zcash) or the last `n` blocks.
4. **Reorg depth.** How many blocks can be rolled back.
5. **Header commitment.** Whether block headers commit to the tree root, nullifier set or state digest, which would let nodes check each other's state and anchor the journal head.
6. **Head anchoring.** Whether the node signs its journal head with its ML-DSA-65 identity key.
