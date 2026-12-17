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

The **state digest** hashes the next height, tree size, root, nullifier count, chain digest, and the coinbase queue. Two nodes that applied the same blocks under the same parameters have the same state digest.

## 2. Block rules

A block's ledger effect is a `BlockDelta`: height, spends, ordinary commitments, and coinbase commitments. A spend is a pair, nullifier and anchor. `LedgerState::apply` checks all of it before changing anything:

1. The height is the next height.
2. Every nullifier, commitment, coinbase note and anchor is the canonical encoding for the tree hash. Lookup of a nullifier uses that encoding, so a second encoding of a spent nullifier is not a new spend. The block that carries the second encoding is rejected.
3. Every spend names an anchor, and that anchor is a root the tree had after an earlier block, within the anchor rule. A block cannot anchor to its own new root. An anchor cannot appear without the spend that names it.
4. No nullifier appears twice in the block, and none is already spent.
5. The tree has room for the ordinary commitments and for any coinbase notes that mature in this block. Notes that mature in this block count even when the block itself creates none, so an otherwise empty block at the maturity height can be `TreeFull`. At the prototype depth of 32 that only happens after the tree is already full. Room is not reserved when the coinbase is first queued.

Coinbase and genesis notes are not spendable in the block that creates them. The node puts them in `BlockDelta.coinbase`. This crate cannot tell them from an ordinary commitment: a coinbase left in `commitments` is appended immediately and skips the delay.

They are queued and appended when block `height + coinbase_maturity - 1` is applied, before that block's ordinary commitments. Anchors are earlier roots, so that block cannot spend them. The next block, `height + coinbase_maturity`, is the first that can. With the default of 60, a note mined at `h` is not spendable at `h+59` and is first spendable at `h+60`. Rollback restores the queue.

`coinbase_maturity` defaults to **60** (`PROVISIONAL_COINBASE_MATURITY_BLOCKS`). **That 60 is PROVISIONAL, pending Finnian's decision.** See [consensus parameters](consensus-parameters.md).

A rejected block leaves the state unchanged. Inside this crate, `undo_tip` rolls the tip back exactly, which frees its nullifiers and removes its root from the anchors. Outside the crate the public reorg entry is `rollback_together`, so a header chain and this ledger move together.

The node must still verify each spend's proof against the nullifier and anchor it publishes. That is not built.

## 3. Journal

Every change is checked in memory, written to the journal and flushed, then applied. A rejected block never reaches the file. An acknowledged block survives a crash.

```text
file   = header record*
header = "SCSLDGR\0" | u16 version=2 | u32 body_len | body | [32] header_link
body   = network magic | u16 id_len | tree-hash id | u8 depth
         | u8 has_max_age | u64 max_age | u64 max_reorg_depth
         | u64 coinbase_maturity
record = u32 len | u8 kind | [8] head_tag | payload | [32] link

header_link = SHA3-ds(".../journal/header/v2", header bytes)
head_tag    = SHA3-ds(".../journal/head/v1",   prev_link | len | kind)[..8]
link        = SHA3-ds(".../journal/record/v1", prev_link | len | kind | payload)
```

Kind `1` is a block (delta encoding, then the 32-byte state digest after it). Kind `2` is an undo (height, then the state digest after it). On open the journal is replayed through the same rules, and each stored digest must equal the recomputed one.

| Situation | Result |
| --- | --- |
| File ends mid-record, or the tail is all zeros | Torn write from a crash. Cut off, flushed, and reported in `OpenReport::tail`. |
| A full-length record fails its link, and the bytes after its header are not all zero | `Corrupt { offset }`. The file is not truncated. A bit flip in the last acknowledged block is not dropped. |
| A record before the final one fails its tag or link | `Corrupt { offset }`. The file is not truncated. |
| A partly written final record header contains bytes other than zero | `Corrupt { offset }`. The file is not truncated. Repair is manual: truncate the file to that offset only after checking it against a journal head kept outside the data directory. |
| Header from another network, tree hash or parameter set, including a different `coinbase_maturity` | `HeaderMismatch`. |
| Version-1 file (header domain `.../journal/header/v1`, no maturity field) | The hash chain is checked and the records are replayed under the current rules, including the maturity delay. A version-1 record has no coinbase field, so that replay has an empty coinbase queue and does not compare the stored version-1 state digest. The version-2 image is fsynced to a temporary file, the version-1 bytes are fsynced to `<name>.v1.bak`, and only then is the temporary file renamed over the original and the directory fsynced. A failure before that rename leaves the version-1 file unchanged. A record whose nullifier list and anchor list differ in length is refused. A tampered version-1 header is refused and not rewritten. |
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
7. **Coinbase maturity.** The constructor field defaults to 60. **That default is PROVISIONAL, pending Finnian's decision.** See [consensus parameters](consensus-parameters.md).

## 5. Chain store (PQC M2)

**PROVISIONAL.** Private testnet and local development only. `scs-node` keeps an append-only chain file beside this journal. It uses `std::fs`. It does not use `redb`, `sled`, or another embedded database.

```text
file   = header record*
header = "SCSCHN\0" | u16 version=1 | u32 body_len | body | [32] header_link
record = u32 len | u8 kind | [8] head_tag | payload | [32] link
```

Kind `1` is a block: the encoded block body, the ledger state digest after it, and the provisional cumulative work. Kind `2` is an undo of one block: the removed height, the state digest after the undo, and the work after it. The link is domain-separated SHA3-256 over the previous link, the same shape as the journal, with its own domain strings.

Cumulative work adds `2^(256 - bit_length(target))` per block, and at least 1. **That sum is PROVISIONAL.** It is not a consensus work formula.

A block is durable only when both files have it. The chain record is written first, then the journal. Disconnect moves the chain, the in-memory ledger, and the journal through `rollback_together_with_store`, then records the same undos in the chain file. Replaying a file applies the chain records to the header chain. The journal replays itself. The two tips must agree.

| Situation | Result |
| --- | --- |
| File ends mid-record, or the tail is all zeros | Torn write. Cut off and replayed. |
| A full record fails its link | `Corrupt`. The file is not truncated. |
| Chain file has a block the journal does not | Uncommitted tail. Cut back to the journal tip. Pre-block. |
| Journal tip and chain tip digests differ, and the extra records are not a suffix of the chain | Refused. The node does not start. |
| Both files empty | Genesis is written. |
