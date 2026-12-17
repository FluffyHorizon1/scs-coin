# Devnet runbook

**Private testnet and local development only. Not audited.** No mainnet exists. Testnet coins have no value. This note does not authorise a launch, a tag, a release, or a change to repository settings.

The single-node process is `scs-devnet`. It listens on loopback. Without `--data-dir` the chain stays in memory and is dropped on exit. `--data-dir` (or `data_dir` in the config) writes the chain file and the ledger journal from PQC M2-0c. RandomX stays in that binary. `scs-node` does not link RandomX, `randomx-rs`, or CMake.

When `p2p_listen` is set, `scs-devnet` attaches `ChainSync`. `POST /submit` and inbound blocks connect through that sync, persist when a data directory is set, and a new best tip is announced as `Inv(Block, id)`. The version handshake checks `genesis_id` and `devnet_params_digest`. The digest complements the genesis id: it binds the provisional devnet parameters, and it does not replace `genesis_id`. A peer must match both.

## Memory

A local Rust build of this workspace is heavy. RandomX's light-mode cache is 256 MiB, and a parallel compile can use much more.

- Set `CARGO_BUILD_JOBS=2` (or pass `-j 2`).
- Run one heavy `cargo build` or `cargo test` at a time.
- Before starting one, `free -m` should show at least 3 GB free.

## Build and run

From the repository root:

```bash
export CARGO_BUILD_JOBS=2
cargo build -p scs-miner --bin scs-devnet
```

Leave a node on the sample port:

```bash
cargo run -p scs-miner --bin scs-devnet -- --config devnet/scs-devnet.toml
```

The same process, one shot, through the smoke script:

```bash
scripts/devnet.sh
```

`scripts/devnet.sh` builds the binary, binds `127.0.0.1` on a free port, fetches `/template`, submits that header, and checks that the tip is height 1 with `hash_compare=le-at-most`. The config's `listen` line, when set, must be loopback. A public address is refused. Each request's `Host` must be `127.0.0.1`, `localhost`, or `::1`.

Flags (`scs-devnet --help`):

| Flag | Meaning |
| --- | --- |
| `--config PATH` | TOML file. The sample is `devnet/scs-devnet.toml`. `network` must be `scs-testnet-1`. |
| `--hash-compare le-at-most` | Required, on the command line or in the config. There is no other order and no default. |
| `--listen ADDR` | Loopback only. Defaults to `127.0.0.1:18332`. |
| `--genesis-timestamp SECONDS` | Unix time of the genesis header. Omitted, the process clock is used. Two starts at different times do not share a chain. |
| `--data-dir PATH` | Chain file and ledger journal. Also `data_dir` in the config. Absent, the chain is only in memory. |

Routes: `GET /template`, `POST /submit`, `POST /spend`, `GET /tip`. The listener is one thread and takes one connection at a time. A client that connects and stalls holds that thread until the request budget ends, so every other request waits. The budget is 5 seconds, the same deadline `/submit` uses before it refuses to hash.

`POST /spend` takes `nullifier = "<64 hex>"` and `anchor = "<64 hex>"`. A non-canonical nullifier is HTTP 400 and the body contains `non-canonical`. The shielded listener also checks the anchor, and a coinbase root that does not exist until maturity, through the wired ledger. That check does not apply the spend, so the chain tip and the ledger height stay where they were.

The process also keeps a shielded ledger. Each accepted header applies an empty ledger block at that height, so the header tip and the ledger stay together. The devnet coinbase is still a placeholder and is not inserted as a note. Rollback is not on the socket. In-process callers use `DevnetState::rollback`, which uses one depth for the chain and the ledger. A journal-backed caller uses `scs_node::shielded::rollback_together_with_store`, which moves the chain, the in-memory ledger, and the on-disk journal together, or none of them. Two or more blocks are one journal record, flushed once. Reopen replays the whole reorg, or, when that record is torn, none of it. A chain and a ledger opened with two different depths are refused and neither moves. **That shared depth is PROVISIONAL, pending Finnian's decision on B-N6.**

## Fast tests

These do not build a RandomX cache. The integration tests use a fixed header hash. The devnet target is the existing trivial testnet target, so that hash meets it.

```bash
export CARGO_BUILD_JOBS=2
cargo test -p scs-node --test devnet_e2e --test devnet_adversarial -- --test-threads=8
```

- `devnet_e2e` mines through the loopback hand-off at maturity 2, and runs the same coinbase-spend path at the default maturity of 60, including a rollback that puts the chain, the issued supply, and the ledger back together.
- `devnet_adversarial` covers a double spend, a non-canonical nullifier alias, a bad anchor, an immature coinbase, a torn journal tail, the coinbase fee rule, and a competing chain rolled back under the shared depth.

`scripts/devnet.sh` is the binary smoke. It does build the RandomX cache. Use it when you want the real hasher, not on every edit.

## Provisional parameters

None of these is a mainnet parameter. Finnian has not signed them. `docs/follow-ups.md` is the decision list. This table is the devnet's current stand-in.

| Item | What the devnet does now | Waiting on |
| --- | --- | --- |
| Coinbase maturity | `PROVISIONAL_COINBASE_MATURITY_BLOCKS` is 60. A note created at height `h` is first spendable at `h + 60`. Tests may pass 2. | Finnian, tracked from #28 |
| Hash-target compare | Little-endian integer compare, `le-at-most`. A hash equal to the target meets it. `be-at-most` is refused. | **B-N5** |
| Tree hash, depth, anchor, reorg depth | Header-chain and shielded-ledger rollback share one depth. `ChainParams::devnet_only` leaves the depth unnamed. The `scs-devnet` process uses depth 10 (**B-N6 PROVISIONAL**) so two racing miners can reconverge. The note tree is depth 32 with `ProvisionalDevnetTree`, a SHA3 stand-in. Anchor age has no default. | **B-N6** |
| Keystore and spend-seed expansion | Keystore is Argon2id and XChaCha20-Poly1305 (Finnian, 10 Dec 2026). `expand` samples `sk` with SHAKE256. `nk` is Poseidon2 `H(sk ‖ TAG_NK ‖ 0^7)`. The incoming ML-KEM-768 seed is the only receive key. | **B-N7** |
| Coinbase fee rule | `emission.md` says subsidy plus fees. `tx-format.md` and ADR 0005 say subsidy alone. `SupplyLedger::new` uses subsidy plus fees. `resume` is given the rule the node started with. | #42 |
| ML-KEM note encryption | ML-KEM-768 establishes the shared secret. The KDF is SHAKE256, the AEAD is XChaCha20-Poly1305, and the associated data is the ciphertext, the note commitment, a `u16le` length, the network id, and the version byte. `scan_outputs` returns each hit with its output index. | #45 |
| RandomX key | `scs-testnet-v1`. It does not rotate. | Finnian, on whether it should rotate and on what interval |

## Disclaimer

Testnet and devnet only. The design is not audited. Nothing here is a mainnet parameter, a release, or a claim of security.
