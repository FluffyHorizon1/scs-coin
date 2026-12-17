# Follow-ups

**Private testnet and local development only.** This file lists decisions that are still Finnian's, and every devnet-only value the code uses so a single node can run before those decisions are made. A value in the sample config or in a constructor named `devnet_only` is not a consensus parameter and not a mainnet default.

Nothing here authorises a mainnet, a release, a tag, or a change to repository settings.

## Open decisions

These stay with Finnian. The code does not pick them.

| | Topic | What the devnet does meanwhile |
| --- | --- | --- |
| B-N5 | How a RandomX hash is compared with the target | **PROVISIONAL, pending Finnian's decision on B-N5.** No consensus default in code. [`devnet/scs-devnet.toml`](../devnet/scs-devnet.toml) sets `le-at-most` (the little-endian compare) and labels it devnet-only. `be-at-most` is still implemented so a devnet can try the other reading. A hash equal to the target meets it. The rule is not written into the header: every process on one devnet must be given the same value, or they will split. |
| B-N6 | Note-tree hash, tree depth, anchor age, and reorg depth | Not used by the devnet chain yet. `scs-ledger` still takes them as parameters and has no `Default`. |
| | Naming | No default added. |
| | Merge-mining with Monero, or standalone RandomX, and RandomX key rotation | **Finnian's call.** No default added. The devnet uses the existing private-testnet RandomX key `scs-testnet-v1` and does not rotate it. |
| | Keystore policy | No default added. The wallet keystore is unchanged. |
| | Treasury ceremony | No default added. Genesis still uses the existing testnet placeholder treasury record. |
| | Audits | No default added. Nothing here is audited. |
| | Required checks | No default added. CI is unchanged. |
| | 21M supply | No default added. The schedule stays the existing 18,000,000 curve target and the 0.3-coin tail. |
| | Legal review | No default added. |
| | 15% product-payment discount | No default added. It stays design-only. |

B-N1 through B-N13 are the open set those rows belong to. This file does not invent numbers for the rows the devnet work did not have to name. B-N5 and B-N6 are the ids the devnet work was given.

## Devnet-only choices in the node

Each of these is a local scaffolding value. Finnian has not signed it.

1. **Hash compare (B-N5).** `le-at-most` in `devnet/scs-devnet.toml`. **PROVISIONAL, pending Finnian's decision on B-N5.** Little-endian and "at most" is how Monero and Bitcoin read a proof-of-work hash, which is why the sample uses it. That is not a decision. The node refuses to start if the field is missing. RandomX key rotation is also Finnian's call; this devnet does not rotate `scs-testnet-v1`.

2. **Header layout.** Version 1 is 118 bytes: version `u16`, height `u64`, parent block id `[32]`, timestamp `u64`, target `[32]` big-endian, nonce `u32` little-endian at offset 82, transaction root `[32]`. This is mining decision 1 in [mining.md](mining.md). A different header would be a new version.

3. **Block id.** Domain-separated SHA3-256 of the header bytes (`scs-coin/testnet/devnet-block-id/v1`). It is not the RandomX output. Proof of work is RandomX over the same bytes, compared by the configured rule.

4. **Coinbase placeholders.** The public amount follows the existing emission schedule, including the pre-mine at height 0. The one-time key starts with the bytes `DEVNETCB` and the height. The commitment, the encrypted-amount field and the transaction public key are a domain-separated SHA3 mark, not keys and not a shielded note. The blinding is the canonical scalar 1 so the version-1 codec accepts the transaction. Payout under ADR 0010 is still open (mining decision 5).

5. **Genesis is not mined.** The process builds it. Its target is `U256::MAX`, which is the existing testnet trivial target `TESTNET_TRIVIAL_TARGET_HEX`, not a new constant.

6. **Listen address.** `127.0.0.1:18332` when the config omits `listen`. Any address that is not loopback is refused. This is operational. It is not a consensus port and not Stratum (mining decision 4).

7. **Genesis timestamp.** The process clock when the config omits `genesis_timestamp`. That identifies one in-memory devnet. It is not a consensus constant. Two processes started at different times do not share a chain. Nothing is stored yet, so a restart is a new chain.

8. **Transaction root.** Domain-separated SHA3-256 over the coinbase leaf (`scs-coin/testnet/devnet-tx-root/v1`). A block carries no other transaction yet.
