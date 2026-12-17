# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only.

## Proof-of-work byte order (B-N5)

The proof-of-work comparison reads the RandomX hash as a little-endian 256-bit integer and accepts it when it is at most the target (`le-at-most`, `scs_node::meets_target`). **This is PROVISIONAL, pending Finnian's decision on B-N5.** The miner does not keep a second comparison. A job that names another order is refused.

## RandomX key rotation

`RANDOMX_TESTNET_KEY` (`scs-testnet-v1`) does not rotate. **Whether it should, and on what interval, is Finnian's call.** Monero rotates every 2,048 blocks. This testnet does not copy that schedule.
