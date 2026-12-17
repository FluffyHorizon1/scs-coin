# ADR 0012: Devnet peer transport

**Status: PROVISIONAL. Private testnet and local development only.** No mainnet, no token issuance, no public release. Finnian has not closed B-N14 through B-N23.

## Context

PQC M2 needs two local devnet processes to exchange blocks. The node crate must stay free of the miner, RandomX, CMake, and the async runtime.

## Decision

`scs-p2p` is a separate crate. It depends on `scs-node`, `scs-emission`, `tokio`, `tokio-util`, and `bytes`. It does not depend on `scs-miner`, `randomx-rs`, or CMake.

**B-N14, PROVISIONAL.** The runtime is tokio, multi-thread, default 2 workers, not libp2p. Frames use `LengthDelimitedCodec` after a 9-byte header (`SCTN`, type, little-endian length). A length above `block cap + 64 KiB` disconnects the peer before that buffer is reserved. libp2p stays out until Finnian asks for it: it would pull a larger stack into a private devnet that only needs a static peer list.

**B-N15, PROVISIONAL.** The devnet session is plaintext. `Transport::adapt` is the seam a later post-quantum hybrid handshake would fill. `Plaintext` returns the socket unchanged.

**B-N16, PROVISIONAL.** Loopback is allowed. RFC 1918 and IPv6 ULA (`fc00::/7`) need `allow_private_lan = true`. A public address is refused when the configuration is loaded and again before accept or connect.

**B-N17, PROVISIONAL.** There is no `Addr` message. Peers come from the static list.

**B-N18, PROVISIONAL.** Fork choice is most cumulative work, `floor(2^256 / (target + 1))` per block, and a tie keeps the first-seen tip. The download that uses it is [ADR 0013](0013-headers-first-sync.md). The formula is not a consensus parameter.

**B-N19, PROVISIONAL.** The block body cap is 4,194,304 bytes. The frame cap is that plus 64 KiB.

**B-N20, PROVISIONAL.** No value is chosen.

**B-N21, PROVISIONAL.** No value is chosen.

**B-N22, PROVISIONAL.** The default listen port is `127.0.0.1:18340`. Node index `n` uses port `18340 + n`.

**B-N23, PROVISIONAL.** No value is chosen.

`GET /peers` on the loopback devnet RPC copies a snapshot and returns. It does not run on the peer runtime.

## Consequences

A slow peer has its own reader task and its own write timeout. It cannot stall another peer's ping or the RPC. Disconnect of a committed block is still `rollback_together` / `rollback_together_with_store`, not a peer message.
