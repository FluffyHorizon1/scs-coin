# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only. Not audited. Nothing here is a mainnet parameter.

## Transfer circuit tree (B-N6)

The prototype transfer AIR in `research/pq-bakeoff/transfer-air` takes a depth and a tree hash.

**Depth 32 and Poseidon2-over-KoalaBear are PROVISIONAL, pending Finnian's decision on B-N6.** `CircuitConfig::provisional` is that pair. It is not a consensus parameter. A test may pass a shorter depth. The hash id is `scs-coin/testnet/tree/poseidon2-koalabear/v1`.

The AIR enforces note commitment, the Merkle path against the public root, nullifier derivation, and value conservation. `values_conserve` refuses a `u128` sum that overflows or underflows before a trace is built. A digest byte string is canonical only when every limb is below the KoalaBear modulus `2^31 - 2^24 + 1`. A limb plus the modulus does not decode, so it cannot be spent as a second nullifier.

### Measurement

One 1-in/1-out proof at the provisional depth and ADR 0011's 128-bit parameters (degree-5 extension, blowup 8, 80 queries, 16 grinding bits). Trace width is `NUM_COLS`. The hiding PCS pads the trace to 256 rows. Not audited. Testnet only.

The figure below is filled from `research/pq-bakeoff/transfer-air/tests/measure.rs`, which `cargo test` skips unless `--ignored` is passed, so the default run stays fast.

- Pending the release measurement run on this branch.
