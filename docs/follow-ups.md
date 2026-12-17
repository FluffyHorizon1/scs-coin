# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only. Not audited. Nothing here is a mainnet parameter.

## Spend-seed derivation (B-N7)

The wallet's 32-byte spend seed is expanded by `scs_crypto::pq::spend`.

**This derivation is PROVISIONAL, pending Finnian's decision on B-N7** (keystore and key-derivation policy). It is not a consensus rule.

- KDF: [`scs_crypto::kdf::shake256_derive`](../crates/scs-crypto/src/kdf.rs) (SHAKE256 via the `sha3` crate). Domain `scs-coin/testnet/spend-seed/v1`.
- `sk`: info `sk` ‖ `u32_le(counter)`. Eight KoalaBear limbs (`2^31 − 2^24 + 1`), rejection-sampled so each limb is the canonical representative.
- `nk`: info `nk` ‖ `u32_le(counter)`. Same sampling. This is the nullifier derivation key.
- Incoming ML-KEM-768 seed: info `incoming-ml-kem-768`, 64 bytes `d ‖ z`. This is the recipient's decapsulation seed. It is not a view key. ADR 0010 has no view key.
- The indexed receive key (`receive/ml-kem-768`) is a different derivation and is unchanged.

The prototype transfer AIR still sets its in-circuit nullifier key to `H(sk ‖ TAG_NK)` with Poseidon2. That is not this KDF. Which function a spend proof uses stays with Finnian. Both are derived from the same spend seed so either can be selected without a new backup.
