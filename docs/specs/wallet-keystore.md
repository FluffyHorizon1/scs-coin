# Wallet keys, keystore and backup

**Private testnet and local use only. Not audited.** No mainnet, no real funds. Finnian decided the keystore construction and cost on 10 Dec 2026 (§2). Seed derivation and the other items in §6 are still proposals in `crates/scs-wallet`. [ADR 0010](../adr/0010-pq-transaction-model.md) (draft PR #23) names the key algorithms. It does not specify wallet storage, and this document does not amend it.

## 1. One seed

A wallet's whole secret is a 32-byte master seed from the operating-system CSPRNG. Every key is derived from it, so one backup restores everything. 256 bits keeps a Grover search over seeds at about 2^128 work.

Derivation is `scs_crypto::kdf::shake256_derive`: SHAKE256 (FIPS 202) over a fixed tag and length-prefixed `domain`, `info`, `ikm`, and the output length.

| Key | `info` | Output | Then |
| --- | --- | --- | --- |
| Receive key | `incoming-ml-kem-768` under the spend-seed domain in §6 | 64 bytes `d ‖ z` | ML-KEM-768 `KeyGen_internal` (FIPS 203). One key. Provisional (B-N7) |
| Approval key `i` | `approval/ml-dsa-65` ‖ `u32_le(i)` | 32 bytes `ξ` | ML-DSA-65 `KeyGen_internal` (FIPS 204) |
| Spend seed | `spend/seed` ‖ `u32_le(0)` | 32 bytes | Input to `sk`. `nk` is Poseidon2 of `sk`, not another SHAKE output. Provisional (B-N7) |

`domain` is `scs-coin/testnet/wallet/derive/v1`. Because the domain names the testnet, the same seed gives unrelated keys on any later network. Pinned vectors in `seed.rs` were computed with Python's `hashlib.shake_256`.

Expanded keys (2,400-byte ML-KEM, 4,032-byte ML-DSA) are rebuilt from the seed when needed and dropped after use. They are never stored.

The wallet **fingerprint** is the first 8 bytes of `SHA3-ds("scs-coin/testnet/wallet/fingerprint/v1", ek_0 ‖ approval_pk_0)`, shown as `xxxx-xxxx-xxxx-xxxx`. It identifies a wallet when checking a backup. It is public but links to the index-0 keys, so do not publish it beside an address.

## 2. Keystore format v1

Passphrase → Argon2id v1.3 (RFC 9106) with a fresh 32-byte salt → 32-byte key → XChaCha20-Poly1305 with a fresh 24-byte nonce. The whole 88-byte header is the associated data, so every header byte is authenticated.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `SCSWKEY\0` |
| 8 | 2 | format version `1` |
| 10 | 4 | network magic, testnet `SCTN` |
| 14 | 1 | KDF id `1` = Argon2id v1.3 |
| 15 | 1 | AEAD id `1` = XChaCha20-Poly1305 |
| 16 | 4 | memory cost, KiB |
| 20 | 4 | time cost |
| 24 | 4 | parallelism |
| 28 | 32 | salt |
| 60 | 24 | nonce |
| 84 | 4 | ciphertext length `49` |
| 88 | 49 | ciphertext: kind byte `1`, 32-byte seed, 16-byte tag |

Integers are little-endian. A reader rejects any other magic, version, network, id, length or trailing byte before running the KDF.

**KDF policy.** New keystores use 256 MiB, 3 passes, 4 lanes: four times the memory of RFC 9106 §4's second option, decided by Finnian on 10 Dec 2026. One unlock took about 0.8 s single-threaded on a 4-core cloud container; a device that cannot spare 256 MiB cannot open the keystore. A reader accepts at least 19 MiB of memory and at least 19 MiB × 2 passes of work, and at most 2 GiB, 16 passes and 16 lanes. The floor stops a too-cheap file; the ceiling stops a hostile file from forcing a huge allocation before its tag is checked.

**Errors.** A wrong passphrase and a modified file give the same error.

**Test vector.** Seed `0x42 × 32`, passphrase `scs testnet keystore vector`, salt `0x11 × 32`, nonce `0x22 × 24`, 19 MiB / 2 / 1:

```text
534353574b45590001005343544e0101004c0000020000000100000011111111
1111111111111111111111111111111111111111111111111111111122222222
2222222222222222222222222222222222222222310000000e9f6c86a2c068b4
b5d36c820ca782693c23dd9e1241e38c2341e0fbf830449ee072ccbbf392cf9a
cd5713acbe63d02fd3
```

`scs-wallet` produces it, and argon2-cffi (reference C Argon2) with libsodium's XChaCha20-Poly1305 reproduces it byte for byte.

## 3. Files

A keystore file is written to a fresh temporary file in the same directory with mode `0600`, flushed, and then moved into place (a hard link when overwriting is refused, so the existence check and the write are one step). Readers refuse symlinks, non-regular files, files larger than a keystore, and, on Unix, any mode that gives group or others access.

## 4. Backup

A backup is a keystore sealed under a backup passphrase with its own salt and nonce. `backup::verify` decrypts it and compares the fingerprint, and a backup should be verified once after it is written. `backup::change_passphrase` re-seals with a fresh salt and nonce, and can raise the KDF cost of an old file.

There is no public-key step, so recording a backup today gives a quantum attacker nothing beyond a passphrase search through Argon2id. This addresses the wallet-backup part of open gap §8.1 of the PQ threat model, if the construction is accepted. The passphrase is the weak point.

## 5. Secret handling

Seeds, derived seeds, the Argon2id key, Argon2's working memory and decrypted payloads are zeroized on drop. No secret type is `Clone`. Every `Debug` impl is redacted. Zeroizing does not reach copies the compiler or the operating system made: run wallets with encrypted swap and core dumps off.

## 6. Open decisions

None of these has a default in code beyond what is listed above.

1. ~~Keystore algorithms and cost.~~ Decided by Finnian, 10 Dec 2026: Argon2id + XChaCha20-Poly1305 at 256 MiB / 3 / 4.
2. **Passphrase rules.** Minimum length or strength, and Unicode normalisation (the bytes are used as given; the same passphrase typed on two systems can differ).
3. **Paper backup.** A word-list form of the seed (which list, checksum) is not built.
4. **Split backup.** Dividing the seed across holders (for example for the treasury) is not built. The treasury uses SLH-DSA-SHA2-128s keys per ADR 0010, and its key holders and threshold are open.
5. **Key rotation.** Approval keys take an index. The ML-KEM receive key does not: it is the spend-seed incoming key. How long a key lives is open (PQ threat model §8.4).
6. **Spend key mapping.** **PROVISIONAL, pending Finnian's decision on B-N7.** `scs_crypto::pq::spend` expands the 32-byte spend seed:
   - `sk`: eight canonical KoalaBear limbs, SHAKE256, domain `scs-coin/testnet/spend-seed/v1`, rejection-sampled (`info` `sk` plus a counter).
   - `nk`: Poseidon2 `H(sk ‖ TAG_NK ‖ 0^7)` with Plonky3's published width-16 KoalaBear constants, `TAG_NK = 0x4E4B4559`. This is the prototype transfer AIR's nullifier key. There is no SHAKE256 `nk`.
   - incoming ML-KEM-768 seed: 64 bytes `d ‖ z` (`info` `incoming-ml-kem-768`). This is the wallet's only note receive key. It is not a view key, and it is not a second ML-KEM derivation.
   The prototype AIR still computes its in-circuit nullifier key as that same Poseidon2. A research test checks the two `nk` values are equal for one `sk`.

## 7. Provisional note encryption

**PROVISIONAL, pending Finnian's decision.** ADR 0010 names ML-KEM-768 for the per-output shared secret and does not specify the KDF, the AEAD, or the note format. `scs_crypto::pq::note` is a testnet stand-in, not a consensus rule.

- KDF: `shake256_derive`. Domain `scs-coin/testnet/note-enc/v1`. Info `xchacha20-poly1305-key`.
- AEAD: RustCrypto XChaCha20-Poly1305. A fresh 24-byte nonce. A 16-byte tag.
- Plaintext version 1, 81 bytes: version, `u128` value, `rho`, `rcm`. The buffer stays in `Zeroizing`.
- Wire version 1, 122 bytes: version, nonce, ciphertext, tag.
- Associated data is the ML-KEM-768 ciphertext (the ciphertext type fixes the length), the 32-byte note commitment, a `u16le` length, the network id, and the wire version byte. A network id longer than 65535 bytes is an error, not a panic.
- Scanning uses the testnet network id `scs-testnet-1` only. A second devnet id is not scanned.
- The wallet recomputes the commitment from the opening and its receive key. A mismatch is skipped. A malformed output is skipped. A scan of several outputs returns each hit with that output's index.

This branch does not add `docs/follow-ups.md`. That file is created by #35.
