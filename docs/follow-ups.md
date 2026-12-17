# Follow-ups

Decisions that are still Finnian's. Private testnet and local development only. Not audited. Nothing here is a mainnet parameter.

## Note encryption

ADR 0010 uses ML-KEM-768 to establish one shared secret per output. It does not specify the KDF, the AEAD, or the note format.

**The format in `scs_crypto::pq::note` is PROVISIONAL, pending Finnian's decision.** It is a testnet stand-in so a wallet can trial-decrypt. It is not a consensus rule.

- KDF: [`scs_crypto::kdf::shake256_derive`](../crates/scs-crypto/src/kdf.rs) (SHAKE256 via the `sha3` crate). Domain `scs-coin/testnet/note-enc/v1`. Info `xchacha20-poly1305-key`. Output 32 bytes.
- AEAD: RustCrypto XChaCha20-Poly1305, the keystore cipher. A fresh 24-byte nonce. A 16-byte tag.
- Plaintext version 1, 81 bytes: version `u8`, value `u128` little-endian, `rho` 32 bytes, `rcm` 32 bytes. The buffer stays in `Zeroizing`.
- Wire version 1, 122 bytes: version `u8`, nonce, ciphertext, tag.
- Associated data is chosen by the caller. Wallet scanning uses the ML-KEM ciphertext as associated data, so the note is bound to that encapsulation.
- A foreign encapsulation fails the AEAD (ML-KEM implicit rejection). The wallet reports that as "not our note". It does not distinguish a wrong key from a modified ciphertext.

The shared secret, the symmetric key and the plaintext buffer are `Zeroizing`. The symmetric key is not returned.
