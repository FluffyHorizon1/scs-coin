# Transaction format

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

- Status: M1 specification. Version 1 of the format.
- Sources: TECH-INPUT v4 §2.1 (transaction row) and §6 (swap-ready fields). Decisions: [ADR 0002](../adr/0002-fully-private.md), [ADR 0003](../adr/0003-no-hard-peg.md), [ADR 0004](../adr/0004-emission-target-and-premine.md), [ADR 0005](../adr/0005-tail-emission.md), [ADR 0006](../adr/0006-fifteen-decimals-u128.md), [ADR 0008](../adr/0008-two-limb-range-proofs.md) (provisional), [ADR 0009](../adr/0009-v1-classic-ringct.md).
- Attribution: the prefix / witness split, key images, Pedersen commitments, stealth outputs, CLSAG, Bulletproofs+, and the `extra` concept follow published Monero designs. The BSD-3-Clause notice is [ATTRIBUTION.md](../ATTRIBUTION.md). The byte codec below is SCS's fixed-width layout, not Monero's portable-storage codec, and SCS transaction bytes are not Monero transaction bytes.

The proof-of-work subsidy, including the tail of 0.3 coins per block, is decided in [ADR 0005](../adr/0005-tail-emission.md). It is not pending. Coinbase maturity, the fee step, the minimum relay fee, ring size, and the block-version timeline remain open for [#5](https://github.com/FluffyHorizon1/scs-coin/issues/5). This spec does not restate superseded v3 figures (12 decimal places, `u64` amounts, a hard 18,000,000 cap, a zero terminal subsidy, or a 0.6-coin tail).

## 1. What this specifies

A versioned transaction:

- inputs that carry a membership proof and a key image (the linkability tag);
- outputs that carry a one-time stealth key, a Pedersen commitment, an encrypted amount, and a view tag;
- one aggregated Bulletproofs+ range proof in the witness;
- a transaction id that does not cover signatures or proofs, so a pre-signed refund can name it;
- reserved fields for a later swap output (shape only);
- coinbase as a special case with a public amount.

Swap execution and FCMP++ circuits are out of scope. They are listed in §16 so they are not silently filled in. The numeric subsidy is [ADR 0005](../adr/0005-tail-emission.md); this spec requires the coinbase to carry that integer and does not re-derive it.

## 2. Conflicts with the current issue text

The bodies of #4 and #5 still describe a v3 chain: 12 decimal places, amounts that fit in `u64`, a hard cap, and no tail. Those bodies are superseded for the subsidy by [ADR 0004](../adr/0004-emission-target-and-premine.md), [ADR 0005](../adr/0005-tail-emission.md), and [ADR 0006](../adr/0006-fifteen-decimals-u128.md). The tail rate is decided. It is not pending.

| Topic | This spec | Do not implement from the v3 issue text |
|---|---|---|
| Amount width | `u128` atomic units, 15 decimal places | `u64` amounts, 12 decimal places |
| Supply bound | Per-block subsidy equals `reward(height)` in ADR 0005, including the 0.3-coin tail from block 4,134,241 | `issued <= 18_000_000` as a consensus cap |
| Range proof | Two 64-bit limbs, one aggregated Bulletproofs+ ([ADR 0008](../adr/0008-two-limb-range-proofs.md), provisional). The prover is not linked (§8) | Assume a single 64-bit proof is enough because totals use `u128` |

If #4 adopts a formula this layout cannot encode (it can encode any `u128` reward), that is a conflict to flag on #4, not a reason to narrow the type.

## 3. Versioning and forks

`version` is a `u16`. Version **1** is this document: CLSAG membership, Bulletproofs+ ranges, and classic Monero output derivation ([ADR 0009](../adr/0009-v1-classic-ringct.md)). Carrot is not a version-1 address format.

Rules:

- A parser rejects a version it does not implement. It does not skip unknown bytes.
- The block's consensus version, defined by #5, advertises the highest transaction version that block may contain. #5 has not published that timeline. Until it does, a private testnet accepts only version 1.
- A membership-proof change (FCMP++) is a **new transaction version**, not a new branch inside version 1. Mixed membership types in one transaction are invalid.
- New `extra` tags and new output types require a version bump. Version 1 rejects unknown tags and unknown output types. That is stricter than historical Monero `extra` handling, on purpose: arbitrary extra bytes fingerprint wallets and expand the signed message in ways verifiers then have to accept forever.
- `proof_system` in the witness must match the transaction version. Version 1 requires `proof_system = 1`.

## 4. Amounts, commitments, and the group

The atomic unit is `10^-15` coin ([ADR 0006](../adr/0006-fifteen-decimals-u128.md)). Every amount, fee, reward, and burn is a `u128` in atomic units. The genesis pre-mine of 1,600,000 coins is the integer `1_600_000 * 10^15`.

Points are 32-byte canonical compressed ed25519 points in the prime-order subgroup. The cofactor is 8. Version 1 does not use Ristretto encodings. The cofactor is cleared where Monero clears it: `generate_key_derivation` multiplies by 8 (`crypto.cpp` line 207 at the commit in [ADR 0009](../adr/0009-v1-classic-ringct.md)). Points on the wire are not stored as a 1/8 representative. Every `one_time_key`, `commitment`, `C_lo`, `C_hi`, `pseudo_out`, `key_image`, and transaction public key must decompress, be torsion-free, and not be the identity. `scs-crypto` checks that with `validate_tx_point` (`curve25519-dalek`). A point that fails is an invalid transaction.

`G` is the ed25519 base point. `H` is Monero's published generator, the 32 bytes in `rctTypes.h` line 645 at that commit, also `MONERO_H` in `scs-crypto`. This repository does not recompute `toPoint`.

A Pedersen commitment to an amount `v` with blinding `r` is

```text
C = r·G + v·H
```

`G` and `H` are the points named above. Commitments are perfectly hiding and computationally binding, which is the standard Pedersen claim. We do not invent a third generator.

The balance a verifier checks for a standard transaction is an explicit consensus predicate, not an implicit side effect of CLSAG:

```text
sum(pseudo_out) = sum(C_out) + fee·H
```

`pseudo_out` is on the ring input (§6.1). `C_out` is the combined output commitment. `fee` is the public `u128` in the prefix. The sender chooses the pseudo-out blindings so they cancel the output blindings. There is no net blinding on the wire, and CLSAG does not reveal one. The equation is `group_balance_holds`. No output amount is negative, and no amount wraps the field, because of the range proof (§8) and the output cap.

At most **8** confidential outputs per transaction. Monero's audited Bulletproofs+ aggregates at most 16 values. Two limbs per output is 16 values at 8 outputs ([ADR 0008](../adr/0008-two-limb-range-proofs.md)). A verifier rejects a transaction over the cap before it verifies proofs. Eight full-width `u128` amounts sum to less than `2^131`, far under the subgroup order (about `2^252`).

## 5. Encoding

Integers are little-endian. `u128` is 16 bytes. Points and key images are 32 bytes. A list is a `u32` count followed by that many elements. The count must match, and it must sit under the maximum in this spec. There is no padding. A parser that stops early or leaves bytes over is looking at an invalid transaction.

Canonicality is consensus. A non-canonical encoding of the same logical transaction is a different byte string and is invalid even if a proof would have passed. In particular: ring indexes strictly increase; `extra` tags are sorted ascending and unique; discriminants are only the listed values; scalar material inside proof blobs must pass the audited crate's canonical-scalar check.

```text
tx        = version || tx_type || prefix || witness
version   = u16 = 1
tx_type   = u8  = 0 standard | 1 coinbase | 2 burn
prefix    = fee || inputs || outputs || extras
fee       = u128
inputs    = input_count:u32 || input × input_count
outputs   = output_count:u32 || output × output_count
extras    = extra_count:u32 || extra × extra_count
```

The witness depends on `tx_type`. A parser chooses the layout from `tx_type` and then requires the byte string to end exactly there.

```text
coinbase (tx_type = 1):
  witness = empty

standard (tx_type = 0):
  witness = proof_system:u16=1
            || clsag_len:u32 || clsag_blob
            || range_proof_kind:u8 || range_proof_len:u32 || range_proof_blob

burn (tx_type = 2):
  witness = proof_system:u16=1
            || clsag_len:u32 || clsag_blob
```

A burn has no confidential output (§10), so it has no range proof. A standard transaction always has the range-proof fields; a zero-length blob is invalid. Coinbase has neither CLSAG nor a range proof.

`txid` covers `prefix` only (§11). `tx_type` and `version` are also covered, by including them in the hashed prefix image defined in §11. They are written in front of `prefix` on the wire so a reader sees them first; the hash input is specified exactly so there is no ambiguity.

Counts are consensus limits, not just parser hints. Above the limit the transaction is invalid.

| Count | Limit in version 1 |
|---|---|
| Confidential outputs | 8 (§4). Coinbase and burn still have one output. |
| Inputs | 64, **proposed**. Open for #5 (§16). A testnet must not raise it by local config. |
| Extra payload | 1024 bytes, **proposed** (§12) |
| Ring members | `RING_SIZE`, unset (§6.1) |

## 6. Inputs

`input_type` is a `u8`.

| Value | Name | Version 1 |
|---|---|---|
| 1 | `ring_v1` | Required on standard and burn transactions. Forbidden on coinbase. |
| 2 | `fcmp_v2` | Rejected. Reserved for the FCMP++ hard fork. |
| 3 | `coinbase` | The only input of a coinbase transaction. |
| 4 | `swap_spend` | Rejected. Reserved with the swap output (§14). |

### 6.1 Ring input (`input_type = 1`)

```text
input = input_type:u8=1 || key_image:bytes32 || pseudo_out:bytes32 || ring_size:u8 || offsets
offsets = offset:u64 × ring_size
```

- `key_image` is the linkability tag. For version 1 it is `x·Hp(K_o)` with Monero's `Hp` (`hash_to_ec` in `crypto.cpp` line 628). Consensus stores it and rejects a second transaction, in this block or any ancestor, that repeats it. The same key image twice inside one transaction is invalid. The function is not linked in `scs-crypto` ([ADR 0009](../adr/0009-v1-classic-ringct.md)).
- `pseudo_out` is the commitment the balance equation sums for this input. It is in the prefix, so `txid` covers it. CLSAG, when linked, shows that the real input commitment equals this point. Until then the point is still part of `group_balance_holds`.
- `ring_size` is on the wire so the parser knows the vector length. Every ring input in the transaction carries the **same** size, and that size equals the consensus parameter `RING_SIZE`.
- `RING_SIZE` is an open consensus parameter (**pending TECH-INPUT v4**, #5). Monero's published ring size of 16 is the obvious candidate and is **not** adopted by this sentence. Until #5 sets it, a testnet configuration file may set one size for all nodes of that testnet, and transactions that disagree are invalid. Do not ship a silent default inside a library.
- The first `offset` is an absolute output index. Each later offset is a delta strictly greater than zero. Reconstructed indexes are strictly increasing. Duplicate members are invalid. Indexes that do not exist are invalid. Relative offsets follow Monero's published ring-member encoding; the BSD-3-Clause notice is in [ATTRIBUTION.md](../ATTRIBUTION.md).
- The one-time key and the commitment are loaded from chain state. They are not repeated in the input. Repeating them would let the two copies disagree.

The CLSAG signature for this input is **not** here. It is in the witness (§7). The message it signs is `txid || H(range_proof_blob)` (§11). It is not `witness_id`.

### 6.2 Coinbase input (`input_type = 3`)

```text
input = input_type:u8=3 || height:u64
```

`height` must equal the block height. A coinbase transaction has exactly one input, of this type, and no key image.

## 7. Membership proofs

Version 1 uses CLSAG (Concise Linkable Spontaneous Anonymous Group signatures), the published successor to MLSAG used for Monero RingCT. Credit and the BSD-3 notice: [ATTRIBUTION.md](../ATTRIBUTION.md). The implementation is the audited crate wrapped by #2, not an SCS rewrite.

What one CLSAG signature must show, for the ring in the matching input:

- knowledge of the spend key of exactly one ring member, without identifying which;
- that `key_image` is the linkability tag of that same key;
- the balance contribution of that input (the commitment difference), so the sum in §4 holds across the transaction.

Wire format inside the witness:

```text
proof_system = u16 = 1
clsag_len    = u32
clsag_blob   = bytes[clsag_len]
```

`clsag_blob` is the concatenation, in input order, of one canonical CLSAG encoding per ring input, as produced by the crate. Consensus checks the count, then calls the crate's verifier on each slice with the message in §11: `txid` concatenated with a domain-separated hash of `range_proof_blob`. The witness, and therefore `clsag_blob`, is not part of that message. A blob the crate rejects, including a non-canonical scalar, is an invalid transaction. This spec does not restate the scalar layout; the crate's documented encoding is the encoding. Pin the crate version in #2 and cite it here when it is pinned.

### Later: FCMP++

`input_type = 2` and a new `version` carry a full-chain membership proof over the output set (the published FCMP++ construction, Helios/Selene cycle). Rings, decoy offsets, and CLSAG blobs disappear in that version. The proof-system field is what makes that a fork switch rather than a rewrite of the prefix.

Key images of version-1 outputs stay, and they stay the version-1 image. A version-1 output spent after the fork uses `x·Hp(K_o)` with the same `Hp` as version 1. An output created in the FCMP++ version is not a member of a version-1 ring. Using Carrot `Hp2` on a version-1 output would be a second image and a double spend. That separation is the rule in `seraphis-migration/monero` #446 and #499. Carrot addressing arrives with the FCMP++ version, not before. The 3-byte view tag, the encrypted Janus anchor, and the per-enote ephemeral key are part of that later version. They are not version-1 fields.

FCMP++ is not specified further. There is no mainnet activation and the design input records unfinished wallet features (hardware wallets, multisig, transaction proofs) on the stressnet build. Do not fill the blob layout in from a beta.

## 8. Outputs, stealth addresses, and range proofs

### 8.1 Output envelope

```text
standard output (type 1) =
    output_type:u8=1 || one_time_key:bytes32 || commitment:bytes32
    || view_tag:u8 || enc_amount:bytes16 || c_lo:bytes32 || c_hi:bytes32

coinbase or burn =
    output_type:u8 || one_time_key:bytes32 || commitment:bytes32
    || view_tag:u8 || enc_amount:bytes16 || tail
```

| `output_type` | Name | After `enc_amount` | Version 1 |
|---|---|---|---|
| 1 | standard stealth | `c_lo \|\| c_hi` | Accepted. At most 8 in one transaction. |
| 2 | coinbase stealth | `public_amount:u128 \|\| blinding:bytes32` | Coinbase only |
| 3 | burn | `public_amount:u128 \|\| blinding:bytes32` | Burn transactions only |
| 4 | swap lock | see §14 | Rejected until a later version |

`one_time_key` is `K_o = Hs(derivation, i)·G + B`. `derivation` is `8·r·A` (or `8·a·R`), and `Hs` appends the Monero varint of the output index. Subaddresses use Monero's `m = Hs("SubAddr\\0" \|\| view_secret \|\| major \|\| minor)` and spend public key `B + m·G`. The paths and the commit are [ADR 0009](../adr/0009-v1-classic-ringct.md). Carrot is not used. Its Janus anchor and 3-byte view tag are deferred to the FCMP++ version (§7).

`view_tag` is one byte: the first byte of `Keccak("view_tag" \|\| derivation \|\| varint(i))`, Monero `derive_view_tag`.

#### Encrypted amount

`enc_amount` is 16 bytes. Monero's post-Bulletproofs `ecdhInfo.amount` (`rctOps.cpp` `ecdhEncode` with `v2`, line 698) is 8 little-endian bytes XORed with the first 8 bytes of `Keccak("amount" \|\| shared)`. Eight bytes cannot hold a `u128`. Version 1 keeps the XOR shape and widens it. The mask is bound to this output so a reused ephemeral key is not a two-time pad.

```text
enc_amount   = amount_le XOR amount_mask
amount_le    = u128, little-endian, 16 bytes
amount_mask  = first 16 bytes of Keccak-256(
                 utf8("scs-coin/amount/v1") || 0x00
                 || derivation || u64_le(i) || one_time_key)
```

`derivation` is 32 bytes. `i` is the output index as 8 little-endian bytes, not a varint, so the mask encoding is fixed-width. `one_time_key` is `K_o`.

The combined blinding is not in `enc_amount`:

```text
r = from_bytes_mod_order_wide(BLAKE2b-512(
      utf8("scs-coin/amount-blinding/v1") || 0x00
      || derivation || u64_le(i) || one_time_key || amount_le))
```

BLAKE2b-512 is 64 bytes. The wide reduction is `curve25519-dalek`'s `Scalar::from_bytes_mod_order_wide`. Keccak and BLAKE2b are the hashes a Ledger Monero-class device already has. SHA3-256 remains available in the crate for other domain separation. It is not the amount mask. `txid` stays BLAKE2b-256 with its own `0x00` framing (§11) because that id was already fixed. The two framings are different on purpose. The domain strings are in `scs-crypto`'s `domains` module, and a test rejects duplicates.

`r_lo` is a fresh uniform scalar. `r_hi = 2^{-64}·(r − r_lo)`. Then `r = r_lo + 2^64·r_hi` and `r` is not cut down to 128 bits. The sender uses `r_lo` and `r_hi` in the limb commitments. The recipient only needs `r`.

A node cannot decrypt `enc_amount`. Consensus checks that the field is 16 bytes and that the points are canonical. The opening `C = r·G + v·H` is a wallet check. `open_amount` is the only public decode. It zeroizes the temporary plaintext and returns an error when the opening fails. A wallet flags that enote and does not credit it.

#### Domain strings

| Domain | Bytes | Used for |
|---|---|---|
| `view_tag` | 8 | Monero view tag |
| `amount` | 6 | Monero 8-byte ecdh prefix, tested, not the version-1 mask |
| `commitment_mask` | 15 | Monero `genCommitmentMask`, tested, not the version-1 blinding |
| `SubAddr` plus NUL | 8 | Monero subaddress scalar |
| `scs-coin/amount/v1` | 18 | Version-1 16-byte mask |
| `scs-coin/amount-blinding/v1` | 27 | Version-1 combined blinding |
| `scs-coin/txid/v1` | 16 | Transaction id, BLAKE2b-256 |
| `scs-coin/witness/v1` | 19 | Witness id, for the block leaf only |
| `scs-coin/range-proof/v1` | 23 | Hash of `range_proof_blob` inside the CLSAG message |
| `scs-coin/clsag-msg/v1` | 21 | CLSAG message over `txid` and that hash |
| `scs-coin/leaf/v1` | 16 | Block leaf |
| `scs-coin/burn/v1` | 16 | Burn point domain. The point is not computed in this crate |
| `scs-coin/domain-sep/v1` | 22 | Frame inside `domain_separated_sha3_256`, not the amount path |

### 8.2 Range proofs

One aggregated Bulletproofs+ proof covers every **confidential** output in the transaction (type 1, and a swap lock if a future version makes those amounts confidential). Public coinbase and burn outputs are not inside that proof; their amounts are clear and their commitments are opened (§9, §10).

```text
range_proof_kind = u8
range_proof_len  = u32
range_proof_blob = bytes[range_proof_len]
```

The blob is the canonical aggregated Bulletproofs+ encoding from the audited crate (paper: Chung, Han, Kim, Seo, <https://eprint.iacr.org/2020/735>). Verification cost and size formulas in the design input are estimates for #4/#5 and M2 to benchmark. They are not consensus constants.

Version 1 sets `range_proof_kind = 3`. That is the provisional two-limb construction in [ADR 0008](../adr/0008-two-limb-range-proofs.md). For each confidential output, in output order, the prefix carries `C`, `C_lo`, and `C_hi`:

```text
v = v_lo + 2^64 · v_hi
C = C_lo + 2^64 · C_hi
  = r·G + v·H
r = r_lo + 2^64 · r_hi
```

`v_lo` and `v_hi` are each in `[0, 2^64)`. `r_lo` and `r_hi` are full scalars (§8.1). The aggregated proof is one 64-bit Bulletproofs+ over `v_lo, v_hi` for output 0, then the same pair for output 1, and so on, at most 8 outputs (16 limbs). A verifier checks the point equation before the proof. `C_lo` and `C_hi` are in the prefix, so `txid` covers them. The integer balance, including the low-limb carry, is the one in ADR 0008.

`scs-crypto` implements the split, the carry check, `limb_commitments_match`, and `group_balance_holds`. It does not implement the proof. A node must still refuse a confidential output until an advisory-clean prover is linked ([#15](https://github.com/FluffyHorizon1/scs-coin/issues/15)).

### 8.3 Why a single 64-bit proof does not fit

A 64-bit Bulletproofs+ proves `v ∈ [0, 2^64)`. At 15 decimal places, `2^64 - 1` atomic units is only about **18,446.74 coins**. The genesis treasury output is 1,600,000 coins. An exchange cold-wallet sweep of that output cannot be a single 64-bit range. Monero's published proofs and the `monero-oxide` proofs this project intends to wrap are 64-bit. dalek's original Bulletproofs crate, as recorded in the design input, is also limited to 64-bit ranges. So "use the audited 64-bit prover unchanged, on the raw `u128`" does not work.

| Kind | `range_proof_kind` | How | What it costs | Risk |
|---|---|---|---|---|
| A. Cap outputs | 1 | Consensus rule: each confidential output is `< 2^64` atomic units. Large values split across outputs. Proofs stay the audited 64-bit aggregate. | Proof size unchanged from a 64-bit aggregate. The 1,600,000 treasury needs on the order of ninety outputs, which **exceeds the 8-output cap**. So a treasury move would be many transactions, with a distinctive shape. | Fingerprints the treasury. Fights the output cap. |
| B. Native 128-bit | 2 | Generalise the prover and verifier to `n = 128`. | Larger proof and roughly twice the multi-exponentiation (design-input estimate; benchmark in M2). | New proof code. The audited Monero and `monero-oxide` provers are 64-bit. New code is a new audit, which [ADR 0001](../adr/0001-from-scratch-rust.md) forbids us to skip. |
| C. Two limbs | 3 | `v = v_lo + 2^64 · v_hi`, `C`, `C_lo`, and `C_hi` in the prefix, full-scalar `r_lo` and `r_hi`, one aggregated **64-bit** Bulletproofs+ over at most 16 limbs. | 704 bytes for 2 outputs, 832 bytes for 8, plus 64 bytes of limb commitments per output. | Reuses the audited 64-bit prover at `maxM = 16`. **Provisionally accepted in [ADR 0008](../adr/0008-two-limb-range-proofs.md), flagged for external audit.** |

Kind **3** is the provisional rule. A node must still refuse a confidential output until an advisory-clean 64-bit prover is linked and the limb-combination check is in the verifier. That follow-up is [#15](https://github.com/FluffyHorizon1/scs-coin/issues/15). `scs-crypto` has the integer split only. Shipping kind 1 because it is the only crate on hand would make the genesis output unspendable as a single output and would hide that fact behind a wallet workaround. Kind 2, and kind 3's prover, must not be implemented by rewriting the prover in SCS code.

Public coinbase and burn outputs do not wait on this question: their amounts are opened in cleartext (§9, §10).

## 9. Coinbase

`tx_type = 1`.

- Exactly one input, type 3, carrying the block height.
- Exactly one output, type 2 (coinbase stealth).
- `fee = 0`. The subsidy is `public_amount`, not a fee.
- No CLSAG, no ring, no range proof. `proof_system` is omitted: the witness is empty and `witness_id` hashes the empty witness under its domain tag (§11).
- `commitment` must equal `blinding·G + public_amount·H`. The blinding is published in `tail`, so anyone can check the opening. The amount is therefore public.
- `enc_amount` uses the same 16-byte encoding as a standard output (§8.1) so a wallet can scan coinbases on the same path. Whether it opens to `public_amount` is a wallet check. A node checks the public amount, the published blinding, and `commitment = blinding·G + public_amount·H`. It does not decrypt `enc_amount`.
- The one-time key is a normal stealth key. The treasury (genesis) or the miner (later blocks) can spend it after the maturity window.

The maturity window is a consensus parameter **pending TECH-INPUT v4** (#5). The design input proposes the same window Monero publishes, and this spec deliberately does not copy that integer in as if #5 had accepted it.

Rules that are already decided:

- Block 0's coinbase `public_amount` is exactly `1_600_000 * 10^15` atomic units, and there is no proof-of-work subsidy in that block ([ADR 0004](../adr/0004-emission-target-and-premine.md)). The output key is the treasury threshold key's stealth output. Key ceremony and any lock are [issue #8](https://github.com/FluffyHorizon1/scs-coin/issues/8).
- For every later block, the proof-of-work subsidy in `public_amount` equals `reward(height)` in [ADR 0005](../adr/0005-tail-emission.md): `R0` of `11_900_615_348_891_210` atomic units, halved every `689_040` blocks, and at least `TAIL` = `300_000_000_000_000` atomic units (0.3 coins) from block `4_134_241`. That rate is decided. It is not pending.
- Fees are not folded into that subsidy by this spec. How miner fees combine with `reward(height)` is still open for #4. The subsidy integer itself is not open. Flag: #4 must use the same `R0` and `TAIL`.

## 10. Burns

`tx_type = 2`. Used when supply should fall in public, including the stabiliser's recommended disposal of bought coins ([treasury stabiliser](../treasury-stabiliser.md)).

- Inputs are ordinary ring inputs. Their amounts are confidential.
- Exactly one output, type 3 (burn). `public_amount` is the burned amount. `fee` is separate and public. Balance: inputs = burned amount + fee, under the commitment equation, with the burn commitment opened (`blinding` published) so `public_amount` is forced.
- `one_time_key` equals `hash_to_ec(Keccak("scs-coin/burn/v1" || burn_tag))` where `burn_tag` is the 32-byte value of `extra` tag `0x30` (required on a burn). `hash_to_ec` is Monero's map (`ge_fromfe_frombytes_vartime`, then multiply by 8), the same map as the key image. It is not `curve25519-dalek`'s Ristretto hash. Nobody knows the discrete log, so the output is unspendable. A verifier recomputes the point and rejects anything else. The function is not linked yet. It waits on the same advisory-clean `monero-oxide` release as the other `hash_to_ec` uses ([follow-ups](../follow-ups.md)).
- `view_tag = 0` and `enc_amount` is 16 zero bytes. The public amount is the only amount.
- Issued supply at a height is `pre-mine + sum of subsidies − sum of public burn amounts`, all `u128`. The subsidy function is [ADR 0005](../adr/0005-tail-emission.md). The shape of this equation is fixed here.

A burn is distinguishable. That is the point.

## 11. Transaction ids

Non-malleable ids are a requirement, not an implementation detail. Atomic-swap refunds are signed before the lock transaction is broadcast, and they name the lock transaction's id ([conversion.md](../conversion.md)). If a relay can flip a signature byte and change the id, the refund misses.

```text
txid       = BLAKE2b-256( utf8("scs-coin/txid/v1") || 0x00 || version || tx_type || prefix )
witness_id = BLAKE2b-256( utf8("scs-coin/witness/v1") || 0x00 || witness )
```

BLAKE2b-256 is unkeyed, 32-byte digest, RFC 7693. It is a standard hash, not a new primitive. It is **not** Monero's Keccak transaction hash, and there is no interoperation with Monero bytes. The domain strings stop this hash being reused as a key-derivation hash.

`prefix` is the fee, inputs, outputs, and extras, exactly as encoded in §5. The witness (CLSAG blobs, range proof, and any future adaptor witness) is outside `txid`.

Consequences:

- The spend signature's message is `clsag_message` below. It is `txid` plus a hash of the range-proof blob. It is not `witness_id`. `witness_id` hashes the whole witness, and the witness contains `clsag_blob`, so a signature over `witness_id` would commit to itself and could not be produced.
- A third party who changes the prefix changes `txid` and invalidates the signature. A third party who changes the range-proof blob changes the message and invalidates the signature. A third party who changes a CLSAG byte does not change `txid` or the range-proof hash. The block leaf still binds `witness_id`, so the included signature bytes cannot be swapped after the block commits to the leaf.
- Canonical scalar checks from the audited crate are required so a malleable second witness is rejected where the scheme allows one.

```text
range_binding = BLAKE2b-256( utf8("scs-coin/range-proof/v1") || 0x00 || range_proof_blob )
clsag_message = BLAKE2b-256( utf8("scs-coin/clsag-msg/v1") || 0x00 || txid || range_binding )
```

A burn has no range proof. Its `range_proof_blob` is empty, so `range_binding` is still defined and still excludes `clsag_blob`. `scs-crypto` computes this as `clsag_message`. The same `0x00` framing as `txid` is used so these hashes are not the length-prefixed SHA3 frame.
- Pre-signed refunds **must** reference `txid`, never `witness_id`.
- The block's commitment to a transaction binds both, so a witness cannot be swapped after inclusion while the header still checks out. The leaf is `BLAKE2b-256( utf8("scs-coin/leaf/v1") || 0x00 || txid || witness_id )`. The rest of the block header and the Merkle construction are #5. This spec only requires that whatever #5 defines, the leaf preimage includes both ids. Flag that dependency; do not invent the header here.

Pruning may drop witness bytes after verification. It must keep `witness_id`.

## 12. Extra fields

```text
extra = tag:u8 || len:u16 || value:bytes[len]
```

Tags in one transaction are unique and stored in ascending tag order. Unknown tags are invalid in version 1. Total `value` bytes across all extras must be ≤ the extra cap. The cap is an open parameter, **proposed** at 1024 bytes so a witness cannot be smuggled into `extra` and so spam has a bound. #5 confirms or replaces the proposal. It is not a v3 figure; v3 did not specify this codec.

| Tag | Name | Value | Rule |
|---|---|---|---|
| `0x01` | Transaction public key | 32-byte point | Required on standard and coinbase. One key. Additional recipients use `0x02`, not a second `0x01`. |
| `0x02` | Additional transaction public keys | `count:u8 \|\| point × count`, `count ≥ 1` | Optional. A second recipient uses this tag, as Monero does for additional transaction public keys. Version 1 is classic RingCT ([ADR 0009](../adr/0009-v1-classic-ringct.md)). Carrot does not define this tag. |
| `0x10` | Encrypted payment id | 8 bytes | Optional. A cleartext payment id is forbidden. Prefer subaddresses, as Monero does, over payment ids. |
| `0x20` | Swap adaptor hint | reserved | Invalid in version 1. Layout in §14. |
| `0x30` | Burn tag | 32 bytes | Required on burns, forbidden otherwise. Input to the unspendable hash-to-point. |

No free-form memo in version 1.

## 13. Fees

- `fee` is a public `u128` in atomic units, in the prefix, covered by `txid` and by the balance equation.
- A standard transaction and a burn transaction satisfy `sum(input amounts) = sum(output amounts) + fee` in `u128`, with the commitment form in §4. Overflow is invalid, not reduced modulo anything.
- Coinbase uses `fee = 0`. Its public amount is the subsidy (§9).
- `fee` must be a multiple of `FEE_STEP` atomic units, once #5 sets `FEE_STEP`. The step exists so wallets do not leak identity through a unique fee. Fifteen decimal places make a fine-grained fee more identifying, not less, so the step matters more than it would at 12 decimals. The integer is **pending TECH-INPUT v4**. This spec forbids a hard-coded step copied from Monero's current fee, because the unit size is different.
- A minimum relay fee and a per-output fee weight are mempool policy, also pending #5. Consensus still accepts a fee that meets the balance equation and the step. Relay may demand more. The split between consensus minimum and relay minimum must be written in #5; this spec only reserves the two roles.
- A pre-signed swap refund freezes `fee` inside `txid`. The relay policy has to keep a floor stable enough that a refund signed against that floor still relays. The floor's value is pending #5. Child-pays-for-parent is not a version-1 feature.

## 14. Reserved swap fields

Specified so the type numbers do not get reused. **Invalid in version 1.** Not a swap protocol. The protocol requirements are [conversion.md](../conversion.md).

Output type 4, `tail`:

```text
aggregate_spend_key: bytes32
refund_spend_key:     bytes32
refund_earliest_height: u64
adaptor_curve:        u8 = 1 ed25519 | 2 secp256k1
adaptor_point:        bytes32
```

Spend paths, when a future version enables them:

- the aggregate key (a plain Schnorr or EdDSA signature, not CLSAG), at any height at or after maturity;
- or the refund key, at or after `refund_earliest_height`.

Input type 4 is the witness for those paths. Extra tag `0x20` carries any public adaptor hint the future spec needs; version 1 rejects the tag.

These outputs are distinguishable from type 1. That is accepted because they are opt-in. Ordinary transfers do not gain a general timelock.

Joint keys for the **unscripted** side (SCS in the Monero role of a BTC swap) do not need type 4. They are a normal stealth output whose spend key is a sum of shares, plus a view secret the two parties share for that output only. No extra consensus rule.

## 15. Standard transaction checklist

A version-1 standard transaction is valid only if all of the following hold.

- `tx_type = 0`, `version = 1`, at least one type-1 input and at most the input cap in §5, between 1 and 8 type-1 outputs.
- One ring size, equal to the configured `RING_SIZE`, strictly increasing members, fresh key images.
- `extra` canonical, with tag `0x01` present.
- The group balance in §4 holds. CLSAG, when linked, shows each input matches its `pseudo_out`. The balance check does not wait on that link.
- `enc_amount` is 16 bytes. Consensus does not decrypt it.
- Each ring input carries a `pseudo_out`. `group_balance_holds` accepts `sum(pseudo_out) = sum(C) + fee·H`.
- `one_time_key`, `commitment`, `C_lo`, `C_hi`, `pseudo_out`, `key_image`, and every transaction public key pass `validate_tx_point` (canonical ed25519, prime-order subgroup, not the identity).
- Each confidential output carries `C_lo` and `C_hi`, and `C = C_lo + 2^64·C_hi`.
- At most 8 confidential outputs. `range_proof_kind = 3` ([ADR 0008](../adr/0008-two-limb-range-proofs.md)), and the crate accepts the blob. Until that prover is linked, a node rejects the transaction.
- Encodings are canonical, and the byte string is fully consumed.

## 16. Open questions

| Question | Why it is open | Where it closes |
|---|---|---|
| External audit of `range_proof_kind` 3, and the prover | Kind 3 is provisionally accepted ([ADR 0008](../adr/0008-two-limb-range-proofs.md)). The limb-combination argument is not audited. `monero-bulletproofs` 0.1.0 still pulls RUSTSEC-2026-0387 and RUSTSEC-2026-0620. | ADR 0008. #15 links a release that clears both advisories. Not an in-house prover. |
| `RING_SIZE` | Fixed size is required; the integer is not decided. 16 is Monero's published size and is only a candidate. | #5, **pending TECH-INPUT v4** |
| `FEE_STEP`, relay minimum, per-output weight, stable swap-fee floor | Policy numbers. A copied Monero fee would be wrong at 15 decimals. | #5 |
| Coinbase maturity | Design input proposes Monero's published window and does not record an acceptance. | #5 |
| How miner fees combine with `reward(height)` | This spec keeps the subsidy public and the fee public. The sum that may be paid to the miner is an emission rule. | #4 |
| Carrot enote layout | Deferred. Version 1 is classic Monero derivation ([ADR 0009](../adr/0009-v1-classic-ringct.md)). The 3-byte view tag, Janus anchor, and per-enote ephemeral key arrive with FCMP++, if that version adopts Carrot. | FCMP++ version. Not a version-1 pin. |
| Key-image evaluation | `Hp` is pinned to Monero `hash_to_ec`. The function is not linked. One test vector is pinned. Recomputation waits on an advisory-clean `monero-oxide`. | [docs/follow-ups.md](../follow-ups.md) |
| Group encoding | Decided in §4: ed25519 prime-order subgroup, cofactor cleared in the derivation, no 1/8 storage, no Ristretto on the wire. | This spec |
| FCMP++ blob layout, and transaction proofs under FCMP++ | No activation, audits unfinished, stressnet proofs incomplete. | A later format version |
| Swap execution, adaptor-signature scheme, timelock parameter | Shape only in v1. | Conversion follow-up, not M1 |
| Extra-byte cap (proposed 1024) and input cap (proposed 64) | Bounds are needed so a prefix cannot carry an unbounded witness or an unbounded ring list. The integers are proposals. | #5 |
| BLAKE2b-256 versus Keccak for `txid` | This spec chooses BLAKE2b-256 so the id is defined. Revisit only if a concrete interop need appears. There is no Monero byte interop. | Reopen only with a reason |

## 17. External cryptographer review

Not done. These items are in scope for that review. They are specified here so the review has a text. They are not signed off by it.

| Id | What is specified | Where |
|---|---|---|
| B1 | Version 1 uses classic Monero output derivation. Carrot is deferred. | [ADR 0009](../adr/0009-v1-classic-ringct.md), §8.1 |
| B2 | `C_lo` and `C_hi` are in the prefix. The check is `C = C_lo + 2^64·C_hi` on torsion-free points. | §8.2, [ADR 0008](../adr/0008-two-limb-range-proofs.md) |
| M3 | The 16-byte mask and the blinding are bound to the index, the one-time key, and, for the blinding, the amount. | §8.1 |
| M5 | `r_lo` is a full scalar. `r_hi = 2^{-64}·(r − r_lo)`. | §8.1, ADR 0008 |
| M6 | ed25519 prime-order subgroup, cofactor 8 only inside the derivation, no 1/8 storage. | §4 |
| M7 | Version-1 key images stay on Monero `Hp`. FCMP++ outputs are not in version-1 rings. | §7, ADR 0009 |

## 18. Out of scope

FCMP++ circuits and parameters. The swap protocol (messages, state machine, punish path). Wallet scanning code. Block header layout beyond the transaction-leaf preimage. The numeric emission function. Any mainnet parameter.

## 19. Licence

Structure adapted from the Monero Project's published transaction design is under the BSD-3-Clause notice reproduced in [ATTRIBUTION.md](../ATTRIBUTION.md). Copyright (c) 2014-2024, The Monero Project, with parts originally copyright (c) 2012-2013 The CryptoNote developers. The names of those projects and of their contributors are not used to endorse SCS Coin. No source file from those projects is copied into this repository. GPL-3.0 swap implementations are not copied.
