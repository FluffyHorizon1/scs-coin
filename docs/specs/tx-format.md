# Transaction format

**Design only. Not legal advice.** Private testnet and local use only. No mainnet, no token issuance, no public release, no live funds, and no real banking integration.

- Status: M1 specification. Version 1 of the format.
- Sources: TECH-INPUT v4 §2.1 (transaction row) and §6 (swap-ready fields). Decisions: [ADR 0002](../adr/0002-fully-private.md), [ADR 0003](../adr/0003-no-hard-peg.md), [ADR 0004](../adr/0004-emission-target-and-premine.md), [ADR 0005](../adr/0005-tail-emission.md), [ADR 0006](../adr/0006-fifteen-decimals-u128.md), [ADR 0008](../adr/0008-two-limb-range-proofs.md) (provisional).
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

`version` is a `u16`. Version **1** is this document: CLSAG membership, Bulletproofs+ ranges, and Carrot's legacy-compatible key hierarchy.

Rules:

- A parser rejects a version it does not implement. It does not skip unknown bytes.
- The block's consensus version, defined by #5, advertises the highest transaction version that block may contain. #5 has not published that timeline. Until it does, a private testnet accepts only version 1.
- A membership-proof change (FCMP++) is a **new transaction version**, not a new branch inside version 1. Mixed membership types in one transaction are invalid.
- New `extra` tags and new output types require a version bump. Version 1 rejects unknown tags and unknown output types. That is stricter than historical Monero `extra` handling, on purpose: arbitrary extra bytes fingerprint wallets and expand the signed message in ways verifiers then have to accept forever.
- `proof_system` in the witness must match the transaction version. Version 1 requires `proof_system = 1`.

## 4. Amounts, commitments, and the group

The atomic unit is `10^-15` coin ([ADR 0006](../adr/0006-fifteen-decimals-u128.md)). Every amount, fee, reward, and burn is a `u128` in atomic units. The genesis pre-mine of 1,600,000 coins is the integer `1_600_000 * 10^15`.

Points are 32-byte compressed encodings in the prime-order group the crypto-wrapper crate selects ([issue #2](https://github.com/FluffyHorizon1/scs-coin/issues/2)). This spec does not define a second group. Ed25519, as used by the published Monero designs and by `curve25519-dalek`, is the expected group. Ristretto versus the ed25519 cofactor handling is a #2 choice and is an open question in §16 only in the sense that this document must not fork the crate's choice.

A Pedersen commitment to an amount `v` with blinding `r` is

```text
C = r·G + v·H
```

`G` is the group base point. `H` is an independent generator obtained by the crate's hash-to-group, domain-separated from every other hash in this spec. Commitments are perfectly hiding and computationally binding, which is the standard Pedersen claim. We do not invent new generators.

The balance a verifier checks for a standard transaction:

```text
sum(C_in) - sum(C_out) - fee·H  =  r_net·G
```

with `fee` the public `u128` in the prefix. The spend authorisation shows knowledge of `r_net` together with the real spend key. No output amount is negative, and no amount wraps the field, because of the range proof (§8) and the output cap.

At most **16** outputs per transaction. That cap is Monero's published cap, adopted here so that even sixteen full-width `u128` amounts sum to less than `2^132`, far under the ed25519 subgroup order (about `2^252`). A verifier rejects a transaction over the cap before it verifies proofs.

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
| Outputs | 16 (§4) |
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
input = input_type:u8=1 || key_image:bytes32 || ring_size:u8 || offsets
offsets = offset:u64 × ring_size
```

- `key_image` is the linkability tag. Consensus stores it and rejects a second transaction, in this block or any ancestor, that repeats it. The same key image twice inside one transaction is invalid.
- `ring_size` is on the wire so the parser knows the vector length. Every ring input in the transaction carries the **same** size, and that size equals the consensus parameter `RING_SIZE`.
- `RING_SIZE` is an open consensus parameter (**pending TECH-INPUT v4**, #5). Monero's published ring size of 16 is the obvious candidate and is **not** adopted by this sentence. Until #5 sets it, a testnet configuration file may set one size for all nodes of that testnet, and transactions that disagree are invalid. Do not ship a silent default inside a library.
- The first `offset` is an absolute output index. Each later offset is a delta strictly greater than zero. Reconstructed indexes are strictly increasing. Duplicate members are invalid. Indexes that do not exist are invalid. Relative offsets follow Monero's published ring-member encoding; the BSD-3-Clause notice is in [ATTRIBUTION.md](../ATTRIBUTION.md).
- The one-time key and the commitment are loaded from chain state. They are not repeated in the input. Repeating them would let the two copies disagree.

The CLSAG signature for this input is **not** here. It is in the witness (§7). The message it signs is `txid`.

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

`clsag_blob` is the concatenation, in input order, of one canonical CLSAG encoding per ring input, as produced by the crate. Consensus checks the count, then calls the crate's verifier on each slice with message `txid`. A blob the crate rejects, including a non-canonical scalar, is an invalid transaction. This spec does not restate the scalar layout; the crate's documented encoding is the encoding. Pin the crate version in #2 and cite it here when it is pinned.

### Later: FCMP++

`input_type = 2` and a new `version` carry a full-chain membership proof over the output set (the published FCMP++ construction, Helios/Selene cycle). Rings, decoy offsets, and CLSAG blobs disappear in that version. Key images stay, because linkability is still required. The proof-system field is what makes that a fork switch rather than a rewrite of the prefix.

FCMP++ is not specified further. There is no mainnet activation and the design input records unfinished wallet features (hardware wallets, multisig, transaction proofs) on the stressnet build. Do not fill the blob layout in from a beta. A later version that replaces CLSAG with FCMP++ may adopt Carrot's newer key hierarchy (§8.1). Version 1 does not.

## 8. Outputs, stealth addresses, and range proofs

### 8.1 Output envelope

```text
output = output_type:u8 || one_time_key:bytes32 || commitment:bytes32
         || view_tag:u8 || enc_amount:bytes16 || tail
```

| `output_type` | Name | `tail` | Version 1 |
|---|---|---|---|
| 1 | standard stealth | empty | Accepted |
| 2 | coinbase stealth | `public_amount:u128 \|\| blinding:bytes32` | Coinbase only |
| 3 | burn | `public_amount:u128 \|\| blinding:bytes32` | Burn transactions only |
| 4 | swap lock | see §14 | Rejected until a later version |

`one_time_key` is the one-time stealth public key. The sender derives it so the recipient can recognise and spend it, and so a third party cannot link it to the recipient's address.

Version 1 uses Carrot's **legacy-compatible** key hierarchy (Ledger review). The newer Carrot hierarchy is not a version-1 key. It cannot be spent with CLSAG on a hardware device. A later transaction version that replaces CLSAG with FCMP++ may adopt that newer hierarchy (§7). Version 1 must not mix the two. The derivation itself stays the published Carrot specification, pinned with the crate in #2, and the pin must be the legacy-compatible hierarchy. This document does not transcribe that derivation: a transcription would drift from the spec and would be a second, un-reviewed implementation.

`view_tag` is one byte, computed from the shared secret the way that same legacy-compatible Carrot specification says, so a wallet can skip outputs that are not its own. Exact hash inputs are the pinned Carrot spec (open until #2 pins a commit: §16).

#### Encrypted amount

`enc_amount` is 16 bytes. Monero's post-Bulletproofs `ecdhInfo.amount` is 8 little-endian bytes: the `u64` amount XORed with 8 bytes taken from a hash of the sender-recipient shared secret, while the commitment blinding is derived separately and is not stored in that field. Eight bytes cannot hold a 15-decimal `u128`. Version 1 widens the field to 16 bytes and keeps the same shape.

```text
enc_amount  = amount_le XOR amount_mask
amount_le   = u128, little-endian, 16 bytes
amount_mask = 16 bytes
```

`amount_mask` is the first 16 bytes of the domain-separated SHA3-256 already implemented in `scs-crypto` (`domain_separated_sha3_256`), with domain UTF-8 `scs-coin/amount/v1` and message the shared secret. That separates it from the view tag, from `H`, and from the commitment blinding. The blinding `r` is derived from the same shared secret under the domain UTF-8 `scs-coin/amount-blinding/v1` and is not written into `enc_amount`. The recipient XORs the mask off, reads `v` as a little-endian `u128`, and checks that `C` opens to that `v` with `r`.

The hash is not implemented on this path in `scs-crypto`. `encode_encrypted_amount` and `decode_encrypted_amount` XOR a caller-supplied 16-byte mask with the little-endian amount. Tests pass a fixed placeholder (`NOT-A-ECDH-MASK!`). That placeholder is not a key and not a hash. A standard output's amount is not elsewhere in the transaction. The commitment binds it.

### 8.2 Range proofs

One aggregated Bulletproofs+ proof covers every **confidential** output in the transaction (type 1, and a swap lock if a future version makes those amounts confidential). Public coinbase and burn outputs are not inside that proof; their amounts are clear and their commitments are opened (§9, §10).

```text
range_proof_kind = u8
range_proof_len  = u32
range_proof_blob = bytes[range_proof_len]
```

The blob is the canonical aggregated Bulletproofs+ encoding from the audited crate (paper: Chung, Han, Kim, Seo, <https://eprint.iacr.org/2020/735>). Verification cost and size formulas in the design input are estimates for #4/#5 and M2 to benchmark. They are not consensus constants.

Version 1 sets `range_proof_kind = 3`. That is the provisional two-limb construction in [ADR 0008](../adr/0008-two-limb-range-proofs.md). For each confidential output, in output order:

```text
v = v_lo + 2^64 · v_hi
C = C_lo + 2^64 · C_hi
```

`v_lo` and `v_hi` are each in `[0, 2^64)`. The aggregated proof is one 64-bit Bulletproofs+ over the limb list `v_lo, v_hi` for output 0, then the same pair for output 1, and so on. The output's published commitment is the combined `C`. The limb commitments are the public inputs of that proof. A verifier checks `C = C_lo + 2^64 · C_hi` and checks the aggregated proof. The integer balance, including the low-limb carry, is the one in ADR 0008.

`scs-crypto` implements the split and the carry check. It does not implement the proof. A node must still refuse a confidential output until an advisory-clean prover is linked ([#15](https://github.com/FluffyHorizon1/scs-coin/issues/15)).

### 8.3 Why a single 64-bit proof does not fit

A 64-bit Bulletproofs+ proves `v ∈ [0, 2^64)`. At 15 decimal places, `2^64 - 1` atomic units is only about **18,446.74 coins**. The genesis treasury output is 1,600,000 coins. An exchange cold-wallet sweep of that output cannot be a single 64-bit range. Monero's published proofs and the `monero-oxide` proofs this project intends to wrap are 64-bit. dalek's original Bulletproofs crate, as recorded in the design input, is also limited to 64-bit ranges. So "use the audited 64-bit prover unchanged, on the raw `u128`" does not work.

| Kind | `range_proof_kind` | How | What it costs | Risk |
|---|---|---|---|---|
| A. Cap outputs | 1 | Consensus rule: each confidential output is `< 2^64` atomic units. Large values split across outputs. Proofs stay the audited 64-bit aggregate. | Proof size unchanged from a 64-bit aggregate. The 1,600,000 treasury needs on the order of ninety outputs, which **exceeds the 16-output cap**. So a treasury move would be many transactions, with a distinctive shape. | Fingerprints the treasury. Fights the output cap. |
| B. Native 128-bit | 2 | Generalise the prover and verifier to `n = 128`. | Larger proof and roughly twice the multi-exponentiation (design-input estimate; benchmark in M2). | New proof code. The audited Monero and `monero-oxide` provers are 64-bit. New code is a new audit, which [ADR 0001](../adr/0001-from-scratch-rust.md) forbids us to skip. |
| C. Two limbs | 3 | `v = v_lo + 2^64 · v_hi`, commit `C = C_lo + 2^64 · C_hi`, blinding split the same way, and prove both limbs with one aggregated **64-bit** Bulletproofs+. | Same size class as B. The limb-combination check is a small extra equation. | Reuses the audited 64-bit prover. The new code is the combination check, which still needs review, but it is not a new range proof. **Provisionally accepted in [ADR 0008](../adr/0008-two-limb-range-proofs.md) (CTO, 29 Nov 2026), flagged for external audit.** |

Kind **3** is the provisional rule. A node must still refuse a confidential output until an advisory-clean 64-bit prover is linked and the limb-combination check is in the verifier. That follow-up is [#15](https://github.com/FluffyHorizon1/scs-coin/issues/15). `scs-crypto` has the integer split only. Shipping kind 1 because it is the only crate on hand would make the genesis output unspendable as a single output and would hide that fact behind a wallet workaround. Kind 2, and kind 3's prover, must not be implemented by rewriting the prover in SCS code.

Public coinbase and burn outputs do not wait on this question: their amounts are opened in cleartext (§9, §10).

## 9. Coinbase

`tx_type = 1`.

- Exactly one input, type 3, carrying the block height.
- Exactly one output, type 2 (coinbase stealth).
- `fee = 0`. The subsidy is `public_amount`, not a fee.
- No CLSAG, no ring, no range proof. `proof_system` is omitted: the witness is empty and `witness_id` hashes the empty witness under its domain tag (§11).
- `commitment` must equal `blinding·G + public_amount·H`. The blinding is published in `tail`, so anyone can check the opening. The amount is therefore public.
- `enc_amount` uses the same 16-byte little-endian mask as a standard output (§8.1), so a wallet scans coinbases with the same path. It must decrypt to `public_amount`.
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
- `one_time_key` equals `HashToPoint("scs-coin/burn/v1" || burn_tag)` where `burn_tag` is the 32-byte value of `extra` tag `0x30` (required on a burn). Hash-to-point is the crate's, domain-separated. Nobody knows the discrete log, so the output is unspendable. A verifier recomputes the point and rejects anything else.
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

- The spend signature's message is `txid`. A third party who changes the prefix invalidates the signature.
- A third party who changes the witness either fails verification or, if a second valid witness existed, still leaves `txid` the same. Canonical scalar checks from the audited crate are required so a malleable second witness is rejected where the scheme allows one.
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
| `0x02` | Additional transaction public keys | `count:u8 \|\| point × count`, `count ≥ 1` | Optional. Carrot may need these; the pinned spec wins if it uses a different channel. |
| `0x10` | Encrypted payment id | 8 bytes | Optional. A cleartext payment id is forbidden. Prefer subaddresses, as in the published Carrot / Monero direction, over payment ids. |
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

- `tx_type = 0`, `version = 1`, at least one type-1 input and at most the input cap in §5, between 1 and 16 type-1 outputs.
- One ring size, equal to the configured `RING_SIZE`, strictly increasing members, fresh key images.
- `extra` canonical, with tag `0x01` present.
- Commitments and the public fee satisfy the balance equation, checked inside CLSAG verification.
- `enc_amount` is 16 bytes under §8.1. For a standard output it decodes, under the amount mask, to the amount committed in `C`.
- `range_proof_kind = 3` (§8.2, [ADR 0008](../adr/0008-two-limb-range-proofs.md)), and the crate accepts the blob. Until that prover is linked, a node rejects the transaction.
- Encodings are canonical, and the byte string is fully consumed.

## 16. Open questions

| Question | Why it is open | Where it closes |
|---|---|---|
| External audit of `range_proof_kind` 3, and the prover | Kind 3 is provisionally accepted ([ADR 0008](../adr/0008-two-limb-range-proofs.md)). The limb-combination argument is not audited. `monero-bulletproofs` 0.1.0 still pulls RUSTSEC-2026-0387 and RUSTSEC-2026-0620. | ADR 0008. #15 links a release that clears both advisories. Not an in-house prover. |
| `RING_SIZE` | Fixed size is required; the integer is not decided. 16 is Monero's published size and is only a candidate. | #5, **pending TECH-INPUT v4** |
| `FEE_STEP`, relay minimum, per-output weight, stable swap-fee floor | Policy numbers. A copied Monero fee would be wrong at 15 decimals. | #5 |
| Coinbase maturity | Design input proposes Monero's published window and does not record an acceptance. | #5 |
| How miner fees combine with `reward(height)` | This spec keeps the subsidy public and the fee public. The sum that may be paid to the miner is an emission rule. | #4 |
| Carrot hash inputs, on the legacy-compatible hierarchy | Version 1 uses Carrot's legacy-compatible hierarchy (Ledger review, §8.1). The newer hierarchy is deferred to an FCMP++ version because it cannot be spent with CLSAG on a hardware device. The exact hash inputs are still the pinned spec, not a paraphrase. | #2 pins the legacy-compatible commit |
| Group encoding details the crate exposes (cofactor / Ristretto) | One group, chosen in the wrapper, not here. | #2 |
| FCMP++ blob layout, and transaction proofs under FCMP++ | No activation, audits unfinished, stressnet proofs incomplete. | A later format version |
| Swap execution, adaptor-signature scheme, timelock parameter | Shape only in v1. | Conversion follow-up, not M1 |
| Extra-byte cap (proposed 1024) and input cap (proposed 64) | Bounds are needed so a prefix cannot carry an unbounded witness or an unbounded ring list. The integers are proposals. | #5 |
| BLAKE2b-256 versus Keccak for `txid` | This spec chooses BLAKE2b-256 so the id is defined. Revisit only if a concrete interop need appears. There is no Monero byte interop. | Reopen only with a reason |

## 17. Out of scope

FCMP++ circuits and parameters. The swap protocol (messages, state machine, punish path). Wallet scanning code. Block header layout beyond the transaction-leaf preimage. The numeric emission function. Any mainnet parameter.

## 18. Licence

Structure adapted from the Monero Project's published transaction design is under the BSD-3-Clause notice reproduced in [ATTRIBUTION.md](../ATTRIBUTION.md). Copyright (c) 2014-2024, The Monero Project, with parts originally copyright (c) 2012-2013 The CryptoNote developers. The names of those projects and of their contributors are not used to endorse SCS Coin. No source file from those projects is copied into this repository. GPL-3.0 swap implementations are not copied.
