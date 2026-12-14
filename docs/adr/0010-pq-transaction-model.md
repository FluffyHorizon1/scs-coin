# ADR 0010: Post-quantum transaction model

- Status: Accepted as a testnet design decision only. Not built. Not audited. Legal Counsel review pending; do not merge until it lands.
- Date: 2026-12-05
- Decision: Finnian (relayed by Han, 5 Dec 2026). No bot is a signer.
- Supersedes in part: [ADR 0002](0002-fully-private.md) (holder-initiated view keys) and [ADR 0004](0004-emission-target-and-premine.md) (the treasury view key). The short note is under "View keys and disclosure". Emission amounts, public coinbase and genesis values, and the rejection of a transparent mode still stand.

**Testnet only.** No shielded testnet exists yet. This record does not authorise a launch, a mainnet, a token sale, a listing, or a release. The design is unbuilt, unstandardised and unaudited. "Quantum-resistant" names a design goal. It is not an audited or demonstrated property. We make no claim of security against quantum or classical adversaries; the design aims to remove known Shor-breakable components, and that aim is unbuilt and unaudited.

## Context

[ADR 0002](0002-fully-private.md) records a fully private chain and rejects a transparent transfer mode. Amounts are 15-decimal `u128` values ([ADR 0006](0006-fifteen-decimals-u128.md)). [ADR 0008](0008-two-limb-range-proofs.md) provisionally planned one aggregated 64-bit Bulletproofs+ over two limbs of that `u128`, with Pedersen commitments. Those commitments bind only while the discrete logarithm is hard. Elliptic-curve stealth delivery (ECDH) fails under the same break.

A quantum adversary that runs Shor's algorithm solves the discrete logarithm and breaks ECDH. Pedersen commitments then lose binding, and an attacker can open a commitment to a different amount and create coins. Recorded ECDH traffic can be opened later and the payment graph reconstructed. The quantum threat model is [docs/pq/threat-model.md](../pq/threat-model.md).

Hash-based STARK soundness rests on hash functions. Grover's algorithm is at most a quadratic speedup against unstructured search, including hashes and RandomX (RandomX is hashes and AES). Whether that speedup is a practical proof-of-work break is a planning assumption, not a proven property (see Aggarwal et al., [arXiv:1710.10377](https://arxiv.org/abs/1710.10377), cited in [threat-model.md](../pq/threat-model.md) §1.2). The private-testnet specification already names RandomX ([consensus-parameters.md](../specs/consensus-parameters.md)). No testnet using it is running.

## Decision

### Private from day one

The main track is a hash-based STARK shielded pool. It is the transaction model, including on the private testnet.

- A note is a hash commitment. Commitments form a Merkle tree.
- A spend publishes nullifiers.
- One STARK proves membership, nullifier correctness, balance, range, and spend authority. Balance is the `u128` limb equation with carries. The fee is a public input to that equation. Spend authority is knowledge of a hash-key preimage.

About 185–330 KB per spend is accepted for testnet planning only. Those endpoints are not a measurement of this circuit, and 330 KB is a reported value, not an upper bound. This circuit's size is unknown and could fall outside that range. The two sources do not use the same soundness target, so the sizes are not like for like. A Mazze proof-system note reports a measured Plonky3 2-in/2-out proof of about 185 KB at 128 bits of proven soundness (<https://docs.mazze.io/shielded-space/proof-system>). A Terlos white paper (October 2026; the paper calls the system beta and not independently audited) reports about 230–330 KB, with transfers around 300–330 KB, at 102 bits of proven soundness (<https://docs.terlosonstacks.xyz/whitepaper/terlos-whitepaper.pdf>). The arithmetic against the block cap is in [block-fee-budget.md](../pq/block-fee-budget.md). The 12 and 21 figures there are upper bounds on spends per block, because the block header, the coinbase, and other per-spend bytes are not sized. The bake-off below replaces the estimates with measurements before they are treated as final.

### No transparent mode

[ADR 0002](0002-fully-private.md) stands. This ADR does not amend it to add a transparent mode. Transparent transactions exist only as internal test scaffolding that never ships: feature-gated, absent from a testnet genesis, and absent from default, testnet, and release builds.

### Visible issuance, public fees

Coinbase notes and genesis notes enter the pool with visible values. Fees are public. This is supply auditability, not a transparent mode. The substance of the checks in [ADR 0004](0004-emission-target-and-premine.md) and [ADR 0005](0005-tail-emission.md) is unchanged: the 1,600,000 genesis allocation and each later subsidy stay publicly checkable. Ordinary transfers stay inside the pool.

### Note encryption

ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) is used to establish a shared secret per output, from which note-encryption keys would be derived. The ciphertext is 1,088 bytes per output. The recipient would find notes by trial decapsulation. The KEM is a published standard. The AEAD, the KDF, and the note format are not specified yet.

### Signatures outside the pool

Spend authority is the in-STARK preimage statement. A routine spend carries no ML-DSA signature. A public per-spend signature key would link spends. FIPS 204 defines no key re-randomisation for ML-DSA.

| Role | Scheme | Use |
|---|---|---|
| Node identity, release signing, cold-device approval | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) | Out of pool. Cold-device approval signs a spend's sighash before the hot wallet produces the STARK. |
| Treasury and recovery | SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | Out of pool. Hash assumptions only. |
| Reserved | FN-DSA | An algorithm ID only. FIPS 206 is not a published standard. No implementation is authorised. |

The selected ML-DSA parameter set is ML-DSA-65, as named in FIPS 204. An earlier planning draft named ML-DSA-44. That draft is not this decision.

The selected SLH-DSA parameter set is SLH-DSA-SHA2-128s. FIPS 205 Table 2 also defines SLH-DSA-SHAKE-128s, which has the same public-key and signature sizes. This ADR picks SHA2. That parameter-set choice can be revised before the 23 Dec 2026 design freeze.

Every key and every signature carries an algorithm ID. This ADR assigns no numeric ID values. It reserves no algorithm ID for a view key, a disclosure proof, or any other disclosure tool.

FIPS sizes, which are specification constants: ML-DSA-65 public key 1,952 bytes, signature 3,309 bytes; SLH-DSA-SHA2-128s public key 32 bytes, signature 7,856 bytes; ML-KEM-768 ciphertext 1,088 bytes.

NIST security categories, as claimed by NIST and not demonstrated by this design: ML-KEM-768 category 3 (FIPS 203), ML-DSA-65 category 3 (FIPS 204), SLH-DSA-SHA2-128s category 1 (FIPS 205 Table 2).

### Proof of work

Keep RandomX. Treating Grover as not a practical threat to it is the planning assumption cited above, not a proven property. This ADR does not retune RandomX, ASERT, the 120-second target, or the emission schedule. No testnet is running.

### ADR 0008 and the limb split

This ADR supersedes ADR 0008's planned Bulletproofs+ range proofs. An attacker who breaks their binding can create coins out of nothing. The proofs will not be built. No Bulletproofs+ prover is implemented. A placeholder module (`crates/scs-crypto/src/range_proof.rs`, including the uninhabited `BulletproofsPlus` type and `prove_bulletproofs_plus`, which returns an error) remains and is to be removed or retired by a later pull request. The `u128` limb split from pull request #14 stays as amount plumbing. It is integer arithmetic on the amount. It does not depend on a curve. `deny.toml` stays strict: the advisories that a Bulletproofs+ dependency would have pulled remain unignored.

### Prover

The prover is chosen by the PQ-3a bake-off, not by this ADR. The candidates exercised there are Plonky3 (uni-stark with hiding FRI), Stwo, and Winterfell, on a reduced membership-plus-nullifier AIR. The bake-off measures proof size, prove time, verify time, and zero knowledge, and the written choice is what consensus code may pin.

Plonky3 is eligible only if that bake-off shows a fix or a workaround for [Plonky3 issue #2590](https://github.com/Plonky3/Plonky3/issues/2590). That issue reports that `p3-batch-stark` sends each AIR's LogUp terminal unmasked, so private lookup values leak even when hiding FRI is used. The issue states that soundness is unaffected and that the leak is in the protocol. Every candidate gets a lookup-leak / zero-knowledge test, including a candidate that claims to avoid batch-stark.

### Lattice ring confidential transactions

The lattice ring-CT spike is dropped. It is not a milestone and not a research track of this decision.

### View keys and disclosure

Decided. There are no view keys. There is no per-note disclosure and no selective disclosure. The design is fully private only. This ADR reserves no hook, no field, and no algorithm ID for a view key or for selective disclosure.

This ADR supersedes in part [ADR 0002](0002-fully-private.md) and [ADR 0004](0004-emission-target-and-premine.md). Those records keep their original text. Each has an Amendment (5 Dec 2026) naming the passages that no longer apply: the holder-initiated view keys in ADR 0002, and the treasury view key in ADR 0004. Legal Counsel has been told that this pool has no opt-in visibility. That notice is not Legal Counsel's review of this design change.

With no treasury view key, treasury and genesis holdings cannot be proven from the chain. Coinbase and genesis values are visible on entry, but later movements are private. Off-chain treasury attestation is an open item for Finnian. Possible options are signed statements and auditor access to wallet records. This ADR does not pick a method.

### Review gates

Two gates, with different scope.

1. **Internal review before outside testnet users.** An internal review of the zero-knowledge argument and of the in-circuit hash choice is enough before outside testnet users are admitted. The hash choice is algebraic (Poseidon2) against a conservative hash (SHA-3 or BLAKE). This ADR does not pick the hash.
2. **External review before anything beyond testnet.** An external cryptographer review is a hard gate before anything beyond testnet. This ADR authorises no spend on that review. Preparing a review pack is not permission to engage or pay a reviewer.

**Accepted risk.** Soundness flaws, zero-knowledge flaws, or weaknesses in the algebraic hash may go undetected without external cryptanalysis. That risk is accepted for admitting outside testnet users after the internal review only. It is also recorded in [threat-model.md](../pq/threat-model.md). The external review still stands before anything beyond testnet.

Flag for Legal Counsel: whether admitting outside testnet users on an internal review only creates regulatory or promotion exposure is for Legal Counsel to judge. This sentence is not that judgment.

The generic IOP-to-SNARG construction has a quantum-random-oracle argument (Chiesa, Manohar, and Spooner, [ePrint 2019/834](https://eprint.iacr.org/2019/834)). Whether a chosen prover, its parameters, and its hash inherit that argument is review work. It is not settled here. Poseidon2 is less cryptanalysed than SHA-3 or BLAKE. That gap is part of the accepted risk.

### Legal Counsel

Legal Counsel's review of this design change is pending. Do not merge until it lands.

### Design freeze

These documents feed a regulator application pack. Drafts of that pack are due on Friday 18 December 2026. The design freezes on Wednesday 23 December 2026.

Once frozen on 23 Dec 2026, any design change needs Finnian's OK and a controlled update. A controlled update is a dated amendment of this ADR, or a successor ADR, reviewed before it replaces this text. An example is the prover bake-off ruling Plonky3 out over [Plonky3 issue #2590](https://github.com/Plonky3/Plonky3/issues/2590).

The freeze does not mean the design has been built or audited. The pack must not describe the design as built, tested, or audited. We make no claim of security against quantum or classical adversaries; the design aims to remove known Shor-breakable components, and that aim is unbuilt and unaudited. Testnet only. The SLH-DSA-SHA2-128s choice can be revised before this freeze.

## Consequences

- Testnet block planning uses a 4 MB cap, tunable, sized around the 185–330 KB spend estimates. Fees are a per-byte term with no witness discount for proof bytes, plus a proof-verify cost component. Coefficients wait on measured proof size and verify time. See the budget note.
- Wallet scanning is trial decapsulation under ML-KEM-768. With no view key, a wallet cannot hand a third party a scan capability. The wallet that scans holds the decapsulation key.
- The intended rule, which is not built, is that consensus decoders reject non-canonical field elements and non-canonical digests. The threat model states that requirement. Transaction-id binding is an open item there, not a solved property.
- The PQ-4 testnet genesis reset, when it is built, still needs Finnian's OK at the time it happens. This ADR does not give that OK.
- This record changes documentation only. It does not change Rust code, consensus parameters, CI, or `deny.toml`.

## What this ADR does not decide

- The prover, the in-circuit hash, and the numeric algorithm IDs.
- Fee coefficients, the minimum relay fee, and the byte interpretation of the 4 MB cap once it becomes a consensus constant. The budget note shows the arithmetic and labels the estimates.
- Deployment of a reset testnet genesis.
- Any mainnet parameter.
- Which off-chain method, if any, attests treasury and genesis holdings after they move. Owner: Finnian. Signed statements and auditor access to wallet records are options. None is chosen.
- The SCS ↔ BTC swap in [conversion.md](../conversion.md) relies on a shareable lock view key. This ADR decides there is no view key. How that swap can work without one is open. This item does not add a view key.
- Exchange proof of reserves. It is undecided. The earlier private reserve proof is superseded history, not a current method.
