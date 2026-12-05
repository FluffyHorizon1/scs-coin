# Post-quantum threat model

**Design only. Not legal advice.** Private testnet only. No mainnet, no token issuance, no public release, and no real funds.

This document is the quantum adversary model for [ADR 0010](../adr/0010-pq-transaction-model.md). The v1 model in [threat-model.md](../threat-model.md) still describes the earlier design. Where the two disagree on the proof system, view keys, or stealth delivery, ADR 0010 is the later decision.

Status follows that ADR: Accepted as Finnian's decision, relayed by Han on 5 Dec 2026. Legal Counsel review pending; do not merge until it lands. No bot is a signer.

## Status: unbuilt and unaudited

The design described here is not built. It is not audited. We do not claim it is secure against all quantum attacks.

- **There is no shielded testnet yet.** Planned step: do not describe a shielded network as running. A later genesis reset still needs Finnian's OK when it is actually proposed.
- **No external cryptographic review has been done, and none is funded.** Planned step: keep that review as a hard gate before anything beyond testnet, and authorise no spend on it.
- **No prover audit covers zero-knowledge.** [Plonky3 issue #2590](https://github.com/Plonky3/Plonky3/issues/2590) reports that `p3-batch-stark` sends LogUp terminals unmasked, so private lookup values leak even with hiding FRI. Planned step: test every bake-off candidate for that leak, and treat Plonky3 as eligible only if the bake-off shows a fix or a workaround.
- **Poseidon2 has had less cryptanalysis than conservative hashes** such as SHA-3 or BLAKE. Planned step: review that choice internally before outside testnet users are admitted, and again in the external review before anything beyond testnet.
- **The PQ libraries are unaudited.** Planned step: pin the verifier that is chosen, test it against FIPS known answers, and check it with a second implementation.
- **FN-DSA is not standardised.** FIPS 206 is not a published standard. Mitigation: reserve an algorithm ID and do not implement the scheme.
- **RandomX carries a rented-hashrate 51% risk.** Planned step: settle that risk before any public phase. This private testnet does not remove it.
- **Throughput is roughly 0.1–0.17 tx/s at 4 MB blocks (an estimate).** The [block budget](block-fee-budget.md) floors are 0.100 and 0.175 spends per second at the 185–330 KB endpoints. Roughly 0.1–0.17 tx/s is that range, stated coarsely. Planned step: replace it with measured proof sizes before anyone quotes it as capacity.
- **A new pool starts with a small anonymity set.** Mitigation: say the set is small wherever the testnet is described. A uniform transaction shape does not add users.
- **The ZK argument and hash choice have only an internal review before outside testnet users join.** Mitigation: this is an accepted risk, recorded in this file and in ADR 0010. An external cryptographer review is still required before anything beyond testnet.

## Accepted risk

Decided by Finnian, relayed by Han on 5 Dec 2026.

An internal review of the zero-knowledge argument and of the Poseidon2 / hash choice is enough before outside testnet users are admitted. The risk that is accepted is that a soundness flaw, a zero-knowledge flaw, or a weakness in the algebraic hash may go undetected without external cryptanalysis.

An external cryptographer review is still a hard gate before anything beyond testnet. No spend on that review is authorised.

## 1. Quantum adversary

### 1.1 Shor's algorithm

- **Capability.** A cryptographically relevant quantum computer runs Shor's algorithm and solves the discrete logarithm, and it breaks elliptic-curve Diffie-Hellman.
- **Effect on the superseded design.** Pedersen commitments lose binding. An attacker who can open one commitment to two amounts can create coins, and confidential amounts then hide the mint. Elliptic-curve stealth addresses fail in the other direction: traffic recorded today can be deanonymised once the ECDH secret is recoverable. Both failures are retrospective against any chain that already published those objects.
- **Mitigation in ADR 0010.** Spends are hash-commitment notes in a Merkle tree, with nullifiers, and one STARK for membership, nullifier correctness, balance, range, and spend authority. Note delivery is ML-KEM-768 (FIPS 203), not ECDH. Binding and delivery therefore do not rest on the discrete logarithm.
- **Residual risk.** A hash break, a STARK soundness bug, or an ML-KEM break replaces the discrete-log failure. Those are the sections below. The pool does not use an elliptic curve for binding or for note delivery, and the out-of-pool signatures are ML-DSA-65 and SLH-DSA-128s. ML-DSA-65 and ML-KEM-768 rest on lattice assumptions. A lattice break is a different adversary from Shor, and this section does not analyse it.

### 1.2 Grover's algorithm

- **Capability.** Grover's algorithm is at most a quadratic speedup against unstructured search. That covers preimage search on the hashes inside a STARK and inside SLH-DSA-128s, and it covers RandomX, which is built from hashes and AES.
- **Proof of work.** A quadratic mining speedup is not a practical attack. Quantum mining pays for a slow logical clock and for error correction, and the difficulty adjustment absorbs a change in hashrate. ADR 0010 keeps RandomX. This model does not treat Grover as a reason to replace it. The reference the planning decision relies on for the impracticality of quantum mining is Aggarwal, Brennen, Lee, Santha, and Tomamichel, [arXiv:1710.10377](https://arxiv.org/abs/1710.10377).
- **Hashes.** A 128-bit classical preimage target is a thinner target once Grover applies. Output length and the STARK security claim have to be read with that quadratic bound in mind. Choosing the length is part of the hash and parameter review in the accepted-risk section. This document does not set a bit length.
- **Residual risk.** Grover does not, by itself, mint coins or link notes. It reduces search cost. Parameter selection that ignores the quadratic bound would overstate the hash margin.

## 2. Harvest-now-decrypt-later deanonymisation

- **Capability.** The adversary stores the chain and the network traffic now, and decrypts or links it after a later cryptanalytic break.
- **What Shor makes recoverable.** On a chain that used ECDH stealth addresses and classical public-key encryption of notes, the stored traffic becomes a payment graph when the discrete logarithm falls. Pedersen openings become malleable at the same time, which is an inflation failure as well as a privacy failure.
- **Mitigation.** The pool is private from the first block. Note ciphertexts are ML-KEM-768 from day one, so the stored note bodies are not ECDH ciphertexts. A later elliptic-curve break does not open them. There is no transparent historical mode on this chain to link back to, because transparent transactions never ship ([ADR 0002](../adr/0002-fully-private.md), ADR 0010).
- **Residual risk.** A later break of ML-KEM itself would decrypt notes recorded under ML-KEM. Public data was never encrypted and stays public: fee amounts, coinbase and genesis values, nullifiers, commitments, proof bytes, timings, and peer addresses. Network observers are unchanged from the v1 model.

## 3. Prover soundness and zero-knowledge leakage

### 3.1 Soundness

- **Capability.** A proof that verifies for an untrue statement: a note that was not in the tree, a nullifier that does not match the note, a balance that mints, or an amount outside the legal range. Confidential notes then hide the new coins. Detection has to happen in the verifier.
- **Mitigation.** One proof covers membership, nullifier correctness, balance (the `u128` limb equation with carries, fee public), range, and spend authority. The prover is whatever the PQ-3a bake-off pins, with a written zero-knowledge argument, differential test vectors, and a fuzzed decoder. The generic IOP-to-SNARG construction has a quantum-random-oracle argument (Chiesa, Manohar, and Spooner, [ePrint 2019/834](https://eprint.iacr.org/2019/834)). Inheritance by the pinned prover, its parameters, and its hash is not shown in this document. It is review work.
- **Residual risk.** The accepted risk above. An internal review can miss a soundness flaw that external cryptanalysis would have caught. That residual is accepted before outside testnet users, and it is not accepted as a substitute for the external review beyond testnet.

### 3.2 Zero-knowledge leakage, including Plonky3 #2590

- **Capability.** The proof verifies, and it also leaks a witness: an amount, a spending key, a nullifier preimage, or a lookup tuple. Hiding the FRI transcript is not the same as hiding every value the protocol sends.
- **Plonky3 issue #2590.** [Issue #2590](https://github.com/Plonky3/Plonky3/issues/2590) (opened 29 Oct 2026) reports that `p3-batch-stark` sends each AIR's LogUp terminal unmasked. The terminal is a deterministic function of that AIR's private lookup tuples and of public challenges. Proofs are therefore not zero knowledge when lookups touch private values, even with `HidingFriPcs`. The issue states that soundness is not affected and that a correct implementation of the current protocol leaks in the same way. Plonky3's own architecture note says a hiding polynomial-commitment scheme alone does not make a STARK zero knowledge.
- **Mitigation.** Plonky3 is eligible only if the PQ-3a bake-off shows a fix or a workaround for #2590. Every candidate, not only Plonky3, gets a lookup-leak / zero-knowledge test: two witnesses for one statement must be indistinguishable at the values the proof publishes, and a small secret in an otherwise known trace must not be recoverable from those values.
- **Residual risk.** A test that covers the published terminals can still miss a leak in another auxiliary value. The accepted risk covers an undetected zero-knowledge flaw. None of the candidate provers has an audit that this document can cite as covering zero knowledge of our circuit.

## 4. Hash choice

- **Algebraic hash.** Poseidon2 is the usual in-circuit candidate. It is cheaper inside the AIR. It has had less public cryptanalysis than SHA-3 or BLAKE.
- **Conservative hash.** SHA-3 or BLAKE costs more constraints. The proofs get larger or slower. The public cryptanalysis is deeper.
- **What is decided.** ADR 0010 does not pick. The internal review of this choice is the gate before outside testnet users. The external review is the gate before anything beyond testnet.
- **Residual risk.** A weakness in the algebraic hash may go undetected without external cryptanalysis. That sentence is part of the accepted risk, not a reason to pretend the internal review was an external one. A STARK whose hash does not match the hypotheses of the quantum-random-oracle argument does not inherit that argument automatically.

## 5. Implementation risks

### 5.1 Side channels

- **Capability.** Variable-time operations on secrets leak through timing, cache, or branch behaviour. ML-DSA signing uses rejection sampling, so signing time varies with the attempt count. A prover or a decapsulation routine that is not constant time leaks the witness or the note.
- **Where it applies.** Out-of-pool ML-DSA-65 (node identity, release signing, cold-device approval) and SLH-DSA-128s (treasury and recovery) sign on devices that an observer may share. In-pool proving and ML-KEM decapsulation run on the hot wallet.
- **Mitigation.** Implementations that perform secret-dependent work are reviewed for timing leaks before outside testnet users. Known-answer tests pin the verifier. A second implementation checks the verifier differentially. A "constant-time" or "verified" claim on a crate is not an audit.
- **Residual risk.** Rejection sampling makes ML-DSA signing time variable even in a correct implementation. Callers must not treat a single signing-time sample as a secret-independent quantity. Hosted provers that are explicitly not constant time stay a leak if they are given private witnesses.

### 5.2 Non-canonical encodings

- **Capability.** Two byte strings decode to one field element, or two strings decode to one digest, and a proof checks a different statement from the one the signer authorised. A non-canonical field element can also become a second opening.
- **Rule.** Consensus rejects non-canonical field elements and non-canonical digests. The decoder has one accepted encoding for each value. Anything else is invalid, not a value to reduce and accept.
- **Amounts.** The `u128` limb split from pull request #14 is integer plumbing. A limb is not a field element that consensus reduces modulo a prime and then reads back as the amount.
- **Residual risk.** A decoder written against a different reduction rule than the prover will accept a statement the tests did not generate. The fuzzed decoder in the spend-circuit work is the mitigation that has to land with the verifier, not afterwards.

## 6. Consensus and denial of service

- **Capability.** An attacker fills blocks with shielded spends. Each spend carries a large proof. Verifiers pay CPU. The network pays bandwidth. Every full node pays disk.
- **Bound we can state now.** ADR 0010 starts the testnet block cap at 4 MB and leaves it tunable. At the estimated 185–330 KB spend size, a full block holds about 12–21 spends (worst case 12, best case 21). The division is in [block-fee-budget.md](block-fee-budget.md). A full cap every 120 seconds is 2.88 GB/day of chain growth under the decimal reading of 4 MB. That is arithmetic on the cap, not a traffic forecast.
- **Fees.** The fee is a per-byte term, with no witness discount for proof bytes, plus a proof-verify cost component, so a spend pays for size and for verification work. Both terms are public. Neither coefficient is set. Verify time is unmeasured until the bake-off. Until then, this model does not say whether CPU or bandwidth dominates inside the cap.
- **Residual risk.** A verify time worse than the block interval makes the cap too loose even at 4 MB. A verify time of a few milliseconds makes storage the cost that 2.88 GB/day names. The cap moves only on measured verify time and measured storage. Raising it on the estimate alone is not a mitigation.

## 7. Wallet scanning cost

- **Mechanism.** Each output carries one ML-KEM-768 ciphertext of 1,088 bytes (FIPS 203). The encapsulation key is 1,184 bytes and the decapsulation key is 2,400 bytes. Those three lengths are standard sizes, not measurements. The wallet scans by trial decapsulation of each ciphertext. ADR 0010 defines no view key.
- **Who can scan.** The wallet that scans holds the decapsulation key. A third party cannot be given a scan-only capability, because this design has no view key and no selective-disclosure hook.
- **Cost that follows from the spend counts.** Under a 2-output planning assumption, a full block is 12 × 2 = 24 ciphertexts in the worst size case and 21 × 2 = 42 ciphertexts in the best size case. Each is one decapsulation attempt per wallet. The 2-output shape is an assumption, not a consensus cap. More outputs scale the attempt count linearly.
- **What is not known.** Decapsulation time is not measured here. Scan time per block is the attempt count times that unmeasured duration. Bandwidth per output starts at the 1,088-byte ciphertext plus the note payload, which this document does not size. PQ-2 benchmarks are the measurement. This model does not invent a milliseconds figure.

## 8. Out of scope

- Legal advice, the FCA application, and Legal Counsel's review. This file records that the review is pending. It is not that review.
- Mainnet, a public launch, a token sale, a listing, and a software release.
- Replacing RandomX, retuning ASERT, or changing the emission schedule or the 15-decimal amount width.
- Building Bulletproofs+, CLSAG, a lattice ring-CT, or FN-DSA. The lattice spike is dropped. FN-DSA has a reserved algorithm ID only.
- A transparent mode that ships. Internal test scaffolding that never ships is a build constraint in ADR 0010, not a second transaction model to analyse here.
- View keys, per-note disclosure, and selective disclosure. They are decided absent. This model does not reserve a later hook for them, and it does not analyse a disclosure proof that the protocol will not carry.
- Network anonymity, exchange custody, the GBP rails, and the treasury stabiliser. Those stay in the v1 threat model and the design pack.
- Numeric fee coefficients and a chosen prover. The budget note and the bake-off own them.
- Authorising payment of an external cryptographer. The review gate stands. The spend does not.
