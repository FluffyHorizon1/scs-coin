# Genesis pre-mine (testnet)

Status: private testnet only. Block 0 creates one public output of **1,600,000 coins** (1,600,000,000,000,000,000,000 atomic units) to a treasury spend key. The PoW subsidy is zero. No other coins are created. The crate type is `TestnetGenesis`. There is no mainnet genesis constructor and no mainnet network id.

Any sale, distribution, or price for these coins, including a notional £1 value, is out of scope. Testnet coins only. The pre-mine is also not inventory for the treasury stabiliser. Stabiliser purchases, if they are built later, are funded from GBP reserves. Bought-back coins, if burned, are a separate public burn output. They are not this genesis output.

## Output

| Field | Value |
|---|---|
| Height | 0 |
| Amount | 1,600,000 coins, cleartext |
| PoW subsidy | 0 |
| Fees | 0 |
| Spend key | Treasury threshold public key. On this testnet, a placeholder. |
| Lock | None in the builder. Vesting is an open decision, below. |

`TestnetGenesis::check_emission` runs the height-0 emission check: the coinbase equals the pre-mine, fees are zero, and cumulative issuance equals the pre-mine.

Regular coinbase outputs after genesis pay a one-time stealth key and mature for 60 blocks. The genesis output is the special case: its spend key is the treasury key itself, and its amount is public so every supply audit includes it. Later treasury spends are ordinary private transactions.

The consensus block-header hash is not defined in this milestone. The builder's commitment is a 98-byte canonical record, little-endian:

```text
 0..22   ASCII "SCS-TESTNET-GENESIS-v1"
22..26   testnet magic SCTN (53 43 54 4e)
26..34   height, u64, 0
34..50   public amount, u128
50..66   PoW subsidy, u128, 0
66..98   32-byte treasury spend key
```

`TestnetGenesis::canonical_record` emits that layout.

## Placeholder key

The committed fixture `TESTNET_TREASURY_SPEND_KEY_PLACEHOLDER` is the 32 ASCII bytes `TESTNET-PLACEHOLDER-NOT-A-KEY!!!`. It is not a secret, not a scalar, and not an ed25519 point.

`fake_treasury_spend_key(label)` builds another placeholder at runtime: the prefix `FAKEKEY!`, up to 23 bytes of the label, and a final byte `0xFF`. That function copies bytes into a template. It is not a key-derivation function and it does not hash a seed. No share, seed, or private key is written into the repository.

A value-bearing testnet replaces the placeholder with the FROST group public key from the ceremony below. Until that exists, the output is a test fixture.

## Treasury key management

TECH-INPUT v4 §7B (Finnian, 29 Nov 2026): treasury and key management follow a zero-trust design. This section records that design. **The threshold and the holders are open. The builder does not pick them.**

| Rule | What it requires |
|---|---|
| No whole key | SCS spend keys use FROST (RFC 9591) over ed25519, with distributed key generation. An audited implementation is required (ZF FROST `frost-ed25519` is the candidate; its audit scope is still to be confirmed). Threshold cryptography is not implemented in this repository. |
| Per-request authority | Every spend is a signed request: amount, destination, purpose, ticket id, expiry. A policy engine checks limits, allow-listed destinations, time windows, velocity, and the required approvers. Approval is per request. |
| Independent check | Each signer re-runs the policy check and verifies the approval signatures before releasing a share. |
| Hardware | Each share is sealed in an HSM or enclave. Approver keys sit on hardware tokens. |
| Separation | Signers run on separate hosts, with separate administrators. One signer for a cold or treasury quorum is air-gapped. No inbound internet on the signer hosts. |
| Mutual authentication | Service traffic uses mTLS with short-lived certificates. A signer accepts a request from the coordinator identity together with a policy-engine attestation. |
| Access | No standing admin access. Just-in-time, time-boxed, two-person access, with session recording. |
| Audit | Requests, approvals, policy decisions, shares, and the broadcast transaction go to a hash-chained append-only log, copied off the signer host. |
| Recovery | Share refresh and a lost-share ceremony are part of the design, rehearsed on testnet. Library support for refresh has to be confirmed before a ceremony depends on it. |

The signing flow, once a threshold exists: a requester submits a spend request, the policy engine evaluates it, the required approvers sign with hardware tokens, the coordinator collects `t` shares over mTLS, each signer repeats the policy check, the signature is aggregated, the transaction is broadcast, and the log records the trail.

Open, and left open in the code:

- Threshold `t` of `n` (no example is encoded as the default).
- Who holds shares: named people, roles, or an external custodian.
- Where the signers are hosted.
- Spend limits per tier.
- Vesting of the pre-mine. The options are: no lock; equal tranches unlocking on a published height schedule; or a single cliff. Locks would be consensus rules on the genesis output, and they would make that output distinguishable, which is acceptable for a known public treasury output. The testnet builder applies no lock, so "no lock" is not a hidden choice: the record simply has no lock field until one of these options is selected.

The same zero-trust pattern is what v4 applies to the stabiliser account and to exchange warm and cold wallets. Those wallets are not created here.

SCS can later share the treasury view key with auditors and publish balance reports (superseded by ADR 0010). That is an operational disclosure of SCS's own wallet. It is not a protocol field, and this crate does not carry a view key. [ADR 0010](../adr/0010-pq-transaction-model.md) decides there is no treasury view key. Later movements cannot be proven from the chain. Off-chain attestation is open for Finnian.

## Concentration

These figures come from `Schedule::proposed` and are pinned in `tests/pinned.rs`.

| Point | Pre-mine as a share of issued supply |
|---|---|
| Height 0 | 100% (1,600,000 / 1,600,000) |
| Height 262,980 (one 365.25-day year) | 33.829% |
| Height 689,040 (end of era 1) | 16.327% |
| Share of the 18,000,000 curve target | 1,600,000 / 18,000,000 = 8.888…% (8.889% half-up to 0.001%, 8.89% at two decimal places) |

After one year the mined total is 3,129,623.824451410405800 coins and issued supply is 4,729,623.824451410405800 coins. Early on, the treasury output is most of the issued supply. That concentration is part of the design record even on a testnet, because the same genesis shape is what a later network would inherit.

The tail of 0.3 coins per block, decided by Finnian on 29 Nov 2026 at 22:03 GMT, dilutes the pre-mine's share further, because issued supply keeps growing. At the first height past 18,000,000 coins (4,988,407) the pre-mine is still the same 1,600,000 coins against a larger total.
