# Consensus parameters

Status: private testnet. The numeric emission schedule lives in `scs-emission` and is specified in [emission.md](emission.md). This document fixes the block interval, difficulty, proof of work, timestamps, coinbase maturity, and the testnet network identifiers. A mainnet network id, magic, address prefix, RandomX key, and genesis are not allocated.

## Block interval

Blocks are targeted every **120 seconds**. The halving interval is **689,040 blocks**, which is 957 days of ideal time (`957 × 86,400 / 120`). Real time moves with hashrate; the difficulty rule below is what pulls the mean back toward 120 seconds.

`scs_emission::params::BLOCK_TIME_SECONDS` and `HALVING_INTERVAL` are the constants. `network::BLOCK_TIME_SECONDS` is the same value.

## Emission check

Each block's coinbase equals that height's scheduled issuance plus fees. Block 0's issuance is the public 1,600,000 pre-mine and its PoW subsidy is zero; see [genesis-premine.md](genesis-premine.md). Later blocks pay the halving subsidy or the tail, as `Schedule::proposed` defines.

The node recomputes `pre-mine + Σ subsidies` and requires equality with `Schedule::cumulative_issued(height)`. 18,000,000 coins is the curve target. The check does not treat it as a maximum: the tail carries supply past it at height 4,988,407.

The tail is 0.3 coins per block (`TAIL_EMISSION_ATOMIC` = 300,000,000,000,000). Finnian decided that value on 29 Nov 2026 at 22:03 GMT. It is the only tail constant. The schedule does not offer a way to turn it off.

## Difficulty: ASERT

The active algorithm is **ASERT**, Bitcoin Cash `aserti3-2d`, specified at <https://upgradespecs.bitcoincashnode.org/2020-11-15-asert/>.

Parameters for this testnet:

| Parameter | Value |
|---|---|
| Ideal block time `T` | 120 seconds |
| Half-life `τ` | 172,800 seconds (2 days of wall time, the aserti3-2d half-life) |
| Anchor | The genesis block: its timestamp and its starting target |

For a block at height `h` above the anchor, with timestamp `t`:

```text
exponent = ((t − t_anchor) − T × (h − h_anchor)) / τ
next_target = anchor_target × 2^exponent
```

`2^exponent` is evaluated with the integer fixed-point approximation in the aserti3-2d specification (integer part as a bit shift, fractional part as that specification's cubic polynomial). The implementation uses integer arithmetic. Floating point is not a consensus encoding of this function.

A two-day half-life is the same wall-clock response as Bitcoin Cash. Because SCS blocks are 120 seconds rather than 600, the half-life covers more blocks (1,440 rather than 288).

While the private testnet is iterating, the anchor target may be the easiest 256-bit target (every bit set). That value is `network::TESTNET_TRIVIAL_TARGET_HEX`. It is a public testnet constant.

## Timestamps

ASERT consumes the block timestamp, so the timestamp rules are part of the difficulty rule.

- **Median time past.** The median of the previous 11 block timestamps. A new timestamp is strictly greater than that median. The window size is `network::MEDIAN_TIME_PAST_BLOCKS` (11).
- **Future-time limit.** A timestamp is at most 7,200 seconds ahead of the validating node's clock. The limit is `network::FUTURE_TIME_LIMIT_SECONDS`.

A block that fails either rule is invalid. Its timestamp is not fed into ASERT.

## LWMA fallback

**LWMA is the documented fallback. It is not the active algorithm.** It is the rule to implement if ASERT is rejected before the difficulty code lands. The definition to follow is Zawy's LWMA, <https://github.com/zawy12/difficulty-algorithms>, with:

| Parameter | Value |
|---|---|
| Window `N` | 60 (`network::LWMA_WINDOW`) |
| Target solvetime `T` | 120 seconds |
| Solvetime clamp | each solvetime clamped to `1..=6×T` before it is weighted |
| Weights | `1` on the oldest block in the window through `N` on the newest |

Let `ST_i` be the clamped solvetime and `Target_i` the target of window entry `i`, and let `k = N × (N + 1) / 2`. The next target is the integer division

```text
next_target = Σ(i × ST_i) × Σ(i × Target_i) / (k × k × T)
```

## Proof of work

Private-testnet proof of work is **RandomX** (RandomX, BSD-3). The key-mode string is `scs-testnet-v1` (`network::RANDOMX_TESTNET_KEY`). That string is a public domain separator, not a secret. There is no mainnet RandomX key.

Trivial difficulty (the easiest target above) is acceptable on the private testnet while block production is still being iterated. Merge-mining with Monero, and a RandomX parameter variant, are open choices for any later public phase. This testnet spec does not select either one.

## Coinbase

- The coinbase amount is public cleartext, so issuance is auditable from the chain.
- A non-genesis coinbase output pays a one-time stealth key.
- Spend maturity is **60 blocks** (`network::COINBASE_MATURITY_BLOCKS`), the same window Monero uses.
- The amount equals `scheduled_issuance(height) + fees`, with fees in atomic units.

Genesis is the exception: one public 1,600,000 output and no PoW subsidy. Details are in [genesis-premine.md](genesis-premine.md).

Amount range proofs at 15 decimals follow TECH-INPUT v4 §2A.7 option C (two 64-bit limbs aggregated in one 64-bit Bulletproofs+), provisionally accepted in [ADR 0008](../adr/0008-two-limb-range-proofs.md). That proof is outside this spec; the amount width it has to cover is the `u128` defined by the emission crate. The prover is not linked.

## Network identifiers

Testnet only.

| Field | Value |
|---|---|
| Network id | `scs-testnet-1` |
| P2P magic | `53 43 54 4e` (ASCII `SCTN`) |
| Standard address tag | `0x5311` |
| Subaddress tag | `0x5312` |
| Integrated address tag | `0x5313` |

The address tags are 16-bit version integers. They sit above Monero's single-byte tags (mainnet 18 / 19 / 42, testnet 53 / 54 / 63, stagenet 24), so an SCS testnet address version is not a Monero version byte. Base58 encoding of the address body belongs to the wallet work. The tags themselves are `network::TESTNET_ADDRESS_STANDARD`, `TESTNET_ADDRESS_SUBADDRESS`, and `TESTNET_ADDRESS_INTEGRATED`.

`Network` has a single variant, `Testnet`. Adding a mainnet variant is a later decision and is not represented in this crate.

## Open decisions recorded here

- Treasury threshold, key holders, and any pre-mine lock. See the genesis spec. None of these are given a default in code. The tail amount is decided (0.3 coins per block) and is not in this list.
- Before any public phase: merge-mining with Monero, or a RandomX variant. The private testnet uses RandomX with `scs-testnet-v1`.
