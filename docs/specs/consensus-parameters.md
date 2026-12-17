# Consensus parameters

Status: private testnet. The numeric emission schedule lives in `scs-emission` and is specified in [emission.md](emission.md). This document fixes the block interval, difficulty, proof of work, timestamps, coinbase maturity, and the testnet network identifiers. A mainnet network id, magic, address prefix, RandomX key, and genesis are not allocated.

## Block interval

Blocks are targeted every **120 seconds**. The halving interval is **689,040 blocks**, which is 957 days of ideal time (`957 × 86,400 / 120`). Real time moves with hashrate; the difficulty rule below is what pulls the mean back toward 120 seconds.

`scs_emission::params::BLOCK_TIME_SECONDS` and `HALVING_INTERVAL` are the constants. `network::BLOCK_TIME_SECONDS` is the same value.

## Emission check

Each block's coinbase equals that height's scheduled issuance plus fees. Block 0's issuance is the public 1,600,000 pre-mine and its PoW subsidy is zero; see [genesis-premine.md](genesis-premine.md). Later blocks pay the halving subsidy or the tail, as `Schedule::proposed` defines.

**PROVISIONAL, pending Finnian's decision.** `tx-format.md` and ADR 0005 say the public coinbase is the subsidy alone, and that how fees reach the miner is open. `SupplyLedger` takes `CoinbaseFeeRule`: `SubsidyPlusFees` (this section) or `SubsidyOnly` (the other reading). `SupplyLedger::resume` is given that same rule, so a restart does not switch readings. Under `SubsidyOnly` the fees are not minted and they are not burned. Where they go is the open question of how fees reach the miner. Neither reading is frozen.

The node recomputes `pre-mine + Σ subsidies` and requires equality with `Schedule::cumulative_issued(height)`. 18,000,000 coins is the curve target. The check does not treat it as a maximum: the tail carries supply past it at height 4,988,407.

The tail is 0.3 coins per block (`TAIL_EMISSION_ATOMIC` = 300,000,000,000,000). Finnian decided that value on 29 Nov 2026 at 22:03 GMT. It is the only tail constant. The schedule does not offer a way to turn it off.

`scs_node::supply::SupplyLedger` is the running check. It takes each block's public totals: the coinbase amount, the fees, and the amount burned. It requires the coinbase equality, adds `coinbase − fees` to its running issuance, and requires the equality with `Schedule::cumulative_issued(height)`. It also keeps the burned total, so issued supply (`pre-mine + Σ subsidies − Σ public burns`) can be read at any height.

The ledger adds one rule this document did not state: a block's fees and burns together cannot exceed the supply before that block. A chain whose transactions validate cannot break it. It is there so that a fault in transaction validation cannot take the supply below zero. Working the totals out of a block's transactions is transaction validation, which is not built.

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

### How the rule is computed

`scs_node::asert` is the implementation. The formula above leaves the points below open. The code fixes them as follows, and they wait for Finnian's sign-off (see the open decisions at the end).

- **Which block the formula sets.** Block `h`'s height and timestamp give the target of block `h + 1`. A block's own timestamp does not enter its own target. At the anchor the exponent is zero, so block 1 has the genesis target.
- **Where the schedule starts.** It starts at the genesis timestamp, whenever mining starts. If block 1's timestamp is more than 120 seconds after that timestamp, the chain begins behind schedule and block 2's target can be easier than the genesis target, up to the limit below. Because the exponent division truncates (see the fixed point below), 121 or 122 seconds still leave block 2 at the genesis target. From 123 seconds it is easier.
- **Anchor form.** The aserti3-2d specification measures time from the anchor block's parent and schedules `h − h_anchor + 1` blocks from there. It does not allow the genesis block as the anchor ("0, the genesis block height, is not permitted"), since a genesis block has no parent. The formula above measures from the anchor's own timestamp and schedules `h − h_anchor` blocks. That is the specification's rule with the parent placed one block time before the anchor, and the published vectors pass in this form. Placing the parent there is SCS's choice, not the specification's. Bitcoin Cash Node's code, given a genesis anchor, measures from the genesis timestamp itself and still schedules `h − h_anchor + 1` blocks. That rule reads every chain as 120 seconds further ahead than this one does, so from block 2 on its targets are about 0.05% harder.
- **Fixed point.** `drift` is `(t − t_anchor) − T × (h − h_anchor)`, in seconds. The exponent is a signed number with 16 fractional bits, `drift × 65536 / τ`, and that division truncates toward zero. With `τ` = 172,800, a drift of one or two seconds either way gives an exponent of zero and leaves the target as it was. The exponent's whole part, rounded down, is a bit shift: left when it is positive, right when it is negative. The fractional part `x`, 0 to 65,535, goes through the specification's cubic:

  ```text
  factor = 65536 + ((195766423245049·x + 971821376·x² + 5127·x³ + 2^47) >> 48)
  ```

  The target is `anchor_target × factor`, shifted by the whole part, then shifted right by 16.
- **Width.** Targets are full 256-bit integers. The rule does not round a target to a compact form. The product above is wider than 256 bits and is carried in 320.
- **Limits.** A result of zero becomes 1. A result above the easiest target becomes the easiest target, which on this testnet is `2^256 − 1`.

Bitcoin Cash runs the same rule with three different numbers: 600-second blocks, an easiest target of `0x1d00ffff`, and results rounded to compact `nBits`.

`scs_node::context::ChainContext` holds what the rule reads from the chain: the anchor, the tip's height, and the last 11 timestamps. It gives the target the next block has to meet.

### Test vectors

- The 12 runs published with the aserti3-2d specification, 14,000 expected targets, are in `crates/scs-node/tests/data/aserti3-2d/` with their source and licence. Given the Bitcoin Cash parameters, `scs-node` matches every line.
- `research/asert-vectors.txt` holds 507 cases with the SCS parameters. They include targets above the Bitcoin Cash limit and results at both ends of the 256-bit range. `research/asert_reference.py` generates the file. That script is a second implementation of the rule, on Python's unlimited-width integers, written from the specification. It also matches the 14,000 published vectors.

```bash
python3 research/asert_reference.py check crates/scs-node/tests/data/aserti3-2d
python3 research/asert_reference.py vectors > research/asert-vectors.txt
```

### What the half-life does to block times

The target doubles for each two days the chain is behind its schedule and halves for each two days it is ahead. A change in hashrate is therefore absorbed over days, not blocks. `cargo run -p scs-node --example difficulty_sim` prints this for a modelled miner, with no hashing. In that model, after hashrate rises to four times, blocks start at 30 seconds and are back within 10% of 120 seconds after about six days. After it falls back to where it started, blocks start at about 480 seconds and are back within 10% after about ten days.

## Timestamps

ASERT consumes the block timestamp, so the timestamp rules are part of the difficulty rule.

- **Median time past.** The median of the previous 11 block timestamps. A new timestamp is strictly greater than that median. The window size is `network::MEDIAN_TIME_PAST_BLOCKS` (11).
- **Future-time limit.** A timestamp is at most 7,200 seconds ahead of the validating node's clock. The limit is `network::FUTURE_TIME_LIMIT_SECONDS`.

A block that fails either rule is not accepted, and its timestamp is not fed into ASERT. Failing the median rule is permanent. Failing the future-time limit is not.

`scs_node::timestamp` is the implementation. It fixes these points, which also wait for sign-off:

- The median is the element at index `count / 2` of the sorted sample. For 11 timestamps that is the middle one. A chain with fewer than 11 earlier blocks uses all of them, and for an even count the median is the later of the two middle values. This is how Bitcoin computes it.
- The genesis block has no earlier block, so the median rule does not apply to it.
- The future-time limit is inclusive. A timestamp exactly 7,200 seconds ahead of the node's clock is accepted.
- A block that fails the median rule is invalid on that chain for good. A block that fails only the future-time limit can be valid later, when the clock has moved on.

`ChainContext` applies both rules. A block that fails leaves it unchanged, which is how a rejected timestamp stays out of ASERT. A block at the wrong height is not the next block of that chain, which says nothing about whether it is valid: `ContextError::is_invalid_block` is true only for a timestamp that fails the median rule.

The two rules bound what one timestamp can do to the next target, measured against the clock of the node that validates the block. On a chain that is keeping to its schedule, a timestamp at the future-time limit reads as up to 7,200 seconds behind, so it eases the next target by about 2.9%: `2^(7200 / 172800)` is 1.0293, and the rule's integer approximation gives slightly more, 67,461 / 65,536 or about 1.0294. On a steady chain the earliest timestamp the median rule allows is 719 seconds ahead of schedule, which makes the next target about 0.29% harder.

While blocks are validated as they are found, repeating the late timestamp on every block does not add up. Each one is held to 7,200 seconds against the clock, so the chain never reads as more than that far behind. Repeating the early timestamp does add up, because the median rule holds a timestamp only to earlier timestamps and not to the clock. In a run of blocks that each carry the earliest timestamp allowed, every block puts the chain almost another 120 seconds ahead of schedule. After 1,440 such blocks, two days of blocks, it reads as about one half-life ahead and the target is about halved. This makes blocks harder to find, never easier. It also lasts only as long as the run: the target depends only on the tip's height and timestamp, so the next block with a true timestamp undoes it at once.

A chain that a miner holds back and publishes later is validated against the clock when it is published, not when its blocks were found. Its blocks can carry timestamps from the time it is published: later than the times they were found by as long as the chain was held back, and up to 7,200 seconds more. The first of them read as far behind schedule, so the blocks after them are easier, and the chain comes out ahead of its schedule. With the model miner of the test, at the hashrate the target suits, two days of blocks held back and stamped with the time they are published come to 1,807 blocks where the schedule has 1,440, and the chain then reads as 44,040 seconds ahead. Using the 7,200 seconds as well gives 1,839 blocks. Every node accepts these blocks, so the chain does not split, and the chain carries no more work than the hashes done. What changes is how many blocks, and so how much issuance, arrive in those two days. They arrive early, not in addition: the chain now reads as ahead of schedule, so its targets stay harder until the schedule catches up. Which of two chains a node follows is the fork-choice rule, which is not specified yet.

`crates/scs-node/tests/chain_simulation.rs` checks these figures.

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

`scs-node` computes the target a block has to meet. On the local devnet it also checks a RandomX hash of its devnet header against that target, using a compare rule the configuration must name. How the 32-byte hash is read as a number, and which header bytes are hashed, are not specified. The devnet's explicit choice is recorded in [follow-ups](../follow-ups.md) as open decision B-N5. That choice is not this specification.

## Coinbase

- The coinbase amount is public cleartext, so issuance is auditable from the chain.
- A non-genesis coinbase output pays a one-time stealth key.
- Spend maturity defaults to **60 blocks** (`network::COINBASE_MATURITY_BLOCKS`). **60 is PROVISIONAL, pending Finnian's decision.** A coinbase mined at height `h` enters the tree in block `h + maturity - 1` and is first spendable at `h + maturity` (not at `h+59` when maturity is 60). The ledger enforces that as `LedgerParams::coinbase_maturity`. The node must put those notes in `BlockDelta.coinbase`. `tx-format.md` still says the window is pending. The code follows this 60 until Finnian decides. The journal header records the parameter.
- The amount equals `scheduled_issuance(height) + fees`, with fees in atomic units. **That sum is PROVISIONAL, pending Finnian's decision.** The subsidy-only reading is the other `CoinbaseFeeRule`, described under Emission check.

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
- The block header layout and the fork-choice rule. Neither is specified. A proof-of-work hash is a little-endian integer and must be at most the target (`scs-node::pow`, `le-at-most`). **That little-endian comparison is PROVISIONAL, pending Finnian's decision on B-N5.** RandomX stays in `scs-miner`, pinned to `randomx-rs` 1.6.0.
- **RandomX key schedule. Open item for Finnian.** The private-testnet key is the fixed string `scs-testnet-v1`. The code does not rotate it. No block interval for a key change is chosen.
- Whether a coinbase's public amount includes the block's fees. **PROVISIONAL, pending Finnian's decision.** [emission.md](emission.md) and the Coinbase section above say it does. [tx-format.md](tx-format.md) (§9, its coinbase rules, and its open questions) and [ADR 0005](../adr/0005-tail-emission.md) say the public amount is the subsidy and that how fees combine with it is open for #4. `SupplyLedger` takes `CoinbaseFeeRule` and `SupplyLedger::resume` is given the same rule, so a restart does not switch readings. Nodes that pick different readings still split on the first block with a fee.
- Whether this document's half-life, 11-block median window, and 7,200-second future limit settle those points of #5. [architecture.md](../architecture.md), [ADR 0005](../adr/0005-tail-emission.md), and [TECH-INPUT.md](../TECH-INPUT.md) still call the difficulty function and the timestamp rules open. The code uses the values here.
- Sign-off on the points the code fixed on 3 Dec 2026: the list under "How the rule is computed", the timestamp list, and the supply ledger's bound on fees and burns. Each follows the aserti3-2d specification or Bitcoin's practice where one exists. The exception is the anchor form: the specification does not allow a genesis anchor, Bitcoin Cash Node's code handles one differently, and the form here is SCS's choice.
