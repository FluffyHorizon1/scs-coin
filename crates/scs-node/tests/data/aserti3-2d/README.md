# aserti3-2d test vectors

`run01` to `run12` are the test vectors published with the Bitcoin Cash aserti3-2d specification (<https://upgradespecs.bitcoincashnode.org/2020-11-15-asert/>, "Test vectors"). They are 14,000 expected targets in 12 runs. `tests/aserti3_2d_vectors.rs` checks `scs_node::asert` against every line.

The files are unmodified copies. Do not edit them.

## Source

- Repository: <https://gitlab.com/bitcoin-cash-node/bchn-sw/qa-assets>, directory `test_vectors/aserti3-2d`
- Commit: `e1a6a9d4b0cc701b9fdd57204a4d611af419b3d0` (branch `master`, fetched 3 Dec 2026). The directory was last changed in commit `1e153d75cdaaa21ca3988977e946a538c74751a2` (13 Aug 2020).
- Licence: MIT. `LICENSE` in this directory is that repository's licence file, unmodified.

The specification also names a download site, <https://download.bitcoincashnode.org/misc/data/asert/test_vectors>. Its `run01` to `run10` carry an older header label (`anchor ancestor time`, renamed to `anchor parent time`). The data lines are the same.

## Checksums

SHA-256:

```text
fd49ffbfda52ca07acac56b19ea4458248f31c075e12b63dd4bf71d61c690afd  run01
e8b772c407a7f6613daf6e49498e73c8b3b18b1c20aba5b3c08dd6b37aa2aef0  run02
512080a24491df4f15bb874c20d77ae244d854de6a50a5a9a6ec501996808a8f  run03
19c577bf7e4256d8db559cb485b976347d4a581db24caee1bd95857b0a68df10  run04
4cfd246bdcfa42770d65e7b92edce36b75e882240b448a0207c0a1569df9107e  run05
792e14651c25f83afe290817497fd7252ddde1d4574dd2f1f1b5d558e401addc  run06
4488cbb6703526d7d53f18b69a4cc97ed124942d35a2f2f3c15c82da68f5c9b0  run07
ff5287a5d2f8f877f251e9f0e485cf4c45e277b0bf13056165e69804ffead209  run08
c5268d37b11114b705361c631493905b8ddf5751b1fbe87daab87037bba019b5  run09
f75f9885ae32d2261d77afadfe281b7440074a7e59158e0fbf61cb03057c9659  run10
f912d4fb2edcf65037fa7e8c279c49a291e8e74ce507b15b3478146fe653ad88  run11
897418f85dcb17814ea7b7556547565271c524723ece8af8d47fab4bdc0ab179  run12
83e4dd21429a91fb7cea67a476032a9641425e5355df2e0f589a738b6ec9fd2c  LICENSE
```

## Format

Lines that start with `##` are a header: the anchor block's height, its parent's timestamp, and its compact target (`nBits`). Each line after that is `iteration height time nBits`: the block at `height` has timestamp `time`, and `nBits` is the target the rule gives the block after it. No time is below zero. A time can be earlier than the line before it, a negative solve time: 252 times in `run11` and every block after the first in `run12`.

## How SCS differs

These vectors are for the Bitcoin Cash deployment: 600-second blocks, an easiest target of `0x1d00ffff`, and results rounded to compact `nBits`. SCS uses 120-second blocks, full 256-bit targets, and `2^256 − 1` as the easiest target (`docs/specs/consensus-parameters.md`). The test sets the Bitcoin Cash parameters and rounds results to `nBits` in the test only. The cases SCS adds are in `research/asert-vectors.txt`.
