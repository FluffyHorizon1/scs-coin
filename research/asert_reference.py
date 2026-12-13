#!/usr/bin/env python3
"""Integer reference for the aserti3-2d target computation.

Python integers are arbitrary precision, so this file is the unlimited-width
calculation the aserti3-2d specification describes. It is a second
implementation of the rule in `crates/scs-node/src/asert.rs`, written from the
specification text and not from the Rust.

    python3 research/asert_reference.py check crates/scs-node/tests/data/aserti3-2d
    python3 research/asert_reference.py vectors > research/asert-vectors.txt
    python3 research/asert_reference.py factors

`check` reads the published aserti3-2d test-vector files (`run01` .. `run12`)
from a directory and compares every line. The repository keeps a copy in
`crates/scs-node/tests/data/aserti3-2d/`.

`vectors` prints the SCS cases that `research/asert-vectors.txt` holds:
120-second blocks, full 256-bit targets, and `2^256 - 1` as the easiest
target. The Rust test `crates/scs-node/tests/asert_reference_vectors.rs` reads
that file.

`factors` prints two sums over every value of the cubic. The Rust unit test
`every_factor_matches_the_reference` pins them.

Nothing in the build or in CI runs this script. It uses the standard library
only.
"""

import sys

RADIX_BITS = 16
RADIX = 1 << RADIX_BITS

# Cubic approximation of 2**x on [0, 1), aserti3-2d specification.
POLY_1 = 195_766_423_245_049
POLY_2 = 971_821_376
POLY_3 = 5_127
POLY_ROUND = 1 << 47
POLY_SHIFT = 48

SCS_BLOCK_TIME = 120
SCS_HALF_LIFE = 172_800
SCS_MAX_TARGET = (1 << 256) - 1


def truncating_div(numerator: int, denominator: int) -> int:
    """Integer division that rounds toward zero. `denominator` is positive."""
    quotient = abs(numerator) // denominator
    return -quotient if numerator < 0 else quotient


def cubic_factor(frac: int) -> int:
    """`65536 * 2**(frac / 65536)` for `0 <= frac < 65536`, by the cubic."""
    assert 0 <= frac < RADIX
    return RADIX + (
        (POLY_1 * frac + POLY_2 * frac**2 + POLY_3 * frac**3 + POLY_ROUND) >> POLY_SHIFT
    )


def asert_target(anchor_target: int, drift_seconds: int, half_life: int, max_target: int) -> int:
    """`anchor_target * 2**(drift_seconds / half_life)`, clamped to `1..=max_target`.

    `drift_seconds` is how far the chain is behind schedule (positive) or
    ahead of it (negative).
    """
    assert 1 <= anchor_target <= max_target
    assert half_life > 0
    exponent = truncating_div(drift_seconds * RADIX, half_life)
    shifts = exponent >> RADIX_BITS  # floor, also for a negative exponent
    frac = exponent - shifts * RADIX
    factor = cubic_factor(frac)
    if shifts >= max_target.bit_length():
        # `anchor_target * factor` is at least 2**16, so the result would be at
        # least 2**shifts, which is above `max_target`. Do not build a number
        # that long.
        return max_target
    target = anchor_target * factor
    if shifts < 0:
        target >>= -shifts
    else:
        target <<= shifts
    target >>= RADIX_BITS
    if target == 0:
        return 1
    if target > max_target:
        return max_target
    return target


def scs_drift(anchor_height: int, anchor_time: int, height: int, time: int, block_time: int) -> int:
    """Drift of the block at `height` with timestamp `time` against the anchor."""
    return (time - anchor_time) - block_time * (height - anchor_height)


def scs_next_target(anchor_target: int, anchor_height: int, anchor_time: int, height: int, time: int) -> int:
    """Target of block `height + 1`, given block `height` and its timestamp."""
    drift = scs_drift(anchor_height, anchor_time, height, time, SCS_BLOCK_TIME)
    return asert_target(anchor_target, drift, SCS_HALF_LIFE, SCS_MAX_TARGET)


# --- compact `nBits`, only to read the official vectors -----------------


def bits_to_target(bits: int) -> int:
    size = bits >> 24
    assert size <= 0x1D, "the official vectors stay at or below the 0x1d limit"
    word = bits & 0x007FFFFF
    if size <= 3:
        return word >> (8 * (3 - size))
    return word << (8 * (size - 3))


def target_to_bits(target: int) -> int:
    assert target > 0
    size = (target.bit_length() + 7) // 8
    mask64 = 0xFFFFFFFFFFFFFFFF
    if size <= 3:
        compact = (target & mask64) << (8 * (3 - size))
    else:
        compact = (target >> (8 * (size - 3))) & mask64
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    assert compact == (compact & 0x007FFFFF)
    assert size < 256
    return compact | (size << 24)


BCH_BLOCK_TIME = 600
BCH_HALF_LIFE = 172_800
BCH_MAX_BITS = 0x1D00FFFF


def parse_official(path: str):
    header = {}
    rows = []
    with open(path, encoding="ascii") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("##"):
                body = line[2:].strip()
                key, _, value = body.partition(":")
                header[key.strip()] = value.strip()
                continue
            if line.startswith("#"):
                continue
            iteration, height, time, bits = line.split()
            rows.append((int(iteration), int(height), int(time), int(bits, 16)))
    anchor_height = int(header["anchor height"])
    anchor_parent_time = int(header["anchor parent time"])
    anchor_bits = int(header["anchor nBits"], 16)
    assert int(header["iterations"]) == len(rows), path
    return header["description"], anchor_height, anchor_parent_time, anchor_bits, rows


def check_official(directory: str) -> int:
    max_target = bits_to_target(BCH_MAX_BITS)
    total = 0
    for index in range(1, 13):
        path = f"{directory}/run{index:02d}"
        description, anchor_height, anchor_parent_time, anchor_bits, rows = parse_official(path)
        anchor_target = bits_to_target(anchor_bits)
        for iteration, height, time, bits in rows:
            # The specification measures time from the anchor's parent and
            # schedules `height_delta + 1` blocks from there.
            drift = (time - anchor_parent_time) - BCH_BLOCK_TIME * (height - anchor_height + 1)
            got = target_to_bits(asert_target(anchor_target, drift, BCH_HALF_LIFE, max_target))
            if got != bits:
                print(f"MISMATCH {path} iteration {iteration}: got {got:#010x}, want {bits:#010x}")
                return 1
        total += len(rows)
        print(f"ok  run{index:02d}  {len(rows):>6} lines  {description}")
    print(f"ok  {total} lines in 12 runs")
    return 0


# --- SCS vectors ------------------------------------------------------------


class SplitMix64:
    """Deterministic generator, so the vector file is reproducible."""

    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return z ^ (z >> 31)

    def below(self, bound: int) -> int:
        return self.next() % bound


def scs_cases():
    """Yield `(label, anchor_target, anchor_height, anchor_time, height, time)`."""
    top = SCS_MAX_TARGET
    t0 = 1_800_000_000
    tau = SCS_HALF_LIFE
    step = SCS_BLOCK_TIME

    # The anchor itself, and blocks exactly on schedule.
    for anchor in (top, 1 << 255, 1 << 200, 0x00000000FFFF0000 << 192, 12345678901234567890, 1):
        yield "on-schedule", anchor, 0, t0, 0, t0
        yield "on-schedule", anchor, 0, t0, 1, t0 + step
        yield "on-schedule", anchor, 0, t0, 689_040, t0 + step * 689_040

    # Whole half-lives behind and ahead of schedule.
    for anchor in (top, 1 << 255, 1 << 200, (1 << 200) + 12345, 3, 1):
        for halves in (1, 2, 3, 16, 17, 64, 255, 256, 257, 300, 100_000):
            yield "half-lives-behind", anchor, 0, t0, 10, t0 + step * 10 + tau * halves
            yield "half-lives-ahead", anchor, 0, t0, 10 + (tau // step) * halves, t0 + step * 10

    # Every interesting fractional exponent boundary.
    for anchor in (top, (1 << 224) - 1, 1 << 128, 0xFFFF, 1):
        for drift in (
            -1, 1, -2, 2, -3, 3, -119, 119, -120, 120,
            tau - 1, tau, tau + 1, -tau + 1, -tau, -tau - 1,
            tau // 2, -(tau // 2), tau // 3, -(tau // 3),
            2 * tau - 1, -2 * tau + 1, 15 * tau + 7, -15 * tau - 7,
            16 * tau - 1, 16 * tau, 16 * tau + 1, -16 * tau - 1, -16 * tau, -16 * tau + 1,
        ):
            height = 1_000_000
            yield "boundary", anchor, 0, t0, height, t0 + step * height + drift

    # Timestamps at the edges of u64, and a non-zero anchor height.
    yield "u64-edge", 1 << 200, 0, 0, 0, (1 << 64) - 1
    yield "u64-edge", 1 << 200, 0, (1 << 64) - 1, 1, 0
    yield "u64-edge", 1 << 200, 0, 0, (1 << 64) - 1, 0
    yield "u64-edge", 1 << 200, 0, 0, (1 << 64) - 1, (1 << 64) - 1
    yield "u64-edge", top, 5, 1_000, 5, 1_000
    yield "u64-edge", 1 << 200, 5, 1_000, 6, 1_120
    yield "u64-edge", 1 << 200, 5, 1_000, 7, 1_000

    # Deterministic random cases.
    rng = SplitMix64(0x5C5C0117)
    for _ in range(200):
        bits = 1 + rng.below(256)
        anchor = 0
        for _limb in range(4):
            anchor = (anchor << 64) | rng.next()
        anchor >>= 256 - bits
        anchor = max(anchor, 1)
        height = rng.below(5_000_000)
        spread = (1, 600, tau, 40 * tau, 300 * tau)[rng.below(5)]
        offset = rng.below(2 * spread + 1) - spread
        time = t0 + step * height + offset
        if time < 0:
            time = 0
        yield "random", anchor, 0, t0, height, time


def print_vectors() -> int:
    print("# SCS ASERT vectors. Generated by research/asert_reference.py vectors")
    print("# aserti3-2d over full 256-bit targets, T = 120 s, half-life = 172800 s,")
    print("# easiest target 2^256 - 1. Integers are decimal; targets are 64 hex digits.")
    print("# label anchor_target anchor_height anchor_time height time next_target")
    count = 0
    for label, anchor, anchor_height, anchor_time, height, time in scs_cases():
        target = scs_next_target(anchor, anchor_height, anchor_time, height, time)
        print(f"{label} {anchor:064x} {anchor_height} {anchor_time} {height} {time} {target:064x}")
        count += 1
    print(f"# end: {count} vectors")
    return 0


def print_factor_sums() -> int:
    factors = [cubic_factor(frac) for frac in range(RADIX)]
    print(f"sum={sum(factors)}")
    print(f"weighted={sum(frac * factor for frac, factor in enumerate(factors))}")
    return 0


def main(argv) -> int:
    if len(argv) == 3 and argv[1] == "check":
        return check_official(argv[2])
    if len(argv) == 2 and argv[1] == "vectors":
        return print_vectors()
    if len(argv) == 2 and argv[1] == "factors":
        return print_factor_sums()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
