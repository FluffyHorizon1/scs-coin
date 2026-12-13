#!/usr/bin/env python3
"""Byte-level reference for version-1 coinbase transactions.

A second implementation of the coinbase codec in `docs/specs/tx-format.md`,
written from the specification text and not from the Rust: the layout in
sections 5, 6.2, 8.1, 9 and 12, and the ids in section 11.

    python3 -I research/tx_reference.py
    python3 -I research/tx_reference.py check

With no argument the script builds the vectors, checks each one against the
decoder and the encoder, and writes `research/tx-vectors.txt` next to this
file. `check` reads that file back and checks every line again.

"Valid" here means that the bytes decode. Keys, commitments and encrypted
amounts are arbitrary bytes. A blinding is any little-endian integer below
the group order: section 5 makes canonicality consensus, and a value at or
above the order opens the same commitment as that value minus the order.
Point checks, the commitment opening, and `height` against the block height
are not codec rules, so the vectors do not test them.

Nothing in the build or in CI runs this script. It uses the standard library
only.
"""

import hashlib
import os
import sys
from dataclasses import dataclass, replace
from typing import Optional, Tuple

# Emission integers, as in `crates/scs-emission/src/params.rs`.
ATOMIC_PER_COIN = 10**15
PREMINE = 1_600_000 * ATOMIC_PER_COIN
HALVING_INTERVAL = 689_040
R0 = 16_400_000 * ATOMIC_PER_COIN // (2 * HALVING_INTERVAL)
TAIL = 300_000_000_000_000
TAIL_HEIGHT = 6 * HALVING_INTERVAL + 1

assert R0 == 11_900_615_348_891_210
assert TAIL_HEIGHT == 4_134_241

# Section 12. The cap is on the sum of the value lengths, proposed at 1024.
EXTRA_CAP = 1024
TAG_TX_PUBLIC_KEY = 0x01
TAG_ADDITIONAL_KEYS = 0x02
TAG_PAYMENT_ID = 0x10
TAG_SWAP_HINT = 0x20
TAG_BURN = 0x30
KNOWN_TAGS = (TAG_TX_PUBLIC_KEY, TAG_ADDITIONAL_KEYS, TAG_PAYMENT_ID, TAG_BURN)

# The order l of ed25519's prime-order subgroup, which is also Ristretto255's
# (RFC 8032 section 5.1, RFC 9496). A blinding is a scalar modulo l.
GROUP_ORDER = 2**252 + 27742317777372353535851937790883648493
assert GROUP_ORDER == 0x1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED

# Fault kinds, in the order the decoder can meet them. Truncated can happen anywhere.
KINDS = (
    "Truncated",
    "UnsupportedVersion",
    "UnknownTxType",
    "Unsupported",
    "CoinbaseFee",
    "CoinbaseInputCount",
    "CoinbaseInputType",
    "CoinbaseOutputCount",
    "CoinbaseOutputType",
    "NonCanonicalBlinding",
    "SwapHintInVersion1",
    "UnknownExtraTag",
    "ExtraTagOrder",
    "ExtraLength",
    "ExtraTooLarge",
    "ExtraKeyCount",
    "MissingTxPublicKey",
    "BurnTagNotAllowed",
    "TrailingBytes",
)


def reward(height: int) -> int:
    """New coins at `height`: the pre-mine at 0, then `R0 >> era`, never below the tail."""
    if height == 0:
        return PREMINE
    return max(R0 >> ((height - 1) // HALVING_INTERVAL), TAIL)


# --- ids, section 11 ---------------------------------------------------------


def blake2b_256(data: bytes) -> bytes:
    """Unkeyed BLAKE2b with a 32-byte digest (RFC 7693, digest length 32)."""
    return hashlib.blake2b(data, digest_size=32).digest()


# The digest length is a BLAKE2b parameter, so this is not BLAKE2b-512 cut short.
assert blake2b_256(b"abc").hex() == "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"


def coinbase_ids(tx: bytes) -> Tuple[bytes, bytes, bytes]:
    """`(txid, witness_id, leaf)` of an encoded coinbase.

    `txid` hashes `version || tx_type || prefix`. A coinbase witness is empty,
    so that is the whole transaction.
    """
    txid = blake2b_256(b"scs-coin/txid/v1" + b"\x00" + tx)
    witness_id = blake2b_256(b"scs-coin/witness/v1" + b"\x00")
    leaf = blake2b_256(b"scs-coin/leaf/v1" + b"\x00" + txid + witness_id)
    return txid, witness_id, leaf


# --- encoder -----------------------------------------------------------------


@dataclass(frozen=True)
class Coinbase:
    height: int
    one_time_key: bytes
    commitment: bytes
    view_tag: int
    enc_amount: bytes
    public_amount: int
    blinding: bytes
    tx_public_key: bytes
    additional_keys: Tuple[bytes, ...] = ()
    payment_id: Optional[bytes] = None


def le(value: int, width: int) -> bytes:
    """`value` as `width` little-endian bytes. Fails if it does not fit."""
    return value.to_bytes(width, "little")


def field(tag: int, value: bytes, length: Optional[int] = None) -> bytes:
    """One extra: `tag:u8 || len:u16 || value`. `length` overrides `len` on the wire."""
    return le(tag, 1) + le(len(value) if length is None else length, 2) + value


def extra_fields(cb: Coinbase):
    """`(tag, value)` pairs of a coinbase, in ascending tag order."""
    fields = [(TAG_TX_PUBLIC_KEY, cb.tx_public_key)]
    if cb.additional_keys:
        fields.append((TAG_ADDITIONAL_KEYS, le(len(cb.additional_keys), 1) + b"".join(cb.additional_keys)))
    if cb.payment_id is not None:
        fields.append((TAG_PAYMENT_ID, cb.payment_id))
    return fields


def layout(height, one_time_key, commitment, view_tag, enc_amount, public_amount, blinding,
           extras, version=1, tx_type=1, fee=0, input_count=1, input_type=3,
           output_count=1, output_type=2, extra_count=None) -> bytes:
    """Wire order of section 5. Every field can be set, so tests can build bad bytes."""
    if extra_count is None:
        extra_count = len(extras)
    return b"".join([
        le(version, 2), le(tx_type, 1),
        le(fee, 16),
        le(input_count, 4), le(input_type, 1), le(height, 8),
        le(output_count, 4), le(output_type, 1),
        one_time_key, commitment, le(view_tag, 1), enc_amount, le(public_amount, 16), blinding,
        le(extra_count, 4), *extras,
    ])


def encode_coinbase(cb: Coinbase) -> bytes:
    """Canonical bytes of `cb`. Asserts every rule the decoder checks."""
    assert len(cb.one_time_key) == 32 and len(cb.commitment) == 32 and len(cb.blinding) == 32
    assert int.from_bytes(cb.blinding, "little") < GROUP_ORDER
    assert len(cb.enc_amount) == 16 and len(cb.tx_public_key) == 32
    assert len(cb.additional_keys) <= 255 and all(len(key) == 32 for key in cb.additional_keys)
    assert cb.payment_id is None or len(cb.payment_id) == 8
    fields = extra_fields(cb)
    assert sum(len(value) for _, value in fields) <= EXTRA_CAP
    extras = [field(tag, value) for tag, value in fields]
    return layout(cb.height, cb.one_time_key, cb.commitment, cb.view_tag, cb.enc_amount,
                  cb.public_amount, cb.blinding, extras)


# --- decoder -----------------------------------------------------------------


class DecodeError(Exception):
    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.at = 0

    def take(self, count: int) -> bytes:
        if len(self.data) - self.at < count:
            raise DecodeError("Truncated")
        chunk = self.data[self.at:self.at + count]
        self.at += count
        return chunk

    def uint(self, width: int) -> int:
        return int.from_bytes(self.take(width), "little")


def extra_length_fits(tag: int, length: int) -> bool:
    if tag in (TAG_TX_PUBLIC_KEY, TAG_BURN):
        return length == 32
    if tag == TAG_PAYMENT_ID:
        return length == 8
    # 0x02 is a count byte and then at least one 32-byte key.
    return length >= 33 and (length - 1) % 32 == 0


def decode_coinbase(data: bytes) -> Coinbase:
    """Decode a version-1 coinbase, or raise `DecodeError` with the first fault.

    Fields are read in wire order and each is checked as soon as it is read.
    A short read anywhere is `Truncated`.
    """
    r = Reader(data)
    if r.uint(2) != 1:
        raise DecodeError("UnsupportedVersion")
    tx_type = r.uint(1)
    if tx_type not in (0, 1, 2):
        raise DecodeError("UnknownTxType")
    if tx_type != 1:
        # Standard and burn layouts exist, but this decoder reads coinbases only.
        raise DecodeError("Unsupported")
    if r.uint(16) != 0:
        raise DecodeError("CoinbaseFee")
    if r.uint(4) != 1:
        raise DecodeError("CoinbaseInputCount")
    if r.uint(1) != 3:
        raise DecodeError("CoinbaseInputType")
    height = r.uint(8)
    if r.uint(4) != 1:
        raise DecodeError("CoinbaseOutputCount")
    if r.uint(1) != 2:
        raise DecodeError("CoinbaseOutputType")
    one_time_key = r.take(32)
    commitment = r.take(32)
    view_tag = r.uint(1)
    enc_amount = r.take(16)
    public_amount = r.uint(16)
    blinding = r.take(32)
    if int.from_bytes(blinding, "little") >= GROUP_ORDER:
        raise DecodeError("NonCanonicalBlinding")

    values = {}
    previous = -1
    total = 0
    # Tags must rise through four known values, so this loop ends by the fifth field.
    for _ in range(r.uint(4)):
        tag = r.uint(1)
        if tag == TAG_SWAP_HINT:
            raise DecodeError("SwapHintInVersion1")
        if tag not in KNOWN_TAGS:
            raise DecodeError("UnknownExtraTag")
        if tag <= previous:
            raise DecodeError("ExtraTagOrder")
        length = r.uint(2)
        if not extra_length_fits(tag, length):
            raise DecodeError("ExtraLength")
        # The cap counts declared lengths, so it trips before the value is read.
        total += length
        if total > EXTRA_CAP:
            raise DecodeError("ExtraTooLarge")
        value = r.take(length)
        if tag == TAG_ADDITIONAL_KEYS and value[0] != (length - 1) // 32:
            raise DecodeError("ExtraKeyCount")
        values[tag] = value
        previous = tag

    if TAG_TX_PUBLIC_KEY not in values:
        raise DecodeError("MissingTxPublicKey")
    if TAG_BURN in values:
        raise DecodeError("BurnTagNotAllowed")
    # The coinbase witness is empty, so the transaction ends with the extras.
    if r.at != len(data):
        raise DecodeError("TrailingBytes")

    keys = values.get(TAG_ADDITIONAL_KEYS, b"\x00")
    return Coinbase(
        height, one_time_key, commitment, view_tag, enc_amount, public_amount, blinding,
        values[TAG_TX_PUBLIC_KEY],
        tuple(keys[1 + 32 * i:33 + 32 * i] for i in range(keys[0])),
        values.get(TAG_PAYMENT_ID),
    )


def verdict(tx: bytes) -> str:
    """Return "valid" or the kind of the first fault. A valid coinbase must re-encode to `tx`."""
    try:
        cb = decode_coinbase(tx)
    except DecodeError as fault:
        return fault.kind
    assert encode_coinbase(cb) == tx, tx.hex()
    return "valid"


# --- vectors -----------------------------------------------------------------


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

    def fill(self, count: int) -> bytes:
        return b"".join(le(self.next(), 8) for _ in range((count + 7) // 8))[:count]


def patterned(rng: SplitMix64, height: int, amount: int, keys: int = 0, payment: bool = False,
              view_tag: Optional[int] = None) -> Coinbase:
    """A coinbase whose byte fields all differ, so a field read at the wrong offset shows.

    The blinding is random bytes reduced modulo the group order, as a wallet
    reduces a hash to a scalar.
    """
    return Coinbase(
        height=height,
        one_time_key=rng.fill(32),
        commitment=rng.fill(32),
        view_tag=rng.below(256) if view_tag is None else view_tag,
        enc_amount=rng.fill(16),
        public_amount=amount,
        blinding=le(int.from_bytes(rng.fill(32), "little") % GROUP_ORDER, 32),
        tx_public_key=rng.fill(32),
        additional_keys=tuple(rng.fill(32) for _ in range(keys)),
        payment_id=rng.fill(8) if payment else None,
    )


def valid_cases():
    """Yield the hand-picked valid coinbases."""
    rng = SplitMix64(0x5C5C0B01)
    # Emission points: the pre-mine, block 1, both sides of the first halving,
    # and both sides of the switch to the tail.
    for height in (0, 1, HALVING_INTERVAL, HALVING_INTERVAL + 1, TAIL_HEIGHT - 1, TAIL_HEIGHT):
        yield patterned(rng, height, reward(height))
    # Integer edges. A u64 amount, or a big-endian read, changes these.
    yield patterned(rng, (1 << 64) - 1, TAIL)
    yield patterned(rng, 2, (1 << 128) - 1)
    yield patterned(rng, 3, 0)
    yield patterned(rng, 1 << 32, 1 << 64)
    yield patterned(rng, 1 << 63, (1 << 64) - 1)
    yield patterned(rng, 0x0102030405060708, int.from_bytes(bytes(range(1, 17)), "little"))
    yield patterned(rng, 7, reward(7), view_tag=0x00)
    yield patterned(rng, 8, reward(8), view_tag=0xFF)
    # The blinding's edges: zero, 2^252, and l - 1, the largest scalar.
    yield replace(patterned(rng, 9, reward(9)), blinding=le(0, 32))
    yield replace(patterned(rng, 10, reward(10)), blinding=le(2**252, 32))
    yield replace(patterned(rng, 11, reward(11)), blinding=le(GROUP_ORDER - 1, 32))
    # Every set of optional extras: 0x02 with 1, 2 or 30 keys, and 0x10.
    # 0x01, 30 keys and 0x10 carry 32 + 961 + 8 = 1001 value bytes. That is
    # the most a coinbase can carry: a 31st key would make 1033.
    height = 1_000_000
    for keys in (0, 1, 2, 30):
        for payment in (False, True):
            if keys or payment:
                yield patterned(rng, height, reward(height), keys, payment)
                height += 1
    # A few more with random fields.
    for _ in range(8):
        height = rng.next()
        yield patterned(rng, height, reward(height) if rng.below(2) else rng.next() << rng.below(65),
                        rng.below(4), bool(rng.below(2)))


def invalid_cases():
    """Yield `(kind, tx)` for hand-made faults. Each kind's group also pins the order."""
    rng = SplitMix64(0x5C5C0B02)
    base = patterned(rng, 5, reward(5))
    pub = field(TAG_TX_PUBLIC_KEY, base.tx_public_key)
    keys = [rng.fill(32) for _ in range(32)]
    pid = rng.fill(8)
    burn = rng.fill(32)

    def adds(count: int, declared: Optional[int] = None) -> bytes:
        """A 0x02 value: a count byte and `count` keys."""
        return le(count if declared is None else declared, 1) + b"".join(keys[:count])

    def tx(extras=(pub,), blinding=base.blinding, **wire) -> bytes:
        return layout(base.height, base.one_time_key, base.commitment, base.view_tag,
                      base.enc_amount, base.public_amount, blinding, list(extras), **wire)

    good = tx()
    assert verdict(good) == "valid"

    # Short reads.
    yield "Truncated", b""
    yield "Truncated", good[:1]
    yield "Truncated", good[:2]
    yield "Truncated", good[:3 + 7]
    yield "Truncated", good[:24 + 4]
    yield "Truncated", good[:166 + 2]
    yield "Truncated", tx(extra_count=2)
    yield "Truncated", tx(extra_count=0xFFFFFFFF)
    yield "Truncated", tx([pub[:3]])
    yield "Truncated", tx([pub[:2]])
    yield "Truncated", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2))[:3 + 40]])
    # The value is short and its count byte is wrong. The short read comes first.
    yield "Truncated", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2, declared=5))[:3 + 10]])

    # Bytes after a complete coinbase.
    yield "TrailingBytes", good + b"\x00"
    yield "TrailingBytes", good + le(1, 2)
    yield "TrailingBytes", good + good
    yield "TrailingBytes", tx([pub, field(TAG_PAYMENT_ID, pid)], extra_count=1)
    yield "TrailingBytes", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(30)), field(TAG_PAYMENT_ID, pid)]) + keys[0]

    yield "UnsupportedVersion", tx(version=0)
    yield "UnsupportedVersion", tx(version=2)
    yield "UnsupportedVersion", tx(version=0x0100)
    yield "UnsupportedVersion", tx(version=0xFFFF)
    yield "UnsupportedVersion", tx(version=2)[:2]
    yield "UnsupportedVersion", tx(version=2, tx_type=9)

    yield "UnknownTxType", tx(tx_type=3)
    yield "UnknownTxType", tx(tx_type=0x10)
    yield "UnknownTxType", tx(tx_type=0xFF)
    yield "UnknownTxType", tx(tx_type=3)[:3]
    yield "UnknownTxType", tx(tx_type=0x81, fee=1)

    yield "Unsupported", tx(tx_type=0)
    yield "Unsupported", tx(tx_type=2)
    yield "Unsupported", tx(tx_type=0)[:3]
    yield "Unsupported", tx(tx_type=2, fee=5)

    yield "CoinbaseFee", tx(fee=1)
    yield "CoinbaseFee", tx(fee=(1 << 128) - 1)
    yield "CoinbaseFee", tx(fee=1 << 64)
    yield "CoinbaseFee", tx(fee=1 << 120)
    yield "CoinbaseFee", tx(fee=1)[:19]
    yield "CoinbaseFee", tx(fee=TAIL, input_count=2)

    yield "CoinbaseInputCount", tx(input_count=0)
    yield "CoinbaseInputCount", tx(input_count=2)
    yield "CoinbaseInputCount", tx(input_count=0x0101)
    yield "CoinbaseInputCount", tx(input_count=0x01000000)
    yield "CoinbaseInputCount", tx(input_count=0xFFFFFFFF)
    yield "CoinbaseInputCount", tx(input_count=2)[:23]
    yield "CoinbaseInputCount", tx(input_count=64, input_type=1)

    yield "CoinbaseInputType", tx(input_type=0)
    yield "CoinbaseInputType", tx(input_type=1)
    yield "CoinbaseInputType", tx(input_type=2)
    yield "CoinbaseInputType", tx(input_type=4)
    yield "CoinbaseInputType", tx(input_type=0xFF)
    yield "CoinbaseInputType", tx(input_type=1)[:24]
    yield "CoinbaseInputType", tx(input_type=1, output_count=2)

    yield "CoinbaseOutputCount", tx(output_count=0)
    yield "CoinbaseOutputCount", tx(output_count=2)
    yield "CoinbaseOutputCount", tx(output_count=16)
    yield "CoinbaseOutputCount", tx(output_count=0x0101)
    yield "CoinbaseOutputCount", tx(output_count=0x01000000)
    yield "CoinbaseOutputCount", tx(output_count=2)[:36]
    yield "CoinbaseOutputCount", tx(output_count=0, output_type=1)

    yield "CoinbaseOutputType", tx(output_type=0)
    yield "CoinbaseOutputType", tx(output_type=1)
    yield "CoinbaseOutputType", tx(output_type=3)
    yield "CoinbaseOutputType", tx(output_type=4)
    yield "CoinbaseOutputType", tx(output_type=0xFF)
    yield "CoinbaseOutputType", tx(output_type=1)[:37]
    yield "CoinbaseOutputType", tx([], output_type=3)

    # A blinding at or above l. It is checked once read, before the extra count.
    order = le(GROUP_ORDER, 32)
    yield "NonCanonicalBlinding", tx(blinding=order)
    yield "NonCanonicalBlinding", tx(blinding=le(GROUP_ORDER + 1, 32))
    yield "NonCanonicalBlinding", tx(blinding=le(2 * GROUP_ORDER - 1, 32))
    yield "NonCanonicalBlinding", tx(blinding=le(2**255, 32))
    yield "NonCanonicalBlinding", tx(blinding=b"\xff" * 32)
    yield "NonCanonicalBlinding", tx(blinding=order)[:166]
    yield "NonCanonicalBlinding", tx([], blinding=order)
    yield "NonCanonicalBlinding", tx([field(TAG_SWAP_HINT, b"")], blinding=order)
    yield "NonCanonicalBlinding", tx([pub, field(TAG_BURN, burn)], blinding=order) + b"\x00"
    yield "CoinbaseOutputType", tx(blinding=order, output_type=1)
    yield "Truncated", tx(blinding=order)[:165]

    # 0x20 is checked before the unknown-tag, order and length checks.
    yield "SwapHintInVersion1", tx([field(TAG_SWAP_HINT, b"")])
    yield "SwapHintInVersion1", tx([pub, field(TAG_SWAP_HINT, keys[0])])
    yield "SwapHintInVersion1", tx([pub, field(TAG_BURN, burn), field(TAG_SWAP_HINT, b"")])
    yield "SwapHintInVersion1", tx([pub, le(TAG_SWAP_HINT, 1)])
    yield "SwapHintInVersion1", tx([pub, field(TAG_SWAP_HINT, b"", length=0xFFFF)])

    # An unknown tag is reported before the order check.
    yield "UnknownExtraTag", tx([field(0x00, base.tx_public_key)])
    yield "UnknownExtraTag", tx([pub, field(0x03, pid)])
    yield "UnknownExtraTag", tx([pub, field(0x11, pid)])
    yield "UnknownExtraTag", tx([field(0x21, b"")])
    yield "UnknownExtraTag", tx([pub, field(0x31, burn)])
    yield "UnknownExtraTag", tx([pub, field(0xFF, b"")])
    yield "UnknownExtraTag", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1)), field(0x00, b"")])
    yield "UnknownExtraTag", tx([pub, le(0x05, 1)])
    yield "UnknownExtraTag", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1)), field(TAG_PAYMENT_ID, pid),
                                 field(TAG_BURN, burn), field(0x40, b"")])

    # The order check comes before the length is read.
    yield "ExtraTagOrder", tx([pub, pub])
    yield "ExtraTagOrder", tx([field(TAG_PAYMENT_ID, pid), pub])
    yield "ExtraTagOrder", tx([pub, field(TAG_PAYMENT_ID, pid), field(TAG_ADDITIONAL_KEYS, adds(1))])
    yield "ExtraTagOrder", tx([pub, field(TAG_BURN, burn), field(TAG_PAYMENT_ID, pid)])
    yield "ExtraTagOrder", tx([pub, field(TAG_PAYMENT_ID, pid), field(TAG_PAYMENT_ID, pid)])
    yield "ExtraTagOrder", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1)), field(TAG_ADDITIONAL_KEYS, adds(1))])
    yield "ExtraTagOrder", tx([pub, le(TAG_TX_PUBLIC_KEY, 1)])
    yield "ExtraTagOrder", tx([pub, field(TAG_TX_PUBLIC_KEY, b"", length=5)])
    yield "ExtraTagOrder", tx([field(TAG_BURN, burn), pub])

    # Lengths that do not fit the tag, before the cap and before the value is read.
    yield "ExtraLength", tx([field(TAG_TX_PUBLIC_KEY, base.tx_public_key[:31])])
    yield "ExtraLength", tx([field(TAG_TX_PUBLIC_KEY, base.tx_public_key + b"\x00")])
    yield "ExtraLength", tx([field(TAG_TX_PUBLIC_KEY, b"")])
    yield "ExtraLength", tx([field(TAG_TX_PUBLIC_KEY, base.tx_public_key, length=0x2000)])
    yield "ExtraLength", tx([field(TAG_TX_PUBLIC_KEY, b"", length=2000)])
    yield "ExtraLength", tx([pub, field(TAG_PAYMENT_ID, pid[:7])])
    yield "ExtraLength", tx([pub, field(TAG_PAYMENT_ID, pid + b"\x00")])
    yield "ExtraLength", tx([pub, field(TAG_PAYMENT_ID, b"", length=0x0800)])
    yield "ExtraLength", tx([pub, field(TAG_BURN, burn[:31])])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, b"")])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, b"\x00")])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, keys[0])])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1) + b"\x00")])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2)[:-1])])
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, b"", length=0xFFFF)])
    # A length that does not fit comes before a wrong count byte.
    yield "ExtraLength", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2, declared=3)[:-1])])

    # Over the cap. The check uses the declared length, so no value bytes are needed.
    yield "ExtraTooLarge", tx([field(TAG_ADDITIONAL_KEYS, b"", length=1 + 32 * 32)])
    yield "ExtraTooLarge", tx([field(TAG_ADDITIONAL_KEYS, adds(32))])
    yield "ExtraTooLarge", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(31))])
    yield "ExtraTooLarge", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(31))[:3]])
    yield "ExtraTooLarge", tx([pub, field(TAG_ADDITIONAL_KEYS, b"", length=1 + 32 * 2047)])
    yield "ExtraTooLarge", tx([field(TAG_ADDITIONAL_KEYS, adds(31)), field(TAG_PAYMENT_ID, pid),
                               field(TAG_BURN, burn)])
    yield "ExtraTooLarge", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(30)), field(TAG_PAYMENT_ID, pid),
                               field(TAG_BURN, burn)])

    # The length fits and the value is there, but the count byte disagrees with it.
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1, declared=0))])
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1, declared=2))])
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2, declared=1))])
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(3, declared=255))])
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1, declared=2)), pub])
    yield "ExtraKeyCount", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(30, declared=29))])
    yield "ExtraKeyCount", tx([field(TAG_ADDITIONAL_KEYS, adds(1, declared=0))])
    # It comes after the cap and after a short value.
    yield "ExtraTooLarge", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(31, declared=0))])
    yield "Truncated", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(2, declared=0))[:3 + 64]])

    yield "MissingTxPublicKey", tx([])
    yield "MissingTxPublicKey", tx([field(TAG_PAYMENT_ID, pid)])
    yield "MissingTxPublicKey", tx([field(TAG_ADDITIONAL_KEYS, adds(1))])
    yield "MissingTxPublicKey", tx([field(TAG_ADDITIONAL_KEYS, adds(2)), field(TAG_PAYMENT_ID, pid)])
    yield "MissingTxPublicKey", tx([field(TAG_BURN, burn)])
    yield "MissingTxPublicKey", tx([field(TAG_ADDITIONAL_KEYS, adds(30)), field(TAG_PAYMENT_ID, pid),
                                    field(TAG_BURN, burn)])
    yield "MissingTxPublicKey", tx([]) + pub

    yield "BurnTagNotAllowed", tx([pub, field(TAG_BURN, burn)])
    yield "BurnTagNotAllowed", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(1)), field(TAG_PAYMENT_ID, pid),
                                   field(TAG_BURN, burn)])
    yield "BurnTagNotAllowed", tx([pub, field(TAG_ADDITIONAL_KEYS, adds(29)), field(TAG_PAYMENT_ID, pid),
                                   field(TAG_BURN, burn)])
    yield "BurnTagNotAllowed", tx([pub, field(TAG_BURN, burn)]) + b"\x00"


def checked_fields(cb: Coinbase):
    """Byte ranges the decoder checks: version, type, fee, counts, the blinding's top
    byte, extra tags and lengths."""
    fields = [range(0, 2), range(2, 3), range(3, 19), range(19, 23), range(23, 24),
              range(32, 36), range(36, 37), range(165, 166), range(166, 170)]
    at = 170
    for tag, value in extra_fields(cb):
        fields += [range(at, at + 1), range(at + 1, at + 3)]
        if tag == TAG_ADDITIONAL_KEYS:
            fields.append(range(at + 3, at + 4))
        at += 3 + len(value)
    return fields


EDGE_BYTES = (0x00, 0x01, 0x02, 0x03, 0x04, 0x10, 0x1F, 0x20, 0x21, 0x30, 0x31, 0x7F, 0x80, 0xFE, 0xFF)


def mutations(bases, rng: SplitMix64, rounds: int):
    """Yield mutated copies of valid coinbases.

    Half the changed positions are in a field the decoder checks, picked field
    first so the 16 fee bytes do not crowd out the rest. New values are often
    edge bytes, so tags and small counts come up.
    """

    def any_byte() -> int:
        return EDGE_BYTES[rng.below(len(EDGE_BYTES))] if rng.below(2) else rng.below(256)

    def new_byte(old: int) -> int:
        value = any_byte()
        return value if value != old else (old + 1 + rng.below(255)) % 256

    for _ in range(rounds):
        cb = bases[rng.below(len(bases))]
        tx = bytearray(encode_coinbase(cb))
        hot = checked_fields(cb)

        def position() -> int:
            if rng.below(2):
                span = hot[rng.below(len(hot))]
                return span[rng.below(len(span))]
            return rng.below(len(tx))

        choice = rng.below(10)
        if choice < 6:
            at = position()
            tx[at] = new_byte(tx[at])
        elif choice < 9:
            for _ in range(2 + rng.below(5)):
                at = position()
                tx[at] = new_byte(tx[at])
        elif rng.below(2):
            at = position()
            tx[at:at] = bytes(any_byte() for _ in range(1 + rng.below(4)))
        else:
            at = position()
            del tx[at:at + 1 + rng.below(4)]
        yield bytes(tx)


def build_vectors():
    """Return `[(verdict, tx)]`. Every entry has been checked against the decoder."""
    vectors = []
    seen = set()

    def add(want: str, tx: bytes) -> None:
        got = verdict(tx)
        assert got == want, f"{tx.hex()}: want {want}, got {got}"
        if tx not in seen:
            seen.add(tx)
            vectors.append((want, tx))

    bases = list(valid_cases())
    for cb in bases:
        add("valid", encode_coinbase(cb))
    largest = max(bases, key=lambda cb: sum(len(value) for _, value in extra_fields(cb)))
    assert sum(len(value) for _, value in extra_fields(largest)) == 1001

    for kind, tx in invalid_cases():
        add(kind, tx)

    # Every truncation of one valid coinbase with 0x01, two 0x02 keys and 0x10.
    whole = encode_coinbase(next(cb for cb in bases if len(cb.additional_keys) == 2 and cb.payment_id))
    for length in range(len(whole)):
        add("Truncated", whole[:length])

    # Mutations take the decoder's verdict. A valid result is listed as valid.
    for tx in mutations(bases, SplitMix64(0x5C5C0B03), 500):
        add(verdict(tx), tx)

    for kind in KINDS:
        assert sum(1 for want, _ in vectors if want == kind) >= 2, kind
    return vectors


def render(vectors) -> str:
    counts = {kind: 0 for kind in ("valid",) + KINDS}
    for want, _ in vectors:
        counts[want] += 1
    lines = [
        "# SCS version-1 coinbase transaction vectors. Generated by research/tx_reference.py",
        "# (python3 -I research/tx_reference.py). Written from docs/specs/tx-format.md.",
        "# valid <tx> <txid> <witness_id> <leaf>",
        "#   txid       = BLAKE2b-256(\"scs-coin/txid/v1\" || 0x00 || tx), the coinbase witness is empty",
        "#   witness_id = BLAKE2b-256(\"scs-coin/witness/v1\" || 0x00)",
        "#   leaf       = BLAKE2b-256(\"scs-coin/leaf/v1\" || 0x00 || txid || witness_id)",
        "# invalid <tx> <kind>, the first fault in decode order. An empty tx is written as -.",
        "# Decode order: version, tx_type, fee, input count, input type, height, output count,",
        "# output type, output fields, blinding below l, extra count, then per extra: tag (0x20,",
        "# unknown, order), len (fit, then the 1024 cap on the running total), value, 0x02 count",
        "# byte. Then a missing 0x01, a 0x30, and trailing bytes. A short read anywhere is",
        "# Truncated. Valid means the bytes decode. Keys, commitments and encrypted amounts are",
        "# arbitrary bytes. A blinding is a little-endian integer below the group order l.",
        f"# counts: valid {counts['valid']}, invalid {len(vectors) - counts['valid']}",
        "# " + ", ".join(f"{kind} {counts[kind]}" for kind in KINDS[:9]),
        "# " + ", ".join(f"{kind} {counts[kind]}" for kind in KINDS[9:]),
    ]
    for want, tx in vectors:
        if want == "valid":
            txid, witness_id, leaf = coinbase_ids(tx)
            lines.append(f"valid {tx.hex()} {txid.hex()} {witness_id.hex()} {leaf.hex()}")
        else:
            lines.append(f"invalid {tx.hex() or '-'} {want}")
    lines.append(f"# end: {len(vectors)} vectors")
    return "\n".join(lines) + "\n"


def line_ok(words) -> bool:
    """One vector line, split on spaces, agrees with the decoder and the ids."""
    if len(words) not in (3, 5):
        return False
    tx = b"" if words[1] == "-" else bytes.fromhex(words[1])
    if words[0] == "valid" and len(words) == 5:
        return verdict(tx) == "valid" and [h.hex() for h in coinbase_ids(tx)] == words[2:]
    if words[0] == "invalid" and len(words) == 3:
        return verdict(tx) == words[2]
    return False


def check_file(path: str) -> int:
    """Check every line of a vector file against the decoder and the ids."""
    count = 0
    end = None
    with open(path, encoding="ascii") as handle:
        for number, raw in enumerate(handle, 1):
            line = raw.rstrip("\n")
            if line.startswith("# end: "):
                end = int(line.split()[2])
                continue
            if line.startswith("#"):
                continue
            if not line_ok(line.split(" ")):
                print(f"MISMATCH {path} line {number}: {line[:120]}")
                return 1
            count += 1
    if end != count:
        print(f"MISMATCH {path}: end line says {end}, file has {count} vectors")
        return 1
    print(f"ok  {count} vectors")
    return 0


def main(argv) -> int:
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tx-vectors.txt")
    if len(argv) == 1:
        vectors = build_vectors()
        with open(path, "w", encoding="ascii", newline="\n") as handle:
            handle.write(render(vectors))
        valid = sum(1 for want, _ in vectors if want == "valid")
        print(f"wrote {path}: {len(vectors)} vectors, {valid} valid, {len(vectors) - valid} invalid")
        return 0
    if len(argv) == 2 and argv[1] == "check":
        return check_file(path)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
