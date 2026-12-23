"""BigSize integers, truncated integers and TLV streams (BOLT 1).

BigSize is Bitcoin's CompactSize with big-endian multi-byte values:
  x < 0xfd          -> 1 byte
  x < 0x10000       -> 0xfd + 2 bytes
  x < 0x100000000   -> 0xfe + 4 bytes
  otherwise         -> 0xff + 8 bytes
Decoders must reject non-minimal encodings, so every value has exactly one
encoding. A TLV stream is a list of (type, length, value) records with
strictly increasing types. Unknown even types are an error ("it's ok to be
odd"), unknown odd types are skipped.
"""

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


class TlvError(ValueError):
    """Raised for any malformed BigSize or TLV input."""


def encode_bigsize(x: int) -> bytes:
    if x < 0 or x >= 1 << 64:
        raise TlvError("bigsize out of range")
    if x < 0xFD:
        return bytes([x])
    if x < 0x10000:
        return b"\xfd" + x.to_bytes(2, "big")
    if x < 0x100000000:
        return b"\xfe" + x.to_bytes(4, "big")
    return b"\xff" + x.to_bytes(8, "big")


def decode_bigsize(data: bytes, pos: int = 0) -> Tuple[int, int]:
    """Read one BigSize at data[pos:]. Returns (value, new_pos)."""
    if pos >= len(data):
        raise TlvError("EOF")
    first = data[pos]
    if first < 0xFD:
        return first, pos + 1
    width, minimum = {0xFD: (2, 0xFD), 0xFE: (4, 0x10000), 0xFF: (8, 0x100000000)}[first]
    end = pos + 1 + width
    if end > len(data):
        raise TlvError("unexpected EOF")
    value = int.from_bytes(data[pos + 1:end], "big")
    if value < minimum:
        raise TlvError("decoded bigsize is not canonical")
    return value, end


def encode_tu(x: int, max_bytes: int = 8) -> bytes:
    """Truncated unsigned integer (tu16/tu32/tu64): big-endian, no leading zeros."""
    if x < 0 or x >= 1 << (8 * max_bytes):
        raise TlvError("truncated integer out of range")
    return x.to_bytes((x.bit_length() + 7) // 8, "big")


def decode_tu(b: bytes, max_bytes: int = 8) -> int:
    if len(b) > max_bytes:
        raise TlvError("truncated integer too long")
    if b and b[0] == 0:
        raise TlvError("truncated integer not minimal")
    return int.from_bytes(b, "big")


# ---------- records and streams ----------

@dataclass
class TlvStream:
    """Decoded records. `records` keeps known types decoded by their parser,
    `unknown` keeps raw bytes of skipped odd types (needed to re-serialize or
    check a signature over the exact bytes)."""

    records: Dict[int, object] = field(default_factory=dict)
    unknown: Dict[int, bytes] = field(default_factory=dict)


Parser = Callable[[bytes], object]


def encode_tlv_stream(records: Dict[int, bytes]) -> bytes:
    """Serialize raw records in strictly increasing type order."""
    out = bytearray()
    for t in sorted(records):
        v = records[t]
        out += encode_bigsize(t) + encode_bigsize(len(v)) + v
    return bytes(out)


def iter_tlv_records(data: bytes):
    """Yield (type, value) pairs, enforcing minimal encodings, ordering and lengths."""
    pos = 0
    last: Optional[int] = None
    while pos < len(data):
        t, pos = decode_bigsize(data, pos)
        if last is not None and t <= last:
            raise TlvError("TLV types not strictly increasing")
        last = t
        length, pos = decode_bigsize(data, pos)
        if pos + length > len(data):
            raise TlvError("TLV value truncated")
        yield t, data[pos:pos + length]
        pos += length


def decode_tlv_stream(data: bytes, parsers: Dict[int, Parser]) -> TlvStream:
    """Decode a stream with a namespace given as {type: parser}.

    A parser gets the raw value and returns the decoded value or raises
    ValueError (wrong length, non-minimal integer, bad point, ...).
    """
    out = TlvStream()
    for t, v in iter_tlv_records(data):
        if t in parsers:
            try:
                out.records[t] = parsers[t](v)
            except TlvError:
                raise
            except ValueError as e:
                raise TlvError(f"type {t}: {e}") from None
        elif t % 2 == 0:
            raise TlvError(f"unknown even type {t}")
        else:
            out.unknown[t] = v
    return out


# ---------- small fixed-size field parsers used by namespaces ----------

def fixed(n: int) -> Parser:
    def parse(v: bytes) -> bytes:
        if len(v) != n:
            raise TlvError(f"expected {n} bytes, got {len(v)}")
        return v
    return parse


def u16(v: bytes) -> int:
    return int.from_bytes(fixed(2)(v), "big")


def u64(v: bytes) -> int:
    return int.from_bytes(fixed(8)(v), "big")


def tu64(v: bytes) -> int:
    return decode_tu(v, 8)


def tu32(v: bytes) -> int:
    return decode_tu(v, 4)


def format_scid(scid: int) -> str:
    """short_channel_id as block x txindex x output."""
    return f"{scid >> 40}x{(scid >> 16) & 0xFFFFFF}x{scid & 0xFFFF}"


def parse_scid(text: str) -> int:
    block, tx, out = (int(p) for p in text.split("x"))
    if block >= 1 << 24 or tx >= 1 << 24 or out >= 1 << 16:
        raise ValueError("short_channel_id part out of range")
    return block << 40 | tx << 16 | out


def records_list(stream: TlvStream) -> List[Tuple[int, object]]:
    items = list(stream.records.items()) + list(stream.unknown.items())
    return sorted(items, key=lambda kv: kv[0])


# ---------------------------------------------------------------- signed integers (s8, s16, s32, s64)

def encode_signed(value: int, size: int) -> bytes:
    """Big-endian two's complement in `size` bytes (BOLT 1 s8/s16/s32/s64)."""
    if size not in (1, 2, 4, 8):
        raise TlvError("signed integers are 1, 2, 4 or 8 bytes")
    try:
        return value.to_bytes(size, "big", signed=True)
    except OverflowError:
        raise TlvError(f"{value} does not fit in s{size * 8}") from None


def decode_signed(data: bytes) -> int:
    if len(data) not in (1, 2, 4, 8):
        raise TlvError("signed integers are 1, 2, 4 or 8 bytes")
    return int.from_bytes(data, "big", signed=True)


def smallest_signed_size(value: int) -> int:
    for size in (1, 2, 4, 8):
        if -(1 << (size * 8 - 1)) <= value < (1 << (size * 8 - 1)):
            return size
    raise TlvError(f"{value} does not fit in s64")
