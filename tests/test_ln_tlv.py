"""BOLT 1 appendix A (BigSize), B (TLV), C (message extension) and D (signed ints)."""

import json
import os

import pytest

from keyforge.secp256k1 import Point
from lnlab import tlv

VEC = json.load(open(os.path.join(os.path.dirname(__file__), "..", "vectors", "bolt01_vectors.json")))


def point(v: bytes) -> bytes:
    Point.parse(tlv.fixed(33)(v))
    return v


def tlv3(v: bytes):
    tlv.fixed(49)(v)
    return point(v[:33]), int.from_bytes(v[33:41], "big"), int.from_bytes(v[41:49], "big")


N1 = {1: tlv.tu64, 2: lambda v: int.from_bytes(tlv.fixed(8)(v), "big"), 3: tlv3, 254: tlv.u16}
N2 = {0: tlv.tu64, 11: tlv.tu32}


@pytest.mark.parametrize("t", VEC["bigsize_decode"], ids=lambda t: t["name"])
def test_bigsize_decode(t):
    data = bytes.fromhex(t["bytes"])
    if "exp_error" in t:
        with pytest.raises(tlv.TlvError) as e:
            tlv.decode_bigsize(data)
        assert str(e.value) == t["exp_error"]
    else:
        assert tlv.decode_bigsize(data) == (t["value"], len(data))


@pytest.mark.parametrize("t", VEC["bigsize_encode"], ids=lambda t: t["name"])
def test_bigsize_encode(t):
    assert tlv.encode_bigsize(t["value"]).hex() == t["bytes"]


FAIL_BOTH = VEC["tlv_fail_any_namespace"] + VEC["tlv_fail_either_namespace"]


@pytest.mark.parametrize("t", FAIL_BOTH, ids=lambda t: t["stream"][:20])
@pytest.mark.parametrize("ns", [N1, N2], ids=["n1", "n2"])
def test_tlv_fails_in_every_namespace(t, ns):
    with pytest.raises(tlv.TlvError):
        tlv.decode_tlv_stream(bytes.fromhex(t["stream"]), ns)


@pytest.mark.parametrize("t", VEC["tlv_fail_n1"] + VEC["tlv_stream_fail_n1"], ids=lambda t: t["stream"][:24])
def test_tlv_fails_n1(t):
    with pytest.raises(tlv.TlvError):
        tlv.decode_tlv_stream(bytes.fromhex(t["stream"]), N1)


@pytest.mark.parametrize("t", VEC["tlv_stream_fail_n2"], ids=lambda t: t["stream"][:24])
def test_tlv_fails_n2(t):
    with pytest.raises(tlv.TlvError):
        tlv.decode_tlv_stream(bytes.fromhex(t["stream"]), N2)


@pytest.mark.parametrize("t", VEC["tlv_ok_ignored"], ids=lambda t: t["stream"] or "empty")
@pytest.mark.parametrize("ns", [N1, N2], ids=["n1", "n2"])
def test_tlv_ok_and_ignored(t, ns):
    s = tlv.decode_tlv_stream(bytes.fromhex(t["stream"]), ns)
    assert s.records == {}


N1_EXPECTED = [
    (1, 0), (1, 1), (1, 256), (1, 65536), (1, 16777216), (1, 4294967296), (1, 1099511627776),
    (1, 281474976710656), (1, 72057594037927936), (2, 0x226),
    (3, (bytes.fromhex("023da092f6980e58d2c037173180e9a465476026ee50f96695963e8efe436f54eb"), 1, 2)),
    (254, 550),
]


@pytest.mark.parametrize("i", range(len(N1_EXPECTED)))
def test_tlv_n1_values(i):
    t = VEC["tlv_ok_n1"][i]
    typ, value = N1_EXPECTED[i]
    s = tlv.decode_tlv_stream(bytes.fromhex(t["stream"]), N1)
    assert s.records == {typ: value}
    # Re-encoding the raw value gives the same bytes back.
    raw = bytes.fromhex(t["stream"])
    t2, pos = tlv.decode_bigsize(raw)
    ln, pos = tlv.decode_bigsize(raw, pos)
    assert tlv.encode_tlv_stream({t2: raw[pos:pos + ln]}) == raw


def test_scid_formatting():
    assert tlv.format_scid(0x226) == "0x0x550"
    assert tlv.parse_scid("66051x263430x1800") == 0x0102030405060708


def test_appending_rules():
    """Invalid appended to valid fails; higher valid appended to lower valid works."""
    valid = [bytes.fromhex(t["stream"]) for t in VEC["tlv_ok_n1"]]
    for v in valid:
        for bad in FAIL_BOTH:
            with pytest.raises(tlv.TlvError):
                tlv.decode_tlv_stream(v + bytes.fromhex(bad["stream"]), N1)
    by_type = {}
    for v in valid:
        by_type.setdefault(tlv.decode_bigsize(v)[0], v)
    types = sorted(by_type)
    for a in types:
        for b in types:
            if a < b:
                s = tlv.decode_tlv_stream(by_type[a] + by_type[b], N1)
                assert set(s.records) == {a, b}


INIT_VALID = VEC["init_extension_valid"]
INIT_INVALID = VEC["init_extension_invalid"]


def _parse_init_extension(msg: bytes):
    # init: type(2) gflen(2) globalfeatures flen(2) features, then a TLV extension
    gflen = int.from_bytes(msg[2:4], "big")
    pos = 4 + gflen
    flen = int.from_bytes(msg[pos:pos + 2], "big")
    return tlv.decode_tlv_stream(msg[pos + 2 + flen:], {})


@pytest.mark.parametrize("m", INIT_VALID)
def test_message_extension_valid(m):
    _parse_init_extension(bytes.fromhex(m))


@pytest.mark.parametrize("m", INIT_INVALID)
def test_message_extension_invalid(m):
    with pytest.raises(tlv.TlvError):
        _parse_init_extension(bytes.fromhex(m))


def test_truncated_ints():
    assert tlv.encode_tu(0) == b""
    assert tlv.encode_tu(0x0100) == b"\x01\x00"
    with pytest.raises(tlv.TlvError):
        tlv.decode_tu(b"\x00\x01")


@pytest.mark.parametrize("t", VEC["signed_integers"], ids=lambda t: str(t["value"]))
def test_signed_integers(t):
    raw = bytes.fromhex(t["bytes"])
    assert tlv.smallest_signed_size(t["value"]) == len(raw)
    assert tlv.encode_signed(t["value"], len(raw)) == raw
    assert tlv.decode_signed(raw) == t["value"]


def test_signed_overflow():
    with pytest.raises(tlv.TlvError):
        tlv.encode_signed(128, 1)
    with pytest.raises(tlv.TlvError):
        tlv.smallest_signed_size(1 << 63)
