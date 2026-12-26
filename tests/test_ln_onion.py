"""BOLT 4: onion-test.json, onion-error-test.json and the markdown error trace."""

import json
import os

import pytest

from keyforge.hashes import sha256
from keyforge.secp256k1 import N, Point, g_mul
from lnlab import failure, sphinx, tlv

HERE = os.path.dirname(__file__)
ONION = json.load(open(os.path.join(HERE, "..", "vectors", "onion-test.json")))
ERR = json.load(open(os.path.join(HERE, "..", "vectors", "onion-error-test.json")))
TRACE = json.load(open(os.path.join(HERE, "..", "vectors", "bolt04_error_trace.json")))
GEN = ONION["generate"]
ASSOC = bytes.fromhex(GEN["associated_data"])
PUBS = [Point.parse(bytes.fromhex(h["pubkey"])) for h in GEN["hops"]]


def raw_payloads():
    out = []
    for h in GEN["hops"]:
        raw = bytes.fromhex(h["payload"])
        n, pos = tlv.decode_bigsize(raw)
        assert pos + n == len(raw)
        out.append(raw[pos:])
    return out


def test_hop_privkeys_match_pubkeys():
    assert [g_mul(int(k, 16)) for k in ONION["decode"]] == PUBS


def test_build_matches_vector():
    packet, _ = sphinx.build_onion(int(GEN["session_key"], 16), PUBS, raw_payloads(), ASSOC)
    assert len(packet.serialize()) == 1366
    assert packet.serialize().hex() == ONION["onion"]


@pytest.mark.parametrize("hop", range(5))
def test_peel_every_hop(hop):
    packet = sphinx.OnionPacket.parse(bytes.fromhex(ONION["onion"]))
    for i in range(hop + 1):
        r = sphinx.peel_onion(packet, int(ONION["decode"][i], 16), ASSOC)
        packet = r.next_packet
    assert r.payload == raw_payloads()[hop]
    assert r.is_final == (hop == 4)


def test_payload_decoding():
    p = [sphinx.HopPayload.decode(x) for x in raw_payloads()]
    assert [(x.amt_to_forward, x.outgoing_cltv_value) for x in p] == \
        [(15000, 1500), (14000, 1400), (12500, 1250), (10000, 1000), (10000, 1000)]
    assert [x.short_channel_id for x in p[:4]] == [1, 2, 3, 4]
    assert p[1].unknown.keys() == {513}
    assert p[4].payment_secret.hex() == "24a33562c54507a9334e79f0dc4f17d407e6d7c61f0e2f3d0d38599502f61704"
    assert p[4].total_msat == 10000 and p[4].unknown.keys() == {301}
    for x in p:  # our encoder writes the same bytes back
        assert sphinx.HopPayload.decode(x.encode()) == x
    assert [x.encode() for x in p] == raw_payloads()


def test_tampering_is_detected():
    raw = bytearray(bytes.fromhex(ONION["onion"]))
    raw[100] ^= 1
    with pytest.raises(sphinx.OnionError, match="HMAC"):
        sphinx.peel_onion(sphinx.OnionPacket.parse(bytes(raw)), int(ONION["decode"][0], 16), ASSOC)
    with pytest.raises(sphinx.OnionError, match="HMAC"):
        sphinx.peel_onion(sphinx.OnionPacket.parse(bytes.fromhex(ONION["onion"])), int(ONION["decode"][0], 16), b"x")
    bad_version = b"\x01" + bytes.fromhex(ONION["onion"])[1:]
    with pytest.raises(sphinx.OnionError, match="version"):
        sphinx.peel_onion(sphinx.OnionPacket.parse(bad_version), 1)
    bad_key = b"\x00" + b"\x04" + bytes.fromhex(ONION["onion"])[2:]
    with pytest.raises(sphinx.OnionError, match="public key"):
        sphinx.peel_onion(sphinx.OnionPacket.parse(bad_key), 1)


def test_wrong_node_cannot_peel():
    with pytest.raises(sphinx.OnionError):
        sphinx.peel_onion(sphinx.OnionPacket.parse(bytes.fromhex(ONION["onion"])), int(ONION["decode"][1], 16), ASSOC)


@pytest.mark.parametrize("nhops", [1, 2, 3, 20])
def test_round_trip_various_lengths(nhops):
    keys = [int.from_bytes(sha256(b"n%d" % i), "big") % N for i in range(nhops)]
    payloads = [sphinx.HopPayload(amt_to_forward=1000 + i, outgoing_cltv_value=500 + i,
                                  short_channel_id=i).encode() for i in range(nhops)]
    packet, _ = sphinx.build_onion(12345, [g_mul(k) for k in keys], payloads, b"assoc")
    for i, k in enumerate(keys):
        r = sphinx.peel_onion(packet, k, b"assoc")
        assert r.payload == payloads[i]
        packet = r.next_packet
    assert packet is None


def test_route_too_long():
    payloads = [b"\x02\x01\x01" * 100] * 5
    with pytest.raises(sphinx.OnionError, match="fit"):
        sphinx.build_onion(1, PUBS, payloads)


def test_filler_is_tail_of_last_hop_packet():
    """The final hop's hop_payloads must end with exactly the filler."""
    payloads = raw_payloads()
    secrets = [ss for _, ss in sphinx.shared_secrets(int(GEN["session_key"], 16), PUBS)]
    filler = sphinx.generate_filler(b"rho", payloads, secrets)
    assert len(filler) == sum(sphinx.shift_size(p) for p in payloads[:-1])
    packet = sphinx.OnionPacket.parse(bytes.fromhex(ONION["onion"]))
    for k in ONION["decode"][:4]:
        packet = sphinx.peel_onion(packet, int(k, 16), ASSOC).next_packet
    rho = sphinx.generate_key(b"rho", secrets[4])
    from lnlab.chacha20 import chacha20_stream, xor
    plain = xor(packet.hop_payloads, chacha20_stream(rho, 1300))
    assert xor(packet.hop_payloads[-len(filler):], b"\x00" * len(filler)) == filler
    assert plain[:len(payloads[4]) + 3] == tlv.encode_bigsize(len(payloads[4])) + payloads[4]


# ---------------------------------------------------------------- errors

SS = [ss for _, ss in sphinx.shared_secrets(int(ERR["generate"]["session_key"], 16),
                                          [Point.parse(bytes.fromhex(h["pubkey"])) for h in ERR["generate"]["hops"]])]


def test_error_vector_keys():
    hops = ERR["generate"]["hops"]
    assert [s.hex() for s in SS] == [h["hop_shared_secret"] for h in hops]
    assert [sphinx.generate_key(b"ammag", s).hex() for s in SS] == [h["ammag_key"] for h in hops]
    assert sphinx.generate_key(b"um", SS[4]).hex() == hops[4]["um_key"]


def test_error_vector_packet():
    raw, pkt = failure.create_error_packet(SS[4], bytes.fromhex(ERR["generate"]["failure_message"]))
    assert raw[32:].hex() == ERR["generate"]["hops"][4]["payload"]
    for i in (3, 2, 1, 0):
        pkt = failure.obfuscate(SS[i], pkt)
    assert pkt.hex() == ERR["errorpacket"]
    d = failure.decrypt_error(SS, pkt)
    assert d.hop_index == 4 and d.failure.name == "temporary_node_failure" and d.failure.flags() == ["NODE"]


def trace_message():
    f = TRACE["failure"]
    return failure.incorrect_or_unknown_payment_details(f["htlc_msat"], f["height"],
                                                       {f["tlv_type"]: bytes.fromhex(f["tlv_value"])})


def test_trace_create():
    c = TRACE["create"]
    assert SS[4].hex() == c["shared_secret"]
    raw, _ = failure.create_error_packet(SS[4], trace_message(), pad_to=1024)
    # The trace's "encoded_failure_message" is failuremsg || pad_len || pad.
    assert raw[34:].hex() == c["encoded_failure_message"]
    assert raw[32:].hex() == c["payload"]
    assert raw.hex() == c["raw_error_packet"]


def test_trace_forward_packets_and_attribution():
    """Every hop's error packet and attribution data from the BOLT 4 trace.

    The hold times in the trace are consumed in return order: the erring
    node (node 4) reports htlc_hold_time[0] = 1 and node 0 reports 5.
    """
    raw, _ = failure.create_error_packet(SS[4], trace_message(), pad_to=1024)
    cur, attr = raw, None
    for k, hop in enumerate(TRACE["forward"]):
        n = hop["node"]
        assert SS[n].hex() == hop["shared_secret"]
        assert sphinx.generate_key(b"ammag", SS[n]).hex() == hop["ammag_key"]
        attr = failure.update_attribution(SS[n], cur, TRACE["htlc_hold_times"][k], attr)
        cur = failure.obfuscate(SS[n], cur)
        assert cur.hex() == hop["error_packet"]
        assert attr.hex() == hop["attribution_data"]
    d = failure.decrypt_error(SS, cur)
    assert d.hop_index == 4 and d.failure.name == "incorrect_or_unknown_payment_details"
    assert int.from_bytes(d.failure.data[:8], "big") == 100
    assert int.from_bytes(d.failure.data[8:12], "big") == 800000
    holds, bad = failure.verify_attribution(SS, cur, attr)
    assert bad is None and holds == [5, 4, 3, 2, 1]


def test_attribution_blames_the_tampering_hop():
    """Hop 2 flips a bit after doing its own update: hops 0 and 1 still
    sign what they saw, so the origin's check fails exactly at hop 2."""
    raw, _ = failure.create_error_packet(SS[4], trace_message(), pad_to=1024)
    cur, attr = raw, None
    for k, n in enumerate((4, 3, 2, 1, 0)):
        attr = failure.update_attribution(SS[n], cur, k + 1, attr)
        cur = failure.obfuscate(SS[n], cur)
        if n == 2:
            cur = bytes([cur[0] ^ 1]) + cur[1:]
    holds, bad = failure.verify_attribution(SS, cur, attr)
    assert bad == 2 and holds == [5, 4]
    with pytest.raises(failure.FailureError):
        failure.decrypt_error(SS, cur)   # the plain HMAC can only say "corrupted"


def test_every_hop_can_fail():
    msg = failure.failure_message(failure.UPDATE | 7, b"\x00\x00")
    for erring in range(5):
        _, pkt = failure.create_error_packet(SS[erring], msg)
        for j in range(erring - 1, -1, -1):
            pkt = failure.obfuscate(SS[j], pkt)
        d = failure.decrypt_error(SS, pkt, pad_rounds=False)
        assert d.hop_index == erring and d.failure.name == "temporary_channel_failure"


def test_failure_code_table():
    assert failure.CODE_BY_NAME["incorrect_or_unknown_payment_details"] == 0x400F
    assert failure.CODE_BY_NAME["invalid_onion_hmac"] == 0xC005
    assert failure.CODE_BY_NAME["temporary_channel_failure"] == 0x1007
    assert len(failure.FAILURE_CODES) == 22
