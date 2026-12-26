"""BOLT 4 route blinding: route-blinding-test.json and blinded-payment-onion-test.json."""

import json
import os

import pytest

from keyforge.secp256k1 import Point
from lnlab import blinding as B
from lnlab import sphinx, tlv
from lnlab.chacha20 import aead_decrypt, aead_encrypt, poly1305

HERE = os.path.dirname(__file__)
RB = json.load(open(os.path.join(HERE, "..", "vectors", "route-blinding-test.json")))
BP = json.load(open(os.path.join(HERE, "..", "vectors", "blinded-payment-onion-test.json")))


def test_poly1305_rfc8439_2_5_2():
    key = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    assert poly1305(key, b"Cryptographic Forum Research Group").hex() == "a8061dc1305136c6c22b8baf0c0127a9"


def test_aead_round_trip_and_tamper():
    key, nonce = bytes(range(32)), bytes(12)
    ct = aead_encrypt(key, nonce, b"hello blinded world", b"aad")
    assert aead_decrypt(key, nonce, ct, b"aad") == b"hello blinded world"
    with pytest.raises(ValueError):
        aead_decrypt(key, nonce, ct[:-1] + bytes([ct[-1] ^ 1]), b"aad")


def build_route():
    gh = RB["generate"]["hops"]
    hops, secrets = [], []
    # Bob builds Bob -> Carol, Eve builds Dave -> Eve, Carol's data overrides the next path key.
    for session_hex, part in ((gh[0]["session_key"], gh[0:2]), (gh[2]["session_key"], gh[2:4])):
        nodes = [(Point.parse(bytes.fromhex(h["node_id"])), bytes.fromhex(h["encoded_tlvs"])) for h in part]
        path, s = B.create_blinded_path(int(session_hex, 16), nodes)
        hops += path.hops
        secrets += s
    return hops, secrets


@pytest.mark.parametrize("i", range(4))
def test_create_blinded_path(i):
    h = RB["generate"]["hops"][i]
    hops, secrets = build_route()
    s = secrets[i]
    assert s.path_privkey == int(h["path_privkey"], 16)
    assert s.path_key.sec().hex() == h["path_key"]
    assert s.shared_secret.hex() == h["shared_secret"]
    assert s.rho.hex() == h["rho"]
    assert hops[i].encrypted_data.hex() == h["encrypted_data"]
    assert hops[i].blinded_node_id.hex() == h["blinded_node_id"]
    assert B.EncryptedData.decode(bytes.fromhex(h["encoded_tlvs"])).encode().hex() == h["encoded_tlvs"]


def test_route_section():
    hops, _ = build_route()
    r = RB["route"]
    assert r["first_path_key"] == RB["generate"]["hops"][0]["path_key"]
    assert [(h["blinded_node_id"], h["encrypted_data"]) for h in r["hops"]] == \
        [(h.blinded_node_id.hex(), h.encrypted_data.hex()) for h in hops]


@pytest.mark.parametrize("i", range(4))
def test_unblind(i):
    u = RB["unblind"]["hops"][i]
    enc = bytes.fromhex(RB["route"]["hops"][i]["encrypted_data"])
    x = B.unblind(int(u["node_privkey"], 16), Point.parse(bytes.fromhex(u["path_key"])), enc)
    assert x.blinded_privkey == int(u["blinded_privkey"], 16)
    assert x.data.hex() == u["decrypted_data"]
    assert x.computed_next_path_key.sec().hex() == u["next_path_key"]
    if "next_path_key_override" in u:
        assert x.next_path_key.sec().hex() == u["next_path_key_override"]


def test_decoded_fields():
    bob = B.EncryptedData.decode(bytes.fromhex(RB["generate"]["hops"][0]["encoded_tlvs"]))
    assert tlv.format_scid(bob.short_channel_id) == "0x0x1729"
    assert bob.payment_relay == (36, 150, 10000)
    assert bob.payment_constraints == (748005, 1500)
    assert bob.allowed_features == b"" and 561 in bob.unknown


def payloads():
    out = []
    for h in BP["generate"]["full_route"]["hops"]:
        raw = bytes.fromhex(h["payload"])
        n, pos = tlv.decode_bigsize(raw)
        out.append(raw[pos:])
    return out


def test_blinded_payment_onion_build():
    g = BP["generate"]
    pubs = [Point.parse(bytes.fromhex(h["pubkey"])) for h in g["full_route"]["hops"]]
    pkt, _ = sphinx.build_onion(int(g["session_key"], 16), pubs, payloads(), bytes.fromhex(g["associated_data"]))
    assert pkt.serialize().hex() == g["onion"]


def test_blinded_payment_onion_decrypt():
    """Alice is a normal hop, Bob is the introduction point (path key in his
    payload), Carol, Dave and Eve peel with blinded private keys."""
    assoc = bytes.fromhex(BP["generate"]["associated_data"])
    pkt = sphinx.OnionPacket.parse(bytes.fromhex(BP["generate"]["onion"]))
    path_key = None
    for i, h in enumerate(BP["decrypt"]["hops"]):
        assert pkt.serialize().hex() == h["onion"]
        k = int(h["node_privkey"], 16)
        r = sphinx.peel_onion(pkt, k if path_key is None else B.blinded_privkey(k, path_key), assoc)
        assert r.payload == payloads()[i]
        p = sphinx.HopPayload.decode(r.payload)
        if p.current_path_key:
            path_key = Point.parse(p.current_path_key)
        if p.encrypted_recipient_data:
            u = B.unblind(k, path_key, p.encrypted_recipient_data)
            assert u.next_path_key.sec().hex() == h["next_path_key"]
            path_key = u.next_path_key
        pkt = r.next_packet
    assert pkt is None
    assert u.decoded.path_id.hex() == "c9cf92f45ade68345bc20ae672e2012f4af487ed4415"


def test_blinded_payinfo():
    g = BP["generate"]
    relays = []
    for h in g["full_route"]["hops"][1:4]:
        r = h["tlvs"]["encrypted_recipient_data"]["payment_relay"]
        relays.append((r["cltv_expiry_delta"], r["fee_proportional_millionths"], r.get("fee_base_msat", 0)))
    info = g["blinded_payinfo"]
    base, ppm, cltv = B.aggregate_payinfo(relays)
    assert (base, ppm, cltv) == (info["fee_base_msat"], info["fee_proportional_millionths"], info["cltv_expiry_delta"])
    amt = g["final_amount_msat"]
    alice = sphinx.HopPayload.decode(payloads()[0])
    assert alice.amt_to_forward == amt + base + amt * ppm // 1_000_000
    assert alice.outgoing_cltv_value == g["final_cltv"] + cltv


# ---------------------------------------------------------------- onion messages

OM = json.load(open(os.path.join(HERE, "..", "vectors", "blinded-onion-message-onion-test.json")))


def om_route():
    from keyforge.secp256k1 import g_mul
    gh = OM["generate"]["hops"]
    ids = [g_mul(int(h["privkey"], 16)) for h in OM["decrypt"]["hops"]]
    hops = []
    # Alice's hop is prepended by the sender; its data overrides the path key to Dave's.
    for start, part in ((0, gh[0:1]), (1, gh[1:4])):
        nodes = [(ids[start + i], bytes.fromhex(h["encrypted_data_tlv"])) for i, h in enumerate(part)]
        path, secrets = B.create_blinded_path(int(part[0]["path_key_secret"], 16), nodes)
        hops += path.hops
        if start == 0:
            first_path_key = secrets[0].path_key
    return first_path_key, hops


def test_onion_message_route():
    first, hops = om_route()
    assert first.sec().hex() == OM["route"]["first_path_key"]
    assert [(h.blinded_node_id.hex(), h.encrypted_data.hex()) for h in hops] == \
        [(r["blinded_node_id"], r["encrypted_recipient_data"]) for r in OM["route"]["hops"]]


def test_onion_message_build():
    first, hops = om_route()
    payloads = [tlv.encode_tlv_stream({4: h.encrypted_data}) for h in hops]
    payloads[-1] = tlv.encode_tlv_stream({1: b"hello", 4: hops[-1].encrypted_data})
    pkt, _ = sphinx.build_onion(int(OM["generate"]["session_key"], 16),
                                [Point.parse(h.blinded_node_id) for h in hops], payloads)
    assert pkt.serialize().hex() == OM["onionmessage"]["onion_message_packet"]
    assert B.encode_onion_message(first, pkt).hex() == OM["decrypt"]["hops"][0]["onion_message"]


def test_onion_message_forwarding():
    hops = OM["decrypt"]["hops"]
    msg = bytes.fromhex(hops[0]["onion_message"])
    for i, h in enumerate(hops):
        assert msg.hex() == h["onion_message"]
        r = B.process_onion_message(int(h["privkey"], 16), msg)
        if i < 3:
            assert r.next_node_id.hex() == h["next_node_id"]
        msg = r.next_message
    assert msg is None
    assert r.payload.unknown == {1: b"hello"}
    assert r.unblinded.decoded.path_id.hex() == "deadbeefbadc0ffeedeadbeefbadc0ffeedeadbeefbadc0ffeedeadbeefbadc0"
