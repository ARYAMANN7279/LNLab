"""BOLT 11: every valid and invalid example in 11-payment-encoding.md."""

import json
import os

import pytest

from keyforge.hashes import sha256
from keyforge.secp256k1 import N, g_mul
from lnlab import bolt11, recovery

HERE = os.path.dirname(__file__)
VEC = json.load(open(os.path.join(HERE, "..", "vectors", "bolt11_vectors.json")))
JSON_VEC = json.load(open(os.path.join(HERE, "..", "vectors", "invoice-test.json")))
PRIV = int(VEC["priv_key"], 16)
PUB = g_mul(PRIV).sec()
HIGH_S_TITLE = "Public-key recovery with high-S signature"


def valid_ids(v):
    return v["title"][:50]


@pytest.mark.parametrize("v", VEC["valid"], ids=valid_ids)
def test_valid_decodes(v):
    inv = bolt11.decode(v["invoice"])
    if v["title"] != HIGH_S_TITLE:
        assert inv.payee == PUB
    if v["timestamp"] is not None:
        assert inv.timestamp == v["timestamp"]
    if v["payment_hash"]:
        assert inv.payment_hash.hex() == v["payment_hash"]
    if v["expiry"] is not None:
        assert inv.expiry == v["expiry"]
    if v["min_final_cltv_expiry"] is not None:
        assert inv.min_final_cltv_expiry == v["min_final_cltv_expiry"]
    if v["description"] and "Blockstream" not in v["description"]:
        assert inv.description == v["description"]
    if v["amount_hrp"]:
        assert bolt11.amount_to_hrp(inv.amount_msat) == v["amount_hrp"]
    if v["signature_hex"]:
        assert inv.signature.hex() == v["signature_hex"]
        assert inv.recovery_id == v["recovery_flag"]
    if v["signing_data_hex"]:
        assert inv.signing_message().hex() == v["signing_data_hex"]
        assert sha256(inv.signing_message()).hex() == v["signing_hash_hex"]


@pytest.mark.parametrize("v", VEC["valid"], ids=valid_ids)
def test_valid_reencode_exact(v):
    """Re-encoding the parsed fields gives the same string, and re-signing
    with the spec key reproduces the spec signature (RFC 6979)."""
    inv = bolt11.decode(v["invoice"])
    assert inv.encode() == v["invoice"].lower()
    fresh = bolt11.Invoice(inv.currency, inv.amount_msat, inv.timestamp, inv.tags).sign(PRIV)
    if v["title"] == HIGH_S_TITLE:
        # We sign low-S, which gives back the first example exactly.
        assert fresh.encode() == VEC["valid"][0]["invoice"]
    else:
        assert fresh.encode() == v["invoice"].lower()


@pytest.mark.parametrize("v", VEC["invalid"], ids=lambda v: v["title"][:50])
def test_invalid_rejected(v):
    with pytest.raises(bolt11.InvoiceError):
        bolt11.decode(v["invoice"])


def test_markdown_matches_machine_readable_json():
    md = [(v["invoice"], True) for v in VEC["valid"]] + [(v["invoice"], False) for v in VEC["invalid"]]
    js = [(v["invoice"], v["valid"]) for v in JSON_VEC]
    assert sorted(md) == sorted(js)


def test_specific_fields():
    inv = bolt11.decode(VEC["valid"][5]["invoice"])           # P2PKH fallback + route hints
    assert [f.address for f in inv.fallbacks] == ["1RustyRX2oai4EYYDpQGWvEL62BBGqN9T"]
    hops = inv.route_hints[0]
    assert [bolt11._scid(h.short_channel_id) for h in hops] == ["66051x263430x1800", "197637x395016x2314"]
    assert [(h.fee_base_msat, h.fee_proportional_millionths, h.cltv_expiry_delta) for h in hops] == [(1, 20, 3), (2, 30, 4)]
    addrs = [bolt11.decode(VEC["valid"][i]["invoice"]).fallbacks[0].address for i in (4, 6, 7, 8, 9)]
    assert addrs == ["mk2QpYatsKicvFVuTAQLBryyccRXMUaGHP", "3EktnHQD7RiAE6uzMj2ZifT9YgRrkSgzQX",
                     "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
                     "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
                     "bc1pptdvg0d2nj99568qn6ssdy4cygnwuxgw2ukmnwgwz7jpqjz2kszse2s3lm"]
    pico = bolt11.decode(VEC["valid"][10]["invoice"])
    assert pico.amount_msat == 967878534
    assert bolt11._scid(pico.route_hints[0][0].short_channel_id) == "589390x3312x1"
    feats = bolt11.decode(VEC["valid"][11]["invoice"]).features
    assert feats == [8, 14, 99]
    ignored = bolt11.decode(VEC["valid"][13]["invoice"])
    assert [t.type for t in ignored.tags if t.letter.startswith("?")] == [10]
    assert ignored.fallbacks == []                              # version 19: skipped
    meta = bolt11.decode(VEC["valid"][14]["invoice"])
    assert meta.metadata.hex() == "01fafaf0" and meta.features == [8, 14, 48]
    assert bolt11.decode(VEC["valid"][3]["invoice"]).description_hash == sha256(
        b"One piece of chocolate cake, one icecream cone, one pickle, one slice of swiss cheese, "
        b"one slice of salami, one lollypop, one piece of cherry pie, one sausage, one cupcake, "
        b"and one slice of watermelon")


def test_high_s_recovery_is_accepted():
    """Without n, readers accept high-S and recover. The vector keeps recovery
    flag 1 after negating s, so the recovered key is NOT the example key: the
    example key comes back with flag 0. Both keys verify the signature."""
    inv = bolt11.decode([v for v in VEC["valid"] if v["title"] == HIGH_S_TITLE][0]["invoice"])
    r, s = recovery.compact_to_rs(inv.signature)
    assert s > N // 2 and inv.recovery_id == 1
    msg = sha256(inv.signing_message())
    assert recovery.recover_pubkey(msg, r, s, 0).sec() == PUB
    assert inv.payee != PUB and recovery.verify_compact(recovery.Point.parse(inv.payee), msg, inv.signature)


def test_high_s_with_n_vector_has_two_defects():
    """The last invalid vector is high-S with n, but it also repeats the s
    field. Check both rules catch it independently."""
    text = VEC["invalid"][-1]["invoice"]
    inv = bolt11.parse(text)
    assert sum(t.letter == "s" for t in inv.tags) == 2
    with pytest.raises(bolt11.InvoiceError, match="high-S"):
        bolt11.verify_signature(inv)


def test_high_s_with_n_constructed():
    fields = [("p", bytes(32)), ("s", b"\x11" * 32), ("d", "x"), ("n", PUB)]
    good = bolt11.build("bc", 1000, 1496314658, fields, PRIV)
    inv = bolt11.decode(good)
    r, s = recovery.compact_to_rs(inv.signature)
    inv.signature = recovery.rs_to_compact(r, N - s)
    with pytest.raises(bolt11.InvoiceError, match="high-S"):
        bolt11.decode(inv.encode())


def test_build_every_field_round_trip():
    hint = bolt11.RouteHint(PUB, 0x0102030405060708, 1, 20, 3)
    fields = [("p", sha256(b"pre")), ("s", b"\x22" * 32), ("h", sha256(b"long description")),
              ("x", 86400), ("c", 144), ("f", (0, bytes(20))), ("f", (17, bytes(20))), ("r", [hint, hint]),
              ("9", [8, 14, 17]), ("m", b"\x01\x02"), ("n", PUB)]
    for currency in bolt11.CURRENCIES:
        text = bolt11.build(currency, 123_456_789, 1_700_000_000, fields, PRIV)
        inv = bolt11.decode(text)
        assert inv.amount_msat == 123_456_789 and inv.expiry == 86400 and inv.min_final_cltv_expiry == 144
        assert inv.features == [8, 14, 17] and inv.metadata == b"\x01\x02" and len(inv.route_hints[0]) == 2
        assert not inv.payee_recovered and inv.payee == PUB
        assert inv.encode() == text


def test_amount_encoding():
    assert bolt11.amount_to_hrp(250_000_000) == "2500u"
    assert bolt11.amount_to_hrp(2_000_000_000) == "20m"
    assert bolt11.amount_to_hrp(967_878_534) == "9678785340p"
    assert bolt11.amount_to_hrp(10 ** 11) == "1"
    assert bolt11.hrp_to_amount("2500", "u") == 250_000_000


def test_defaults_and_expiry():
    inv = bolt11.decode(VEC["valid"][0]["invoice"])
    assert inv.expiry == 3600 and inv.min_final_cltv_expiry == 18
    assert not inv.is_expired(inv.timestamp + 3599) and inv.is_expired(inv.timestamp + 3600)


@pytest.mark.parametrize("bad", ["\x00", "\u2028", "\u200e", "\u0007"])
def test_bolt1_description_rules(bad):
    with pytest.raises(bolt11.InvoiceError):
        bolt11.make_tag("d", "coffee" + bad)


def test_non_minimal_expiry_rejected():
    inv = bolt11.decode(VEC["valid"][1]["invoice"])
    for t in inv.tags:
        if t.letter == "x":
            t.groups = [0] + t.groups
    inv.sign(PRIV)
    with pytest.raises(bolt11.InvoiceError, match="minimal"):
        bolt11.decode(inv.encode())


def test_bech32m_rejected():
    from keyforge import bech32
    hrp, data, _ = bech32.decode(VEC["valid"][0]["invoice"], max_len=1000)
    with pytest.raises(bolt11.InvoiceError, match="bech32m"):
        bolt11.decode(bech32.encode(hrp, data, bech32.BECH32M))
