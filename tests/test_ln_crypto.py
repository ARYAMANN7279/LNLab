"""ChaCha20 (RFC 8439) and ECDSA public key recovery."""

import json
import os

import pytest

from keyforge.hashes import sha256
from keyforge.secp256k1 import N, g_mul
from lnlab import recovery
from lnlab.chacha20 import chacha20_block, chacha20_encrypt, chacha20_stream

KEY = bytes(range(32))


def test_rfc8439_2_3_2_block():
    out = chacha20_block(KEY, 1, bytes.fromhex("000000090000004a00000000"))
    assert out.hex() == ("10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e"
                         "d2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")


SUNSCREEN = (b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
             b"the future, sunscreen would be it.")
SUNSCREEN_CT = ("6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b357"
                "1639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736"
                "5af90bbf74a35be6b40b8eedf2785e42874d")


def test_rfc8439_2_4_2_encrypt_and_decrypt():
    nonce = bytes.fromhex("000000000000004a00000000")
    ct = chacha20_encrypt(KEY, 1, nonce, SUNSCREEN)
    assert ct.hex() == SUNSCREEN_CT
    assert chacha20_encrypt(KEY, 1, nonce, ct) == SUNSCREEN


@pytest.mark.parametrize("counter,expected", [
    (0, "76b8e0ada0f13d90405d6ae55386bd28bdd219b8a08ded1aa836efcc8b770dc7"
        "da41597c5157488d7724e03fb8d84a376a43b8f41518a11cc387b669b2ee6586"),
    (1, "9f07e7be5551387a98ba977c732d080dcb0f29a048e3656912c6533e32ee7aed"
        "29b721769ce64e43d57133b074d839d531ed1f28510afb45ace10a1f4b794d6f"),
])
def test_rfc8439_appendix_a1(counter, expected):
    assert chacha20_block(bytes(32), counter, bytes(12)).hex() == expected


def test_bolt04_streams():
    """The BOLT 4 error trace prints the ammag stream for every hop."""
    trace = json.load(open(os.path.join(os.path.dirname(__file__), "..", "vectors", "bolt04_error_trace.json")))
    for hop in trace["forward"]:
        n = len(hop["stream"]) // 2
        assert chacha20_stream(bytes.fromhex(hop["ammag_key"]), n).hex() == hop["stream"]


def test_stream_prefix_property():
    k = sha256(b"k")
    assert chacha20_stream(k, 2600)[:1300] == chacha20_stream(k, 1300)


@pytest.mark.parametrize("i", range(20))
def test_recover_matches_signer(i):
    seckey = int.from_bytes(sha256(b"key%d" % i), "big") % N
    msg = sha256(b"msg%d" % i)
    r, s, recid = recovery.sign_recoverable(seckey, msg)
    assert recovery.recover_pubkey(msg, r, s, recid) == g_mul(seckey)
    # Negating s and flipping the parity bit recovers the same key.
    assert recovery.recover_pubkey(msg, r, N - s, recid ^ 1) == g_mul(seckey)


def test_recover_rejects_garbage():
    with pytest.raises(recovery.RecoveryError):
        recovery.recover_pubkey(bytes(32), 0, 1, 0)
    with pytest.raises(recovery.RecoveryError):
        recovery.recover_pubkey(bytes(32), 1, 1, 4)
    # r = 5 is not an x coordinate on secp256k1 (5^3 + 7 = 132 is a non-residue).
    with pytest.raises(recovery.RecoveryError):
        recovery.recover_pubkey(bytes(32), 5, 1, 0)
