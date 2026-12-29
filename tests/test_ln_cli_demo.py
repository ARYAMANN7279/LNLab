"""CLI commands and the 3-hop demo."""

import io
import json
import os
import subprocess
import sys
from contextlib import redirect_stdout

from lnlab import demo

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "..", "cli.py")
ONION = json.load(open(os.path.join(HERE, "..", "vectors", "onion-test.json")))
B11 = json.load(open(os.path.join(HERE, "..", "vectors", "bolt11_vectors.json")))


def run_cli(*args) -> dict:
    out = subprocess.run([sys.executable, CLI, *args], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_cli_decode():
    d = run_cli("decode", B11["valid"][5]["invoice"])
    assert d["amount_msat"] == 2_000_000_000
    assert d["fallbacks"][0]["address"] == "1RustyRX2oai4EYYDpQGWvEL62BBGqN9T"
    assert len(d["route_hints"][0]) == 2


def test_cli_decode_invalid_exits_nonzero():
    r = subprocess.run([sys.executable, CLI, "decode", B11["invalid"][0]["invoice"]], capture_output=True, text=True)
    assert r.returncode == 1 and "unknown required feature" in r.stderr


def test_cli_encode_reproduces_spec_example():
    d = run_cli("encode", "--amount-msat", "250000000", "--timestamp", "1496314658",
                "--payment-hash", "0001020304050607080900010203040506070809000102030405060708090102",
                "--description", "1 cup coffee", "--expiry", "60", "--feature", "8", "--feature", "14")
    assert d["decoded"]["payee"] == "03e7156ae33b0a208d0744199163177e909e80176e55d97a2f221ede0f934dd9ad"
    assert d["decoded"]["expiry"] == 60


def test_cli_onion_build_and_peel():
    built = run_cli("onion", "build", "--from-vector")
    assert built["onion"] == ONION["onion"]
    onion = built["onion"]
    for i, key in enumerate(ONION["decode"]):
        r = run_cli("onion", "peel", "--privkey", key, "--assoc-data", "42" * 32, onion)
        assert r["final"] == (i == 4)
        onion = r.get("next_onion")


def test_cli_commitment():
    d = run_cli("commitment", "--name", "same amount")
    assert d["matches_spec_vector"] and d["base_fee"] == 313
    a = run_cli("commitment", "--anchors", "--name", "seven outputs")
    assert a["matches_spec_vector"]
    assert run_cli("commitment", "--list")["vectors"][0] == "simple commitment tx with no HTLCs"


def test_demo():
    buf = io.StringIO()
    with redirect_stdout(buf):
        r = demo.run()
    assert r.failing_hop == 1 and r.failure_name == "temporary_channel_failure"
    assert r.hold_times == [1, 3]
    assert r.preimage_ok
    assert "Alice unwraps: hop 1 (carol)" in buf.getvalue()


def test_cli_blind():
    d = run_cli("blind")
    assert d["matches_spec_vector"]
    assert [h["alias"] for h in d["hops"]] == ["Bob", "Carol", "Dave", "Eve"]
    assert d["hops"][1]["override_used"] and d["hops"][3]["path_id"] is not None
