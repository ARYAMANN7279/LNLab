#!/usr/bin/env python3
"""Rough timings on this machine (pure Python, one core). Run from the repo root:
    python3 tools/bench.py
"""

import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [ROOT, os.path.join(ROOT, "keyforge")]

from keyforge.secp256k1 import Point  # noqa: E402
from lnlab import bolt11, bolt3_testkit, failure, sphinx, tlv  # noqa: E402
from lnlab.chacha20 import chacha20_stream  # noqa: E402


def timeit(label, fn, n):
    fn()
    t = time.perf_counter()
    for _ in range(n):
        fn()
    dt = (time.perf_counter() - t) / n
    print(f"{label:44s} {dt * 1000:9.3f} ms   {1 / dt:10.1f} /s")
    return dt


def main() -> None:
    print(f"python {sys.version.split()[0]}")
    vec = json.load(open(os.path.join(ROOT, "vectors", "bolt11_vectors.json")))
    inv = vec["valid"][5]["invoice"]
    key = int(vec["priv_key"], 16)
    timeit("BOLT 11 decode + pubkey recovery", lambda: bolt11.decode(inv), 200)
    timeit("BOLT 11 parse only (no signature check)", lambda: bolt11.parse(inv), 2000)
    parsed = bolt11.decode(inv)
    timeit("BOLT 11 sign (RFC 6979) + encode",
           lambda: bolt11.Invoice(parsed.currency, parsed.amount_msat, parsed.timestamp, parsed.tags).sign(key).encode(), 100)

    timeit("ChaCha20 stream 1300 bytes", lambda: chacha20_stream(b"\x01" * 32, 1300), 500)
    o = json.load(open(os.path.join(ROOT, "vectors", "onion-test.json")))
    g = o["generate"]
    pubs = [Point.parse(bytes.fromhex(h["pubkey"])) for h in g["hops"]]
    payloads = []
    for h in g["hops"]:
        raw = bytes.fromhex(h["payload"])
        _, pos = tlv.decode_bigsize(raw)
        payloads.append(raw[pos:])
    assoc = bytes.fromhex(g["associated_data"])
    timeit("Sphinx build, 5 hops", lambda: sphinx.build_onion(int(g["session_key"], 16), pubs, payloads, assoc), 50)
    pkt = sphinx.OnionPacket.parse(bytes.fromhex(o["onion"]))
    timeit("Sphinx peel, one hop", lambda: sphinx.peel_onion(pkt, int(o["decode"][0], 16), assoc), 200)

    e = json.load(open(os.path.join(ROOT, "vectors", "onion-error-test.json")))
    secrets = [ss for _, ss in sphinx.shared_secrets(int(e["generate"]["session_key"], 16),
                                                     [Point.parse(bytes.fromhex(h["pubkey"])) for h in e["generate"]["hops"]])]
    pk = bytes.fromhex(e["errorpacket"])
    timeit("error onion decrypt + attribute (27 rounds)", lambda: failure.decrypt_error(secrets, pk), 200)

    v = bolt3_testkit.load_vectors()
    ch = bolt3_testkit.test_channel(v)
    c = v["commitments"][2]
    timeit("BOLT 3 commitment + 5 HTLC txs, all signed",
           lambda: bolt3_testkit.reproduce(ch, c["name"], c["to_local_msat"], c["to_remote_msat"], c["local_feerate_per_kw"]), 10)


if __name__ == "__main__":
    main()
