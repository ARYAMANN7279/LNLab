#!/usr/bin/env python3
"""lnlab command line (test keys only, never real funds).

  python3 cli.py decode <invoice>
  python3 cli.py encode --amount-msat 250000000 --description "1 cup coffee" --expiry 60
  python3 cli.py onion build --from-vector
  python3 cli.py onion build --session-key 41..41 --assoc-data 42..42 --hop <pubkey>:<payload hex> ...
  python3 cli.py onion peel --privkey 41..41 --assoc-data 42..42 <onion hex>
  python3 cli.py commitment [--name "seven outputs"] [--anchors] [--list]
  python3 cli.py blind
  python3 cli.py demo
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "keyforge"))  # vendored copy

from keyforge.hashes import sha256  # noqa: E402
from keyforge.secp256k1 import Point  # noqa: E402

from lnlab import blinding, bolt11, bolt3_testkit, demo, sphinx, tlv  # noqa: E402

# BOLT 11 examples are signed with this published test key.
SPEC_INVOICE_KEY = "e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734"
ONION_VECTOR = os.path.join(HERE, "vectors", "onion-test.json")
BLIND_VECTOR = os.path.join(HERE, "vectors", "route-blinding-test.json")


def cmd_decode(a) -> dict:
    return bolt11.decode(a.invoice).to_dict()


def cmd_encode(a) -> dict:
    fields = [("p", bytes.fromhex(a.payment_hash) if a.payment_hash else sha256(b"lnlab preimage")),
              ("s", bytes.fromhex(a.payment_secret))]
    if a.description_hash:
        fields.append(("h", sha256(a.description_hash.encode())))
    else:
        fields.append(("d", a.description))
    if a.expiry is not None:
        fields.append(("x", a.expiry))
    if a.min_final_cltv is not None:
        fields.append(("c", a.min_final_cltv))
    if a.metadata:
        fields.append(("m", bytes.fromhex(a.metadata)))
    for fb in a.fallback or []:
        version, prog = fb.split(":")
        fields.append(("f", (int(version), bytes.fromhex(prog))))
    for hint in a.route_hint or []:
        pk, scid, base, ppm, delta = hint.split(":")
        fields.append(("r", [bolt11.RouteHint(bytes.fromhex(pk), tlv.parse_scid(scid), int(base), int(ppm), int(delta))]))
    if a.feature:
        fields.append(("9", a.feature))
    seckey = int(a.privkey, 16)
    if a.include_payee:
        from keyforge.secp256k1 import g_mul
        fields.append(("n", g_mul(seckey).sec()))
    ts = a.timestamp if a.timestamp is not None else int(time.time())
    text = bolt11.build(a.currency, a.amount_msat, ts, fields, seckey)
    return {"invoice": text, "decoded": bolt11.decode(text).to_dict()}


def _strip_len(raw: bytes) -> bytes:
    n, pos = tlv.decode_bigsize(raw)
    if pos + n != len(raw):
        raise ValueError("payload length prefix does not match")
    return raw[pos:]


def cmd_onion_build(a) -> dict:
    if a.from_vector:
        with open(ONION_VECTOR) as f:
            g = json.load(f)["generate"]
        session, assoc = int(g["session_key"], 16), bytes.fromhex(g["associated_data"])
        pubs = [Point.parse(bytes.fromhex(h["pubkey"])) for h in g["hops"]]
        payloads = [_strip_len(bytes.fromhex(h["payload"])) for h in g["hops"]]
    else:
        if not a.session_key or not a.hop:
            raise SystemExit("give --from-vector, or --session-key and at least one --hop pubkey:payload")
        session, assoc = int(a.session_key, 16), bytes.fromhex(a.assoc_data or "")
        pubs, payloads = [], []
        for h in a.hop:
            pk, payload = h.split(":")
            pubs.append(Point.parse(bytes.fromhex(pk)))
            payloads.append(bytes.fromhex(payload))
    packet, secrets = sphinx.build_onion(session, pubs, payloads, assoc)
    return {"onion": packet.serialize().hex(), "shared_secrets": [s.hex() for s in secrets]}


def cmd_onion_peel(a) -> dict:
    packet = sphinx.OnionPacket.parse(bytes.fromhex(a.onion))
    r = sphinx.peel_onion(packet, int(a.privkey, 16), bytes.fromhex(a.assoc_data or ""))
    out = {"payload": r.payload.hex(), "final": r.is_final, "shared_secret": r.shared_secret.hex()}
    try:
        out["decoded"] = sphinx.HopPayload.decode(r.payload).describe()
    except ValueError as e:
        out["decoded"] = f"not a payment payload: {e}"
    if r.next_packet:
        out["next_onion"] = r.next_packet.serialize().hex()
    return out


def cmd_commitment(a) -> dict:
    v = bolt3_testkit.load_vectors()
    if a.anchors:
        cases = [(c["Name"], c["LocalBalance"], c["RemoteBalance"], c["FeePerKw"], c["UseTestHtlcs"],
                  c["DustLimitSatoshis"], c["ExpectedCommitmentTxHex"]) for c in v["anchors"]]
    else:
        cases = [(c["name"], c["to_local_msat"], c["to_remote_msat"], c["local_feerate_per_kw"], True,
                  None, c["commit_tx"]) for c in v["commitments"]]
    if a.list:
        return {"vectors": [c[0] for c in cases]}
    matches = [c for c in cases if a.name.lower() in c[0].lower()]
    if not matches:
        raise SystemExit(f"no vector named like {a.name!r}; use --list")
    name, local, remote, feerate, use_htlcs, dust, expected = matches[0]
    ch = bolt3_testkit.test_channel(v, anchors=a.anchors, dust_limit=dust)
    r = bolt3_testkit.reproduce(ch, name, local, remote, feerate, use_htlcs)
    c = r.commitment
    return {
        "vector": name,
        "anchors": a.anchors,
        "feerate_per_kw": feerate,
        "base_fee": c.base_fee,
        "actual_fee": c.actual_fee,
        "trimmed_htlcs": [h.label for h in c.trimmed],
        "outputs": [{"kind": o.kind, "value": o.value, "htlc": o.htlc.label if o.htlc else None,
                     "cltv": o.htlc.cltv_expiry if o.htlc else None} for o in c.outputs],
        "locktime": hex(c.tx.locktime),
        "sequence": hex(c.tx.inputs[0].sequence),
        "txid": c.tx.txid().hex(),
        "commit_tx": r.commit_tx_hex,
        "matches_spec_vector": r.commit_tx_hex == expected,
        "htlc_txs": [{"kind": h["kind"], "htlc": h["htlc"], "tx": h["tx"]} for h in r.htlc_txs],
    }


def cmd_blind(a) -> dict:
    """Build the BOLT 4 blinded path (Bob -> Carol joined to Dave -> Eve) and unblind it."""
    v = json.load(open(BLIND_VECTOR))
    gh = v["generate"]["hops"]
    hops = []
    for part in (gh[0:2], gh[2:4]):
        nodes = [(Point.parse(bytes.fromhex(h["node_id"])), bytes.fromhex(h["encoded_tlvs"])) for h in part]
        path, _ = blinding.create_blinded_path(int(part[0]["session_key"], 16), nodes)
        hops += path.hops
    steps, path_key = [], Point.parse(bytes.fromhex(v["route"]["first_path_key"]))
    for u, hop in zip(v["unblind"]["hops"], hops):
        x = blinding.unblind(int(u["node_privkey"], 16), path_key, hop.encrypted_data)
        d = x.decoded
        steps.append({"alias": u["alias"], "blinded_node_id": hop.blinded_node_id.hex(),
                      "short_channel_id": tlv.format_scid(d.short_channel_id) if d.short_channel_id is not None else None,
                      "payment_relay": d.payment_relay, "payment_constraints": d.payment_constraints,
                      "path_id": d.path_id.hex() if d.path_id else None,
                      "override_used": d.next_path_key_override is not None,
                      "next_path_key": x.next_path_key.sec().hex()})
        path_key = x.next_path_key
    route = v["route"]["hops"]
    return {"matches_spec_vector": all(h.blinded_node_id.hex() == r["blinded_node_id"] and
                                       h.encrypted_data.hex() == r["encrypted_data"] for h, r in zip(hops, route)),
            "hops": steps}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="lnlab", description="Lightning BOLT 3/4/11 toolkit (test keys only)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("decode", help="decode and validate a BOLT 11 invoice")
    p.add_argument("invoice")
    p.set_defaults(fn=cmd_decode)

    p = sub.add_parser("encode", help="build and sign a BOLT 11 invoice")
    p.add_argument("--currency", default="bc", choices=sorted(bolt11.CURRENCIES))
    p.add_argument("--amount-msat", type=int)
    p.add_argument("--timestamp", type=int)
    p.add_argument("--payment-hash")
    p.add_argument("--payment-secret", default="11" * 32)
    p.add_argument("--description", default="lnlab invoice")
    p.add_argument("--description-hash", metavar="TEXT", help="commit to sha256(TEXT) with an h field")
    p.add_argument("--expiry", type=int)
    p.add_argument("--min-final-cltv", type=int)
    p.add_argument("--metadata")
    p.add_argument("--fallback", action="append", metavar="VERSION:PROGRAM_HEX")
    p.add_argument("--route-hint", action="append", metavar="PUBKEY:SCID:BASE:PPM:DELTA")
    p.add_argument("--feature", type=int, action="append")
    p.add_argument("--include-payee", action="store_true", help="add an n field")
    p.add_argument("--privkey", default=SPEC_INVOICE_KEY, help="signing key (default: BOLT 11 test key)")
    p.set_defaults(fn=cmd_encode)

    onion = sub.add_parser("onion", help="build or peel a Sphinx onion").add_subparsers(dest="onion_cmd", required=True)
    p = onion.add_parser("build")
    p.add_argument("--from-vector", action="store_true", help="use bolt04/onion-test.json inputs")
    p.add_argument("--session-key")
    p.add_argument("--assoc-data")
    p.add_argument("--hop", action="append", metavar="PUBKEY:PAYLOAD_HEX")
    p.set_defaults(fn=cmd_onion_build)
    p = onion.add_parser("peel")
    p.add_argument("--privkey", required=True)
    p.add_argument("--assoc-data")
    p.add_argument("onion")
    p.set_defaults(fn=cmd_onion_peel)

    p = sub.add_parser("commitment", help="rebuild a BOLT 3 commitment test vector")
    p.add_argument("--name", default="seven outputs")
    p.add_argument("--anchors", action="store_true")
    p.add_argument("--list", action="store_true")
    p.set_defaults(fn=cmd_commitment)

    p = sub.add_parser("blind", help="build and unblind the BOLT 4 blinded route vector")
    p.set_defaults(fn=cmd_blind)

    p = sub.add_parser("demo", help="3-hop payment with a failure and a retry")
    p.set_defaults(fn=lambda a: (demo.run(), None)[1])

    a = ap.parse_args(argv)
    try:
        result = a.fn(a)
    except (ValueError, KeyError) as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        return 1
    if result is not None:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
