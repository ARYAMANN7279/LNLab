#!/usr/bin/env python3
"""Extract the BOLT test vectors from the spec markdown into JSON files.

The BOLT markdown files in ../vectors/ are copies of lightning/bolts at the
commit below (checked byte for byte against that commit). This script reads
them and writes:

  vectors/bolt01_vectors.json        BigSize, TLV, init extension, signed ints (BOLT 1 appendix A to D)
  vectors/bolt11_vectors.json        every valid and invalid invoice (BOLT 11 examples)
  vectors/bolt03_vectors.json        BOLT 3 appendices B, C, D, E, F
  vectors/bolt04_error_trace.json    the error trace in BOLT 4 "Returning Errors"

Run it from anywhere: python3 tools/extract_vectors.py
"""

import json
import os
import re

BOLTS_COMMIT = "191462825ae341f0a27098765c075f01ca9bc6c2"
SOURCE = f"https://github.com/lightning/bolts/tree/{BOLTS_COMMIT}"

HERE = os.path.dirname(os.path.abspath(__file__))
VEC = os.path.join(os.path.dirname(HERE), "vectors")


def read(name: str) -> str:
    with open(os.path.join(VEC, name), encoding="utf-8") as f:
        return f.read()


def write(name: str, obj) -> None:
    obj = {"source": SOURCE, "commit": BOLTS_COMMIT, **obj}
    with open(os.path.join(VEC, name), "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print("wrote", name)


def section(text: str, start: str, end: str) -> str:
    i = text.index(start)
    j = text.index(end, i + len(start)) if end else len(text)
    return text[i:j]


# ---------------------------------------------------------------- BOLT 1

def hexstream(s: str) -> str:
    s = s.strip()
    assert s.startswith("0x"), s
    return s[2:].replace(" ", "")


def extract_bolt01() -> None:
    t = read("01-messaging.md")
    bs = section(t, "## Appendix A: BigSize Test Vectors", "## Appendix B")
    blocks = re.findall(r"```json\n(.*?)```", bs, re.S)
    decode_tests = json.loads(blocks[0])
    encode_tests = json.loads(blocks[1])

    tlv = section(t, "## Appendix B: Type-Length-Value Test Vectors", "## Appendix C")

    def streams(chunk: str, kind: str):
        out = []
        for m in re.finditer(rf"1\. {kind} stream: (0x[0-9a-f ]*)\n2\. (?:Reason|Explanation|Values): (.*)", chunk):
            out.append({"stream": hexstream(m.group(1)), "note": m.group(2).strip()})
        return out

    fail = section(tlv, "### TLV Decoding Failures", "### TLV Decoding Successes")
    any_ns = section(fail, "should trigger a decoding failure:", "The following TLV streams in either")
    either = section(fail, "The following TLV streams in either", "The following TLV streams in namespace `n1`")
    n1_only = section(fail, "The following TLV streams in namespace `n1`", "")
    ok = section(tlv, "### TLV Decoding Successes", "### TLV Stream Decoding Failure")
    ok_ignored = section(ok, "should correctly decode,\nand be ignored", "The following TLV streams in `n1`")
    ok_n1 = section(ok, "The following TLV streams in `n1`", "")
    sf = section(tlv, "### TLV Stream Decoding Failure", "")
    sf_n1 = section(sf, "namespace `n1` should", "The following TLV stream in namespace `n2`")
    sf_n2 = section(sf, "The following TLV stream in namespace `n2`", "")

    ext = section(t, "## Appendix C: Message Extension", "## Appendix D")
    ext_ok = section(ext, "messages are valid:", "messages are invalid:")
    ext_bad = section(ext, "messages are invalid:", "Note that")
    signed = section(t, "## Appendix D: Signed Integers Test Vectors", "")

    write("bolt01_vectors.json", {
        "bigsize_decode": decode_tests,
        "bigsize_encode": encode_tests,
        "tlv_fail_any_namespace": streams(any_ns, "Invalid"),
        "tlv_fail_either_namespace": streams(either, "Invalid"),
        "tlv_fail_n1": streams(n1_only, "Invalid"),
        "tlv_ok_ignored": streams(ok_ignored, "Valid"),
        "tlv_ok_n1": streams(ok_n1, "Valid"),
        "tlv_stream_fail_n1": streams(sf_n1, "Invalid"),
        "tlv_stream_fail_n2": streams(sf_n2, "Invalid"),
        "init_extension_valid": re.findall(r"- `0x([0-9a-f]+)`", ext_ok),
        "init_extension_invalid": re.findall(r"- `0x([0-9a-f]+)`", ext_bad),
        "signed_integers": json.loads(re.findall(r"```json\n(.*?)```", signed, re.S)[0]),
    })


# ---------------------------------------------------------------- BOLT 11

def extract_bolt11() -> None:
    t = read("11-payment-encoding.md")
    examples = section(t, "\n# Examples\n", "\n# Examples of Invalid Invoices")
    invalid = section(t, "\n# Examples of Invalid Invoices", "\n# Authors")

    def blocks(chunk: str):
        # Each example starts with a quoted heading and a quoted invoice line.
        parts = re.split(r"\n> #+ ", chunk)[1:]
        for p in parts:
            title, rest = p.split("\n", 1)
            m = re.match(r"> (\S+)", rest)
            yield title.strip(), m.group(1), rest

    valid = []
    for title, inv, body in blocks(examples):
        item = {"title": title, "invoice": inv}
        m = re.search(r"\* `(\d+[munp]?)`: amount", body)
        item["amount_hrp"] = m.group(1) if m else None
        m = re.search(r"timestamp \((\d+)\)", body)
        item["timestamp"] = int(m.group(1)) if m else None
        m = re.search(r"`(\d)` \(int\) recovery flag", body)
        item["recovery_flag"] = int(m.group(1)) if m else None
        m = re.search(r"`([0-9a-f]{128})` hex of signature data", body)
        item["signature_hex"] = m.group(1) if m else None
        m = re.search(r"`([0-9a-f]+)` hex of data for signing", body)
        item["signing_data_hex"] = m.group(1) if m else None
        m = re.search(r"`([0-9a-f]{64})` hex of SHA256 of the preimage", body)
        item["signing_hash_hex"] = m.group(1) if m else None
        m = re.search(r"payment hash ([0-9a-f]{64})", body)
        item["payment_hash"] = m.group(1) if m else None
        m = re.search(r"\* `x`: expiry time\n.*\n  \* `\w+`: (\d+) seconds", body)
        item["expiry"] = int(m.group(1)) if m else None
        m = re.search(r"min_final_cltv_expiry_delta = (\d+)", body)
        item["min_final_cltv_expiry"] = int(m.group(1)) if m else None
        m = re.search(r"short description\n.*\n  \* `\w+`: '(.*)'", body)
        item["description"] = m.group(1) if m else None
        valid.append(item)

    bad = [{"title": title, "invoice": inv} for title, inv, _ in blocks(invalid)]
    write("bolt11_vectors.json", {
        "priv_key": "e126f68f7eafcc8b74f54d269fe206be715000f94dac067d1c04a8ca3b2db734",
        "valid": valid,
        "invalid": bad,
    })


# ---------------------------------------------------------------- BOLT 3

KV = re.compile(r"^\s*(#\s*)?(INTERNAL: )?([A-Za-z_0-9 ()#]+?)\s*[:=]\s*(.*?)\s*$")


def kv_lines(chunk: str):
    for line in chunk.splitlines():
        m = KV.match(line)
        if m:
            yield m.group(3).strip(), m.group(4).strip(), bool(m.group(1)), line


def extract_bolt03() -> dict:
    t = read("03-transactions.md")

    # Appendix B: funding transaction
    b = section(t, "# Appendix B: Funding Transaction Test Vectors", "# Appendix C")
    funding = {}
    for k, v, _, _ in kv_lines(b):
        funding[k] = v

    # Appendix C: common parameters
    c = section(t, "# Appendix C: Commitment and HTLC Transaction Test Vectors", "# Appendix D")
    head, body = c.split("And, here are the test vectors themselves:", 1)
    params = {}
    htlcs = {}
    for k, v, _, _ in kv_lines(head):
        m = re.match(r"htlc (\d+) (direction|amount_msat|expiry|payment_preimage)", k)
        if m:
            htlcs.setdefault(int(m.group(1)), {})[m.group(2)] = v
            continue
        if re.fullmatch(r"[0-9a-fx]+0?1?|\d+", v) or k.endswith("basepoint") or "key" in k or "secret" in k:
            params[k] = v
    params.pop("# obscured commitment number", None)
    m = re.search(r"obscured commitment number = (0x[0-9a-f]+) \^ (\d+)", head)
    params["obscuring_factor"] = m.group(1)

    commits = []
    for chunk in re.split(r"\n    name: ", body)[1:]:
        lines = chunk.splitlines()
        v = {"name": lines[0].strip(), "htlc_outputs": [], "htlc_txs": []}
        pending = None
        for line in lines[1:]:
            s = line.strip()
            if not s:
                continue
            m = re.match(r"(to_local_msat|to_remote_msat|local_feerate_per_kw|num_htlcs): (\d+)", s)
            if m:
                v[m.group(1)] = int(m.group(2))
                continue
            m = re.match(r"# (base|actual) commitment transaction fee = (\d+)", s)
            if m:
                v[m.group(1) + "_fee"] = int(m.group(2))
                continue
            m = re.match(r"# HTLC #(\d+) (offered|received) amount (\d+) wscript ([0-9a-f]+)", s)
            if m:
                v["htlc_outputs"].append({"htlc": int(m.group(1)), "direction": m.group(2),
                                          "amount": int(m.group(3)), "wscript": m.group(4)})
                continue
            m = re.match(r"# to_local amount (\d+) wscript ([0-9a-f]+)", s)
            if m:
                v["to_local"] = {"amount": int(m.group(1)), "wscript": m.group(2)}
                continue
            m = re.match(r"# to_remote amount (\d+) P2WPKH\(([0-9a-f]+)\)", s)
            if m:
                v["to_remote"] = {"amount": int(m.group(1)), "pubkey": m.group(2)}
                continue
            m = re.match(r"(#\s*)?(remote|local)_signature = ([0-9a-f]+)", s)
            if m:
                v[m.group(2) + "_signature"] = m.group(3)
                continue
            m = re.match(r"output commit_tx: ([0-9a-f]+)", s)
            if m:
                v["commit_tx"] = m.group(1)
                continue
            m = re.match(r"# signature for output #(\d+) \((htlc-success|htlc-timeout) for htlc #(\d+)\)", s)
            if m:
                pending = {"output": int(m.group(1)), "kind": m.group(2), "htlc": int(m.group(3))}
                continue
            m = re.match(r"(#\s*)?(remote|local)_htlc_signature = ([0-9a-f]+)", s)
            if m:
                pending[m.group(2) + "_signature"] = m.group(3)
                continue
            m = re.match(r"(htlc_success_tx|htlc_timeout_tx) \(htlc #(\d+)\): ([0-9a-f]+)", s)
            if m:
                assert pending and pending["htlc"] == int(m.group(2))
                pending["tx"] = m.group(3)
                v["htlc_txs"].append(pending)
                pending = None
                continue
        commits.append(v)

    # Appendix D: per-commitment secrets
    d = section(t, "# Appendix D: Per-commitment Secret Generation Test Vectors", "# Appendix E")
    gen_part, store_part = d.split("## Storage Tests", 1)
    generation = []
    for chunk in re.split(r"\n\s*name: ", gen_part)[1:]:
        g = {"name": chunk.splitlines()[0].strip()}
        for k, val, _, _ in kv_lines(chunk):
            if k in ("seed", "I", "output"):
                g[k] = val
        generation.append(g)
    storage = []
    for chunk in re.split(r"\n\s*name: ", store_part)[1:]:
        st = {"name": chunk.splitlines()[0].strip(), "steps": []}
        cur = {}
        for k, val, _, _ in kv_lines(chunk):
            if k == "I":
                cur = {"I": int(val)}
            elif k == "secret":
                cur["secret"] = val[2:]
            elif k == "output":
                cur["ok"] = val == "OK"
                st["steps"].append(cur)
        storage.append(st)

    # Appendix E: key derivation
    e = section(t, "# Appendix E: Key Derivation Test Vectors", "# Appendix F")
    keyder = {}
    for k, val, commented, _ in kv_lines(e):
        if not commented and k in ("base_secret", "per_commitment_secret", "base_point",
                                   "per_commitment_point", "localpubkey", "localprivkey",
                                   "revocationpubkey", "revocationprivkey"):
            keyder[k] = val[2:] if val.startswith("0x") else val

    # Appendix F: anchors (a JSON array inside a ```yaml fence)
    f = section(t, "# Appendix F:", "# Appendix G")
    m = re.search(r"```yaml\n(.*?)```", f, re.S)
    anchors = json.loads(m.group(1))

    # Appendix G: dual funded transaction
    g = section(t, "# Appendix G: Dual Funded Transaction Test Vectors", "# Appendix H")
    grab = lambda pat: re.search(pat, g, re.S).group(1)
    dual = {
        "parent_tx": grab(r"Parent transaction \(spends coinbase of block 1\):\n([0-9a-f]+)"),
        "locktime": int(grab(r"Locktime: (\d+)")),
        "feerate_per_kw": int(grab(r"Feerate: (\d+)")),
        "funding_satoshis_each": 200000000,
        "opener_input": {"vout": 0, "serial_id": 20, "sequence": 4294967293,
                         "preimage": grab(r"preimage: 20 ([0-9a-f]+)"),
                         "witness_script": grab(r"witness_script: 27 ([0-9a-f]+)")},
        "accepter_input": {"vout": 2, "serial_id": 11, "sequence": 4294967293,
                           "pubkey": grab(r"pubkey: (034695f5[0-9a-f]+)"),
                           "privkey_wif": grab(r"privkey: (cUM8\w+)")},
        "opener_change": {"serial_id": 30, "script": grab(r"# opener's change address.*?scriptPubKey: ([0-9a-f]+)"),
                          "sats": 49999845},
        "accepter_change": {"serial_id": 33, "script": grab(r"# accepter's change address.*?scriptPubKey: ([0-9a-f]+)"),
                            "sats": 49999900},
        "funding_output": {"serial_id": 44, "sats": 400000000,
                           "pubkey1": grab(r"pubkey1: ([0-9a-f]+)"), "pubkey2": grab(r"pubkey2: ([0-9a-f]+)"),
                           "script": grab(r"\nscript: ([0-9a-f]+)")},
        "initiator_weight": int(grab(r"initiator_weight = (\d+)\n")),
        "initiator_fees": int(grab(r"initiator_fees = (\d+) sats")),
        "contributor_weight": int(grab(r"contributor_weight = (\d+)\n")),
        "contributor_fees": int(grab(r"contributor_fees = (\d+) sats")),
        "unsigned_tx": grab(r"### Unsigned Funding Transaction:\n\n```\n([0-9a-f]+)"),
        "txid": grab(r'txid: "([0-9a-f]+)"'),
        "opener_witness": grab(r"Opener's `tx_signatures`.*?witness_data: \"([0-9a-f]+)\""),
        "accepter_witness": grab(r"Accepter's `tx_signatures`.*?witness_data: \"([0-9a-f]+)\""),
        "signed_tx": grab(r"#### Signed Funding Transaction:.*?```\n([0-9a-f]+)"),
    }

    out = {
        "dual_funding": dual,
        "funding": funding,
        "params": params,
        "htlcs": [dict(index=i, **htlcs[i]) for i in sorted(htlcs)],
        "commitments": commits,
        "shachain_generation": generation,
        "shachain_storage": storage,
        "key_derivation": keyder,
        "anchors": anchors,
    }
    write("bolt03_vectors.json", out)
    return out


# ---------------------------------------------------------------- BOLT 4

def extract_bolt04() -> None:
    t = read("04-onion-routing.md")
    s = section(t, "## Returning Errors\n\nThe test vectors use", "## Returning success")
    pubkeys = re.findall(r"pubkey\[\d\] = 0x([0-9a-f]{66})", s)
    holds = [int(x) for x in re.findall(r"htlc_hold_time\[\d\] = (\d+)", s)]
    trace = s.split("The following is an in-depth trace")[1]
    get = lambda key: re.search(rf"\t{key} = ([0-9a-f]+)", trace).group(1)
    created = {
        "encoded_failure_message": get("encoded_failure_message"),
        "shared_secret": get("shared_secret"),
        "payload": get("payload"),
        "um_key": get("um_key"),
        "raw_error_packet": get("raw_error_packet"),
    }
    hops = []
    for chunk in trace.split("# forwarding error packet")[1:]:
        h = {}
        h["shared_secret"] = re.search(r"shared_secret = ([0-9a-f]+)", chunk).group(1)
        h["ammag_key"] = re.search(r"ammag_key = ([0-9a-f]+)", chunk).group(1)
        h["stream"] = re.search(r"stream = ([0-9a-f]+)", chunk).group(1)
        m = re.search(r"error packet for node (\d): ([0-9a-f]+)", chunk)
        h["node"] = int(m.group(1))
        h["error_packet"] = m.group(2)
        h["attribution_data"] = re.search(r"attribution data for node \d: ([0-9a-f]+)", chunk).group(1)
        hops.append(h)
    write("bolt04_error_trace.json", {
        "session_key": "41" * 32,
        "pubkeys": pubkeys,
        "htlc_hold_times": holds,
        "failure_source": 4,
        "failure": {"code": "incorrect_or_unknown_payment_details", "htlc_msat": 100,
                    "height": 800000, "tlv_type": 34001, "tlv_value": "80" * 300},
        "create": created,
        "forward": hops,
    })


if __name__ == "__main__":
    extract_bolt01()
    extract_bolt11()
    extract_bolt03()
    extract_bolt04()
