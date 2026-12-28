"""Set up the BOLT 3 appendix C / F test channel and reproduce its vectors.

Used by the tests and by `cli.py commitment`. All keys are the spec's
published test keys.
"""

import json
import os
from dataclasses import dataclass
from typing import Dict, List, Optional

from keyforge.hashes import sha256
from keyforge.secp256k1 import Point, g_mul

from . import commitment as C
from . import keys as K
from .tx import SIGHASH_ALL

VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors", "bolt03_vectors.json")


def load_vectors() -> dict:
    with open(VECTORS, encoding="utf-8") as f:
        return json.load(f)


def _secret(hex66: str) -> int:
    """Spec private keys carry a trailing 01 (compressed key marker)."""
    return int(hex66[:64], 16)


@dataclass
class TestChannel:
    params: C.ChannelParams
    keys: C.CommitmentKeys
    obscured: int
    htlcs: Dict[int, C.HTLC]
    preimages: Dict[int, bytes]
    local_funding_secret: int
    remote_funding_secret: int
    local_htlc_secret: int
    remote_htlc_secret: int


def test_channel(v: Optional[dict] = None, anchors: bool = False, dust_limit: Optional[int] = None) -> TestChannel:
    v = v or load_vectors()
    p = v["params"]
    pcp = Point.parse(bytes.fromhex(p["local_per_commitment_point"]))
    local_payment_secret = _secret(p["local_payment_basepoint_secret"])
    remote_payment_secret = _secret(p["remote_payment_basepoint_secret"])
    local_payment_bp = bytes.fromhex(p["local_payment_basepoint"])
    remote_payment_bp = bytes.fromhex(p["remote_payment_basepoint"])
    keys = C.keys_from_basepoints(
        bytes.fromhex(p["local_funding_pubkey"]), bytes.fromhex(p["remote_funding_pubkey"]), pcp,
        Point.parse(bytes.fromhex(p["remote_revocation_basepoint"])),
        Point.parse(bytes.fromhex(p["local_delayed_payment_basepoint"])),
        Point.parse(bytes.fromhex(p["local_htlc_basepoint"])),
        Point.parse(bytes.fromhex(p["remote_htlc_basepoint"])),
        Point.parse(remote_payment_bp))
    params = C.ChannelParams(bytes.fromhex(p["funding_tx_id"]), int(p["funding_output_index"]),
                             int(p["funding_amount_satoshi"]), int(p["local_delay"]),
                             dust_limit if dust_limit is not None else int(p["local_dust_limit_satoshi"]),
                             local_is_funder=True, anchors=anchors)
    factor = C.obscuring_factor(local_payment_bp, remote_payment_bp)
    obscured = C.obscured_commitment_number(factor, int(p["commitment_number"]))
    htlcs, pre = {}, {}
    for h in v["htlcs"]:
        preimage = bytes.fromhex(h["payment_preimage"])
        offered = h["direction"] == "local->remote"
        htlcs[h["index"]] = C.HTLC(offered, int(h["amount_msat"]), int(h["expiry"]), sha256(preimage), f"#{h['index']}")
        pre[h["index"]] = preimage
    # The HTLC basepoints equal the payment basepoints in the vectors, so the
    # HTLC secrets derive from the payment basepoint secrets.
    return TestChannel(params, keys, obscured, htlcs, pre,
                       _secret(p["local_funding_privkey"]), _secret(p["remote_funding_privkey"]),
                       K.derive_privkey(local_payment_secret, pcp), K.derive_privkey(remote_payment_secret, pcp))


def htlcs_for(name: str, ch: TestChannel, use_htlcs: bool = True) -> List[C.HTLC]:
    if not use_htlcs or "no HTLCs" in name:
        return []
    if "same amount and preimage" in name:
        return [ch.htlcs[i] for i in (1, 5, 6)]
    return [ch.htlcs[i] for i in range(5)]


@dataclass
class Reproduced:
    commitment: C.Commitment
    commit_tx_hex: str
    remote_sig: bytes
    local_sig: bytes
    htlc_txs: List[dict]


def reproduce(ch: TestChannel, name: str, to_local_msat: int, to_remote_msat: int, feerate: int,
              use_htlcs: bool = True) -> Reproduced:
    htlcs = htlcs_for(name, ch, use_htlcs)
    c = C.build_commitment(ch.params, ch.keys, ch.obscured, to_local_msat, to_remote_msat, htlcs, feerate)
    local_sig = C.sign_commitment(c, ch.local_funding_secret)
    remote_sig = C.sign_commitment(c, ch.remote_funding_secret)
    C.add_commitment_witness(c, ch.keys, local_sig, remote_sig)
    commit_hex = c.tx.serialize().hex()
    out = []
    anchors = ch.params.anchors
    for idx, o in enumerate(c.outputs):
        if o.kind != "htlc":
            continue
        ht = C.build_htlc_tx(c, idx, ch.keys, ch.params, feerate)
        rsig = C.sign_htlc_tx(ht, ch.remote_htlc_secret, C.htlc_remote_sighash_type(ch.params.fee_free_htlcs))
        lsig = C.sign_htlc_tx(ht, ch.local_htlc_secret, SIGHASH_ALL)
        number = int(o.htlc.label[1:])
        C.add_htlc_witness(ht, rsig, lsig, None if o.htlc.offered else ch.preimages[number])
        out.append({"output": idx, "htlc": number, "kind": "htlc-timeout" if o.htlc.offered else "htlc-success",
                    "remote_sig": rsig, "local_sig": lsig, "tx": ht.tx.serialize().hex()})
    return Reproduced(c, commit_hex, remote_sig, local_sig, out)


# ---------------------------------------------------------------- appendix H

ZERO_FEE_VECTORS = os.path.join(os.path.dirname(VECTORS), "zero-fee-commitments-test.json")


def load_zero_fee() -> dict:
    with open(ZERO_FEE_VECTORS, encoding="utf-8") as f:
        return json.load(f)


def zero_fee_channel(d: dict, dust_limit: int) -> TestChannel:
    """Channel from bolt03/zero-fee-commitments-test.json (all secrets given)."""
    sec = lambda k: int(d[k], 16)
    pcp = Point.parse(bytes.fromhex(d["per_commitment_point"]))
    local_payment_bp = g_mul(sec("local_payment_basepoint_secret")).sec()
    remote_payment_bp = g_mul(sec("remote_payment_basepoint_secret"))
    keys = C.keys_from_basepoints(
        g_mul(sec("local_funding_priv")).sec(), g_mul(sec("remote_funding_priv")).sec(), pcp,
        Point.parse(bytes.fromhex(d["revocation_basepoint"])),
        g_mul(sec("local_delayed_payment_basepoint_secret")),
        g_mul(sec("local_htlc_basepoint_secret")),
        g_mul(sec("remote_htlc_basepoint_secret")),
        remote_payment_bp)
    params = C.ChannelParams(bytes.fromhex(d["funding_txid"]), d["funding_index"], d["funding_amount_satoshis"],
                             d["to_self_delay"], dust_limit, local_is_funder=True, zero_fee=True)
    factor = C.obscuring_factor(local_payment_bp, remote_payment_bp.sec())
    obscured = C.obscured_commitment_number(factor, d["commitment_number"])
    return TestChannel(params, keys, obscured, {}, {},
                       sec("local_funding_priv"), sec("remote_funding_priv"),
                       K.derive_privkey(sec("local_htlc_basepoint_secret"), pcp),
                       K.derive_privkey(sec("remote_htlc_basepoint_secret"), pcp))


def reproduce_zero_fee(d: dict, test: dict) -> Reproduced:
    ch = zero_fee_channel(d, test["dust_limit_satoshis"])
    preimages = {h: bytes.fromhex(p) for h, p in d["payment_hash_to_preimage"].items()}
    htlcs = []
    for direction, offered in (("incoming_htlcs", False), ("outgoing_htlcs", True)):
        for h in test.get(direction, []):
            htlcs.append(C.HTLC(offered, h["amount_msat"], h["cltv_expiry"], bytes.fromhex(h["payment_hash"]),
                                f"{'out' if offered else 'in'}{h['id']}"))
    c = C.build_commitment(ch.params, ch.keys, ch.obscured, test["to_local_msat"], test["to_remote_msat"], htlcs, 0)
    local_sig = C.sign_commitment(c, ch.local_funding_secret)
    remote_sig = C.sign_commitment(c, ch.remote_funding_secret)
    C.add_commitment_witness(c, ch.keys, local_sig, remote_sig)
    out = []
    for idx, o in enumerate(c.outputs):
        if o.kind != "htlc":
            continue
        ht = C.build_htlc_tx(c, idx, ch.keys, ch.params, 0)
        rsig = C.sign_htlc_tx(ht, ch.remote_htlc_secret, C.htlc_remote_sighash_type(True))
        lsig = C.sign_htlc_tx(ht, ch.local_htlc_secret, SIGHASH_ALL)
        C.add_htlc_witness(ht, rsig, lsig, None if o.htlc.offered else preimages[o.htlc.payment_hash.hex()])
        out.append({"output": idx, "kind": "htlc-timeout" if o.htlc.offered else "htlc-success",
                    "remote_sig": rsig, "local_sig": lsig, "tx": ht.tx.serialize().hex()})
    return Reproduced(c, c.tx.serialize().hex(), remote_sig, local_sig, out)
