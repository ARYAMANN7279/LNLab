"""BOLT 3: appendices B (funding), C (commitments), D (shachain),
E (key derivation), F (anchors), G (dual funding), H (zero-fee commitments)."""

import pytest

from keyforge.address import decode_wif
from keyforge.hashes import sha256
from keyforge.secp256k1 import Point, g_mul
from lnlab import bolt3_testkit as T
from lnlab import commitment as C
from lnlab import dualfund as D
from lnlab import funding, keys as K, script as S
from lnlab import tx as X

V = T.load_vectors()
ZF = T.load_zero_fee()
CH = T.test_channel(V)


# ---------------------------------------------------------------- appendix E

def test_key_derivation():
    e = V["key_derivation"]
    base = int(e["base_secret"], 16)
    pcs = int(e["per_commitment_secret"], 16)
    bp = Point.parse(bytes.fromhex(e["base_point"]))
    pcp = Point.parse(bytes.fromhex(e["per_commitment_point"]))
    assert g_mul(base) == bp and g_mul(pcs) == pcp
    assert K.per_commitment_point(bytes.fromhex(e["per_commitment_secret"])) == pcp
    assert K.derive_pubkey(bp, pcp).sec().hex() == e["localpubkey"]
    assert K.derive_privkey(base, pcp) == int(e["localprivkey"], 16)
    assert K.derive_revocation_pubkey(bp, pcp).sec().hex() == e["revocationpubkey"]
    assert K.derive_revocation_privkey(base, pcs) == int(e["revocationprivkey"], 16)
    assert g_mul(K.derive_revocation_privkey(base, pcs)) == K.derive_revocation_pubkey(bp, pcp)


def test_appendix_c_internal_keys():
    p = V["params"]
    pcp = Point.parse(bytes.fromhex(p["local_per_commitment_point"]))
    pcs = int(p["x_local_per_commitment_secret"][:64], 16)
    assert g_mul(pcs) == pcp
    assert g_mul(T._secret(p["remote_revocation_basepoint_secret"])).sec().hex() == p["remote_revocation_basepoint"]
    assert g_mul(T._secret(p["local_delayed_payment_basepoint_secret"])).sec().hex() == p["local_delayed_payment_basepoint"]
    assert K.derive_privkey(T._secret(p["local_delayed_payment_basepoint_secret"]), pcp) == T._secret(p["local_delayed_privkey"])
    assert K.derive_privkey(T._secret(p["local_payment_basepoint_secret"]), pcp) == T._secret(p["local_privkey"])
    assert g_mul(T._secret(p["local_funding_privkey"])).sec().hex() == p["local_funding_pubkey"]
    assert g_mul(T._secret(p["remote_funding_privkey"])).sec().hex() == p["remote_funding_pubkey"]
    k = CH.keys
    assert k.local_htlc_pubkey.hex() == p["local_htlcpubkey"]
    assert k.remote_htlc_pubkey.hex() == p["remote_htlcpubkey"]
    assert k.local_delayed_pubkey.hex() == p["local_delayedpubkey"]
    assert k.revocation_pubkey.hex() == p["local_revocation_pubkey"]
    assert S.funding_script(k.local_funding_pubkey, k.remote_funding_pubkey).hex() == p["funding wscript"]
    assert C.obscuring_factor(bytes.fromhex(p["local_payment_basepoint"]),
                              bytes.fromhex(p["remote_payment_basepoint"])) == int(p["obscuring_factor"], 16)


# ---------------------------------------------------------------- appendix D

@pytest.mark.parametrize("g", V["shachain_generation"], ids=lambda g: g["name"])
def test_shachain_generation(g):
    seed = bytes.fromhex(g["seed"][2:])
    assert K.generate_from_seed(seed, int(g["I"], 0)).hex() == g["output"][2:].lower()


@pytest.mark.parametrize("st", V["shachain_storage"], ids=lambda s: s["name"])
def test_shachain_storage(st):
    store = K.ShachainStore()
    for step in st["steps"]:
        secret = bytes.fromhex(step["secret"])
        if step["ok"]:
            store.insert_secret(secret, step["I"])
            assert store.get_secret(step["I"]) == secret
        else:
            with pytest.raises(K.ShachainError):
                store.insert_secret(secret, step["I"])


def test_shachain_compact_storage_10k():
    """10,000 secrets fit in at most 49 slots and all derive back."""
    seed = sha256(b"seed")
    store = K.ShachainStore()
    first = K.MAX_INDEX
    for i in range(10_000):
        store.insert_secret(K.generate_from_seed(seed, first - i), first - i)
        assert store.stored() <= 49
    for i in range(0, 10_000, 997):
        assert store.get_secret(first - i) == K.generate_from_seed(seed, first - i)
    with pytest.raises(K.ShachainError):
        store.get_secret(first - 10_000)


# ---------------------------------------------------------------- appendix B

def test_funding_tx():
    f = V["funding"]
    priv = T._secret(f["Block 1 coinbase privkey"])
    coinbase = X.Tx.parse(bytes.fromhex(f["Block 1 coinbase transaction"]))
    assert coinbase.txid().hex() == f["input txid"]
    assert coinbase.outputs[0].script_pubkey == S.p2pkh(g_mul(priv).sec())
    r = funding.build_funding_tx(bytes.fromhex(f["input txid"]), int(f["input index"]), int(f["input satoshis"]),
                                 priv, bytes.fromhex(f["local_funding_pubkey"]), bytes.fromhex(f["remote_funding_pubkey"]),
                                 int(f["funding satoshis"]), S.p2wpkh(g_mul(priv).sec()), int(f["change satoshis"]))
    assert r.tx.serialize().hex() == f["funding tx"]
    assert r.tx.txid().hex() == f["txid"]
    assert r.funding_vout == int(f["funding output"])
    assert r.funding_script.hex() == f["funding witness script"]
    assert r.fee == int(f["feerate_per_kw"]) * r.tx.weight() // 1000 == 13920


# ---------------------------------------------------------------- appendix C

@pytest.mark.parametrize("v", V["commitments"], ids=lambda v: v["name"][:60])
def test_commitment_vectors(v):
    r = T.reproduce(CH, v["name"], v["to_local_msat"], v["to_remote_msat"], v["local_feerate_per_kw"])
    c = r.commitment
    assert r.commit_tx_hex == v["commit_tx"]
    assert r.remote_sig[:-1].hex() == v["remote_signature"]
    assert r.local_sig[:-1].hex() == v["local_signature"]
    if "base_fee" in v:
        assert c.base_fee == v["base_fee"]
        assert c.actual_fee == v["actual_fee"]
    htlc_outs = [o for o in c.outputs if o.kind == "htlc"]
    assert len(htlc_outs) == v["num_htlcs"]
    by_label = {o.htlc.label: o for o in htlc_outs}
    for ho in v["htlc_outputs"]:
        o = by_label[f"#{ho['htlc']}"]
        assert o.value == ho["amount"] and o.witness_script.hex() == ho["wscript"]
    if "to_local" in v:
        tl = [o for o in c.outputs if o.kind == "to_local"][0]
        assert (tl.value, tl.witness_script.hex()) == (v["to_local"]["amount"], v["to_local"]["wscript"])
    assert len(r.htlc_txs) == len(v["htlc_txs"])
    for got, exp in zip(r.htlc_txs, v["htlc_txs"]):
        assert (got["output"], got["htlc"], got["kind"]) == (exp["output"], exp["htlc"], exp["kind"])
        assert got["remote_sig"][:-1].hex() == exp["remote_signature"]
        assert got["local_sig"][:-1].hex() == exp["local_signature"]
        assert got["tx"] == exp["tx"]


def test_commitment_signatures_verify_and_parse_back():
    v = V["commitments"][2]
    r = T.reproduce(CH, v["name"], v["to_local_msat"], v["to_remote_msat"], v["local_feerate_per_kw"])
    digest = C.commitment_sighash(r.commitment)
    assert X.verify_der(Point.parse(CH.keys.remote_funding_pubkey), digest, r.remote_sig)
    assert X.Tx.parse(bytes.fromhex(r.commit_tx_hex)).serialize().hex() == r.commit_tx_hex


def test_bolt3_fee_example():
    """The worked example in BOLT 3 "Fees": feerate 5000, dust 546."""
    htlcs = [C.HTLC(True, 5_000_000, 0, b""), C.HTLC(True, 1_000_000, 0, b""),
             C.HTLC(False, 7_000_000, 0, b""), C.HTLC(False, 800_000, 0, b"")]
    assert C.htlc_timeout_fee(5000) == 3315 and C.htlc_success_fee(5000) == 3515
    untrimmed = [h for h in htlcs if not C.is_trimmed(h, 5000, 546)]
    assert [h.amount_msat for h in untrimmed] == [5_000_000, 7_000_000]
    assert C.commitment_fee(5000, len(untrimmed)) == 5340


def test_bip69_cltv_tiebreak():
    """HTLCs 5 and 6: same amount and script; lower cltv (htlc 6, 505) first."""
    v = V["commitments"][-1]
    r = T.reproduce(CH, v["name"], v["to_local_msat"], v["to_remote_msat"], v["local_feerate_per_kw"])
    labels = [o.htlc.label for o in r.commitment.outputs if o.htlc]
    assert labels == ["#1", "#6", "#5"]


def test_obscured_number_in_locktime_and_sequence():
    lt, seq = C.locktime_and_sequence(CH.obscured)
    assert CH.obscured == 0x2bb038521914 ^ 42
    assert lt >> 24 == 0x20 and seq >> 24 == 0x80
    assert ((seq & 0xFFFFFF) << 24 | (lt & 0xFFFFFF)) == CH.obscured


def test_htlc_success_needs_preimage():
    v = V["commitments"][1]
    r = T.reproduce(CH, v["name"], v["to_local_msat"], v["to_remote_msat"], v["local_feerate_per_kw"])
    idx = [i for i, o in enumerate(r.commitment.outputs) if o.kind == "htlc" and not o.htlc.offered][0]
    ht = C.build_htlc_tx(r.commitment, idx, CH.keys, CH.params, 0)
    with pytest.raises(ValueError):
        C.add_htlc_witness(ht, b"r", b"l", b"\x09" * 32)


# ---------------------------------------------------------------- appendix F

@pytest.mark.parametrize("a", V["anchors"], ids=lambda a: a["Name"][:60])
def test_anchor_vectors(a):
    ch = T.test_channel(V, anchors=True, dust_limit=a["DustLimitSatoshis"])
    r = T.reproduce(ch, a["Name"], a["LocalBalance"], a["RemoteBalance"], a["FeePerKw"], a["UseTestHtlcs"])
    assert r.commit_tx_hex == a["ExpectedCommitmentTxHex"]
    assert r.remote_sig[:-1].hex() == a["RemoteSigHex"]
    assert len(r.htlc_txs) == len(a["HtlcDescs"])
    for got, exp in zip(r.htlc_txs, a["HtlcDescs"]):
        assert got["remote_sig"][:-1].hex() == exp["RemoteSigHex"]
        assert got["remote_sig"][-1] == X.SIGHASH_SINGLE | X.SIGHASH_ANYONECANPAY
        assert got["tx"] == exp["ResolutionTxHex"]


def test_anchor_outputs_present():
    a = V["anchors"][1]   # single anchor: remote balance 0
    ch = T.test_channel(V, anchors=True, dust_limit=a["DustLimitSatoshis"])
    r = T.reproduce(ch, a["Name"], a["LocalBalance"], a["RemoteBalance"], a["FeePerKw"], False)
    assert sorted(o.kind for o in r.commitment.outputs) == ["local_anchor", "to_local"]


# ---------------------------------------------------------------- appendix H

@pytest.mark.parametrize("t", ZF["tests"], ids=lambda t: t["name"][:60])
def test_zero_fee_commitment_vectors(t):
    r = T.reproduce_zero_fee(ZF, t)
    assert r.commitment.tx.version == 3
    assert r.commit_tx_hex == t["signed_commit_tx"]
    assert [h["tx"] for h in r.htlc_txs if h["kind"] == "htlc-success"] == t.get("signed_htlc_success_txs", [])
    assert [h["tx"] for h in r.htlc_txs if h["kind"] == "htlc-timeout"] == t.get("signed_htlc_timeout_txs", [])
    anchors = [o for o in r.commitment.outputs if o.kind == "shared_anchor"]
    assert len(anchors) == 1 and anchors[0].value <= C.SHARED_ANCHOR_MAX_SAT


# ---------------------------------------------------------------- appendix G

def test_dual_funded_tx():
    d = V["dual_funding"]
    parent = X.Tx.parse(bytes.fromhex(d["parent_tx"]))
    oi, ai = d["opener_input"], d["accepter_input"]
    op_in = D.AddInput(oi["serial_id"], parent, oi["vout"], oi["sequence"],
                       [bytes.fromhex(oi["preimage"]), bytes.fromhex(oi["witness_script"])])
    ac_in = D.AddInput(ai["serial_id"], parent, ai["vout"], ai["sequence"])
    assert op_in.prevtx_len == 353
    fo = d["funding_output"]
    fscript = S.funding_script(bytes.fromhex(fo["pubkey1"]), bytes.fromhex(fo["pubkey2"]))
    assert fscript.hex() == fo["script"]
    fund = D.AddOutput(fo["serial_id"], fo["sats"], S.p2wsh(fscript))
    op_ch = D.AddOutput(d["opener_change"]["serial_id"], 0, bytes.fromhex(d["opener_change"]["script"]))
    ac_ch = D.AddOutput(d["accepter_change"]["serial_id"], 0, bytes.fromhex(d["accepter_change"]["script"]))

    w_op = D.contribution_weight([op_in], [fund, op_ch], is_opener=True)
    w_ac = D.contribution_weight([ac_in], [ac_ch], is_opener=False)
    assert (w_op, w_ac) == (d["initiator_weight"], d["contributor_weight"])
    fee_op, fee_ac = D.contribution_fee(w_op, d["feerate_per_kw"]), D.contribution_fee(w_ac, d["feerate_per_kw"])
    assert (fee_op, fee_ac) == (d["initiator_fees"], d["contributor_fees"])  # 155 and 100 (rounded up)
    op_ch.sats = op_in.value - d["funding_satoshis_each"] - fee_op
    ac_ch.sats = ac_in.value - d["funding_satoshis_each"] - fee_ac
    assert (op_ch.sats, ac_ch.sats) == (d["opener_change"]["sats"], d["accepter_change"]["sats"])

    witness = op_in.witness
    op_in.witness = []
    tx = D.build_tx([op_in, ac_in], [fund, op_ch, ac_ch], d["locktime"])
    assert tx.serialize().hex() == d["unsigned_tx"]
    assert tx.txid().hex() == d["txid"]
    key, _ = decode_wif(ai["privkey_wif"], "regtest")
    k = int.from_bytes(key, "big")
    pub = g_mul(k).sec()
    assert pub.hex() == ai["pubkey"]
    idx = D.input_index(tx, ac_in)
    sig = X.sign_der(k, X.sighash_segwit_v0(tx, idx, S.p2pkh(pub), ac_in.value))
    tx.inputs[idx].witness = [sig, pub]
    tx.inputs[D.input_index(tx, op_in)].witness = witness
    assert D.serialize_witness([sig, pub]).hex() == d["accepter_witness"]
    assert D.serialize_witness(witness).hex() == d["opener_witness"]
    assert tx.serialize().hex() == d["signed_tx"]


# ---------------------------------------------------------------- tx and script basics

def test_script_numbers():
    assert S.num(0) == b"\x00" and S.num(16) == b"\x60"
    assert S.num(144) == bytes.fromhex("029000")
    assert S.num(500) == bytes.fromhex("02f401")
    assert S.num(-1) == bytes.fromhex("0181")


def test_sighash_single_out_of_range_is_zero_hash():
    t = X.Tx(2, [X.TxIn(bytes(32), 0), X.TxIn(bytes(32), 1)], [X.TxOut(1, b"")])
    d1 = X.sighash_segwit_v0(t, 1, b"", 5, X.SIGHASH_SINGLE)
    t.outputs.append(X.TxOut(2, b"\x51"))
    assert X.sighash_segwit_v0(t, 1, b"", 5, X.SIGHASH_SINGLE) != d1
