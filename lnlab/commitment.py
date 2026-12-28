"""BOLT 3 commitment and HTLC transactions.

Build order (BOLT 3 "Commitment Transaction Construction"):
  1. input = funding outpoint, locktime/sequence carry the obscured
     commitment number (upper byte 0x20 / 0x80)
  2. drop ("trim") HTLCs whose amount minus their second-stage fee is
     below the dust limit
  3. base fee = feerate * (724 or 1124 with anchors + 172 * untrimmed) / 1000,
     paid by the funder, who also pays 2 * 330 sat of anchors
  4. add HTLC outputs, to_local (delayed + revocable), to_remote,
     anchors, skipping outputs below dust
  5. sort by (value, scriptPubKey, cltv_expiry)

"local" is the owner of the commitment transaction (its own outputs are
delayed); HTLC directions are from the owner's view.
"""

from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from keyforge.hashes import sha256
from keyforge.secp256k1 import Point

from . import script as S
from .tx import (SIGHASH_ALL, SIGHASH_ANYONECANPAY, SIGHASH_SINGLE, Tx, TxIn, TxOut,
                 sighash_segwit_v0, sign_der)

ANCHOR_SAT = 330
SHARED_ANCHOR_MAX_SAT = 240
P2A_SCRIPT = bytes([0x51, 0x02, 0x4E, 0x73])   # OP_1 <0x4e73>, pay-to-anchor
COMMIT_WEIGHT = 724
COMMIT_WEIGHT_ANCHORS = 1124
HTLC_OUTPUT_WEIGHT = 172
HTLC_TIMEOUT_WEIGHT = 663
HTLC_SUCCESS_WEIGHT = 703
HTLC_TIMEOUT_WEIGHT_ANCHORS = 666
HTLC_SUCCESS_WEIGHT_ANCHORS = 706


@dataclass
class HTLC:
    offered: bool          # True: owner offered it (owner -> remote)
    amount_msat: int
    cltv_expiry: int
    payment_hash: bytes
    label: str = ""

    @property
    def amount_sat(self) -> int:
        return self.amount_msat // 1000


@dataclass
class CommitmentKeys:
    """Keys of one commitment (already derived with its per-commitment point)."""
    local_funding_pubkey: bytes
    remote_funding_pubkey: bytes
    revocation_pubkey: bytes
    local_delayed_pubkey: bytes
    local_htlc_pubkey: bytes
    remote_htlc_pubkey: bytes
    remote_pubkey: bytes       # to_remote key (static_remotekey: remote payment basepoint)


@dataclass
class ChannelParams:
    funding_txid: bytes
    funding_vout: int
    funding_sat: int
    to_self_delay: int
    dust_limit_sat: int
    local_is_funder: bool = True
    anchors: bool = False
    zero_fee: bool = False     # zero_fee_commitments: v3, no fees, one shared P2A anchor

    @property
    def version(self) -> int:
        return 3 if self.zero_fee else 2

    @property
    def fee_free_htlcs(self) -> bool:
        return self.anchors or self.zero_fee


@dataclass
class CommitOutput:
    kind: str                  # to_local, to_remote, htlc, local_anchor, remote_anchor, shared_anchor
    value: int
    script_pubkey: bytes
    witness_script: Optional[bytes] = None
    htlc: Optional[HTLC] = None

    def sort_key(self):
        return (self.value, self.script_pubkey, self.htlc.cltv_expiry if self.htlc else 0)


@dataclass
class Commitment:
    tx: Tx
    outputs: List[CommitOutput]
    base_fee: int
    funding_script: bytes
    trimmed: List[HTLC] = field(default_factory=list)

    @property
    def actual_fee(self) -> int:
        return self.funding_sat - sum(o.value for o in self.outputs)

    funding_sat: int = 0


# ---------------------------------------------------------------- numbers

def obscuring_factor(opener_payment_basepoint: bytes, accepter_payment_basepoint: bytes) -> int:
    return int.from_bytes(sha256(opener_payment_basepoint + accepter_payment_basepoint)[-6:], "big")


def obscured_commitment_number(factor: int, commitment_number: int) -> int:
    return (factor ^ commitment_number) & ((1 << 48) - 1)


def locktime_and_sequence(obscured: int) -> Tuple[int, int]:
    return 0x20 << 24 | (obscured & 0xFFFFFF), 0x80 << 24 | (obscured >> 24 & 0xFFFFFF)


def htlc_timeout_fee(feerate_per_kw: int, anchors: bool = False) -> int:
    return 0 if anchors else feerate_per_kw * HTLC_TIMEOUT_WEIGHT // 1000


def htlc_success_fee(feerate_per_kw: int, anchors: bool = False) -> int:
    return 0 if anchors else feerate_per_kw * HTLC_SUCCESS_WEIGHT // 1000


def htlc_fee(htlc: HTLC, feerate_per_kw: int, anchors: bool = False) -> int:
    return htlc_timeout_fee(feerate_per_kw, anchors) if htlc.offered else htlc_success_fee(feerate_per_kw, anchors)


def is_trimmed(htlc: HTLC, feerate_per_kw: int, dust_limit_sat: int, anchors: bool = False) -> bool:
    return htlc.amount_sat - htlc_fee(htlc, feerate_per_kw, anchors) < dust_limit_sat


def commitment_fee(feerate_per_kw: int, untrimmed_htlcs: int, anchors: bool = False) -> int:
    weight = (COMMIT_WEIGHT_ANCHORS if anchors else COMMIT_WEIGHT) + HTLC_OUTPUT_WEIGHT * untrimmed_htlcs
    return feerate_per_kw * weight // 1000


# ---------------------------------------------------------------- scripts

def htlc_witness_script(htlc: HTLC, keys: CommitmentKeys, anchors: bool) -> bytes:
    if htlc.offered:
        return S.offered_htlc_script(keys.revocation_pubkey, keys.local_htlc_pubkey, keys.remote_htlc_pubkey,
                                     htlc.payment_hash, anchors)
    return S.received_htlc_script(keys.revocation_pubkey, keys.local_htlc_pubkey, keys.remote_htlc_pubkey,
                                  htlc.payment_hash, htlc.cltv_expiry, anchors)


# ---------------------------------------------------------------- build

def build_commitment(params: ChannelParams, keys: CommitmentKeys, obscured_number: int,
                     to_local_msat: int, to_remote_msat: int, htlcs: Sequence[HTLC],
                     feerate_per_kw: int) -> Commitment:
    anchors = params.anchors
    if params.zero_fee:
        feerate_per_kw = 0
    free = params.fee_free_htlcs
    untrimmed = [h for h in htlcs if not is_trimmed(h, feerate_per_kw, params.dust_limit_sat, free)]
    trimmed = [h for h in htlcs if h not in untrimmed]
    base_fee = 0 if params.zero_fee else commitment_fee(feerate_per_kw, len(untrimmed), anchors)

    to_local = to_local_msat // 1000
    to_remote = to_remote_msat // 1000
    funder_cost = base_fee + (2 * ANCHOR_SAT if anchors else 0)
    if params.local_is_funder:
        to_local = max(to_local - funder_cost, 0)
    else:
        to_remote = max(to_remote - funder_cost, 0)

    outs: List[CommitOutput] = []
    for h in untrimmed:
        ws = htlc_witness_script(h, keys, anchors)
        outs.append(CommitOutput("htlc", h.amount_sat, S.p2wsh(ws), ws, h))
    has_local = to_local >= params.dust_limit_sat
    has_remote = to_remote >= params.dust_limit_sat
    if has_local:
        ws = S.to_local_script(keys.revocation_pubkey, params.to_self_delay, keys.local_delayed_pubkey)
        outs.append(CommitOutput("to_local", to_local, S.p2wsh(ws), ws))
    if has_remote:
        if anchors:
            ws = S.to_remote_anchor_script(keys.remote_pubkey)
            outs.append(CommitOutput("to_remote", to_remote, S.p2wsh(ws), ws))
        else:
            outs.append(CommitOutput("to_remote", to_remote, S.p2wpkh(keys.remote_pubkey)))
    if anchors:
        if has_local or untrimmed:
            ws = S.anchor_script(keys.local_funding_pubkey)
            outs.append(CommitOutput("local_anchor", ANCHOR_SAT, S.p2wsh(ws), ws))
        if has_remote or untrimmed:
            ws = S.anchor_script(keys.remote_funding_pubkey)
            outs.append(CommitOutput("remote_anchor", ANCHOR_SAT, S.p2wsh(ws), ws))
    if params.zero_fee:
        # Everything not paid to an output (trimmed HTLCs, dust balances,
        # msat remainders) goes to the shared anchor, capped at 240 sat.
        rest = params.funding_sat - sum(o.value for o in outs)
        outs.append(CommitOutput("shared_anchor", min(rest, SHARED_ANCHOR_MAX_SAT), P2A_SCRIPT))
    outs.sort(key=CommitOutput.sort_key)

    locktime, sequence = locktime_and_sequence(obscured_number)
    tx = Tx(params.version, [TxIn(params.funding_txid, params.funding_vout, b"", sequence)],
            [TxOut(o.value, o.script_pubkey) for o in outs], locktime)
    fscript = S.funding_script(keys.local_funding_pubkey, keys.remote_funding_pubkey)
    return Commitment(tx, outs, base_fee, fscript, trimmed, params.funding_sat)


def commitment_sighash(c: Commitment) -> bytes:
    return sighash_segwit_v0(c.tx, 0, c.funding_script, c.funding_sat, SIGHASH_ALL)


def sign_commitment(c: Commitment, funding_seckey: int) -> bytes:
    return sign_der(funding_seckey, commitment_sighash(c), SIGHASH_ALL)


def add_commitment_witness(c: Commitment, keys: CommitmentKeys, local_sig: bytes, remote_sig: bytes) -> Tx:
    """Witness: 0 <sig for lesser pubkey> <sig for greater pubkey> <funding script>."""
    if keys.local_funding_pubkey < keys.remote_funding_pubkey:
        sigs = [local_sig, remote_sig]
    else:
        sigs = [remote_sig, local_sig]
    c.tx.inputs[0].witness = [b""] + sigs + [c.funding_script]
    return c.tx


# ---------------------------------------------------------------- HTLC txs

@dataclass
class HtlcTx:
    tx: Tx
    htlc: HTLC
    witness_script: bytes      # the commitment output script being spent
    amount_sat: int            # value of the spent output

    @property
    def is_timeout(self) -> bool:
        return self.htlc.offered


def build_htlc_tx(c: Commitment, output_index: int, keys: CommitmentKeys, params: ChannelParams,
                  feerate_per_kw: int) -> HtlcTx:
    """HTLC-timeout (owner offered) or HTLC-success (owner received)."""
    out = c.outputs[output_index]
    if out.kind != "htlc":
        raise ValueError("output is not an HTLC")
    h = out.htlc
    anchors = params.anchors
    value = h.amount_sat - htlc_fee(h, feerate_per_kw, params.fee_free_htlcs)
    ws = S.to_local_script(keys.revocation_pubkey, params.to_self_delay, keys.local_delayed_pubkey)
    tx = Tx(params.version, [TxIn(c.tx.txid(), output_index, b"", 1 if anchors else 0)],
            [TxOut(value, S.p2wsh(ws))], h.cltv_expiry if h.offered else 0)
    return HtlcTx(tx, h, out.witness_script, out.value)


def htlc_remote_sighash_type(fee_free_htlcs: bool) -> int:
    """option_anchors and zero_fee_commitments: the remote signs with
    SINGLE|ANYONECANPAY so the owner can add inputs to pay the fee."""
    return SIGHASH_SINGLE | SIGHASH_ANYONECANPAY if fee_free_htlcs else SIGHASH_ALL


def sign_htlc_tx(ht: HtlcTx, seckey: int, hashtype: int = SIGHASH_ALL) -> bytes:
    digest = sighash_segwit_v0(ht.tx, 0, ht.witness_script, ht.amount_sat, hashtype)
    return sign_der(seckey, digest, hashtype)


def add_htlc_witness(ht: HtlcTx, remote_sig: bytes, local_sig: bytes, preimage: Optional[bytes] = None) -> Tx:
    """0 <remotehtlcsig> <localhtlcsig> <preimage or empty> <witness script>."""
    if ht.is_timeout:
        last = b""
    else:
        if preimage is None or sha256(preimage) != ht.htlc.payment_hash:
            raise ValueError("HTLC-success needs the payment preimage")
        last = preimage
    ht.tx.inputs[0].witness = [b"", remote_sig, local_sig, last, ht.witness_script]
    return ht.tx


def keys_from_basepoints(local_funding_pubkey: bytes, remote_funding_pubkey: bytes,
                         per_commitment_point: Point, remote_revocation_basepoint: Point,
                         local_delayed_payment_basepoint: Point, local_htlc_basepoint: Point,
                         remote_htlc_basepoint: Point, remote_payment_basepoint: Point) -> CommitmentKeys:
    """Derive all commitment keys for the local commitment (static_remotekey)."""
    from . import keys as K
    return CommitmentKeys(
        local_funding_pubkey, remote_funding_pubkey,
        K.derive_revocation_pubkey(remote_revocation_basepoint, per_commitment_point).sec(),
        K.derive_pubkey(local_delayed_payment_basepoint, per_commitment_point).sec(),
        K.derive_pubkey(local_htlc_basepoint, per_commitment_point).sec(),
        K.derive_pubkey(remote_htlc_basepoint, per_commitment_point).sec(),
        remote_payment_basepoint.sec(),
    )
