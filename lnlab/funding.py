"""Funding transaction (BOLT 3 appendix B): a P2WSH 2-of-2 output.

The funder spends its own coins into
  P2WSH(2 <lesser funding pubkey> <greater funding pubkey> 2 OP_CHECKMULTISIG)
plus change, outputs in BIP69 order (value, then scriptPubKey).
"""

from dataclasses import dataclass
from typing import List, Tuple

from keyforge.secp256k1 import g_mul

from . import script as S
from .tx import SIGHASH_ALL, Tx, TxIn, TxOut, sighash_legacy, sign_der


@dataclass
class FundingResult:
    tx: Tx
    funding_vout: int
    funding_script: bytes
    fee: int


def build_funding_tx(prev_txid: bytes, prev_vout: int, prev_value: int, p2pkh_seckey: int,
                     local_funding_pubkey: bytes, remote_funding_pubkey: bytes,
                     funding_sat: int, change_spk: bytes, change_sat: int) -> FundingResult:
    """Spend one P2PKH coin into the funding output and a change output."""
    fscript = S.funding_script(local_funding_pubkey, remote_funding_pubkey)
    outs: List[Tuple[int, bytes]] = sorted([(funding_sat, S.p2wsh(fscript)), (change_sat, change_spk)])
    tx = Tx(2, [TxIn(prev_txid, prev_vout)], [TxOut(v, spk) for v, spk in outs], 0)
    pub = g_mul(p2pkh_seckey).sec()
    digest = sighash_legacy(tx, 0, S.p2pkh(pub), SIGHASH_ALL)
    tx.inputs[0].script_sig = S.push(sign_der(p2pkh_seckey, digest)) + S.push(pub)
    vout = [o.script_pubkey for o in tx.outputs].index(S.p2wsh(fscript))
    return FundingResult(tx, vout, fscript, prev_value - funding_sat - change_sat)
