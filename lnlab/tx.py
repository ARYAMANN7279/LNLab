"""Minimal Bitcoin transactions: serialization, txid, legacy and BIP143 sighash.

Self-contained on purpose (only keyforge hashes and ECDSA), so lnlab does
not depend on any other project.

Segwit serialization (BIP144):
  version | 0x00 0x01 | inputs | outputs | witnesses | locktime
txid hashes the serialization without marker, flag and witnesses.
"""

from dataclasses import dataclass, field
from typing import List, Optional

from keyforge import ecdsa
from keyforge.hashes import hash256

SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02
SIGHASH_SINGLE = 0x03
SIGHASH_ANYONECANPAY = 0x80


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_varint(b: bytes, pos: int):
    first = b[pos]
    if first < 0xFD:
        return first, pos + 1
    size = {0xFD: 2, 0xFE: 4, 0xFF: 8}[first]
    return int.from_bytes(b[pos + 1:pos + 1 + size], "little"), pos + 1 + size


@dataclass
class TxIn:
    txid: bytes                  # 32 bytes, display order (big-endian hex)
    vout: int
    script_sig: bytes = b""
    sequence: int = 0xFFFFFFFF
    witness: List[bytes] = field(default_factory=list)

    def outpoint(self) -> bytes:
        return self.txid[::-1] + self.vout.to_bytes(4, "little")


@dataclass
class TxOut:
    value: int
    script_pubkey: bytes

    def serialize(self) -> bytes:
        return self.value.to_bytes(8, "little") + varint(len(self.script_pubkey)) + self.script_pubkey


@dataclass
class Tx:
    version: int = 2
    inputs: List[TxIn] = field(default_factory=list)
    outputs: List[TxOut] = field(default_factory=list)
    locktime: int = 0

    def has_witness(self) -> bool:
        return any(i.witness for i in self.inputs)

    def serialize(self, include_witness: bool = True) -> bytes:
        seg = include_witness and self.has_witness()
        out = bytearray(self.version.to_bytes(4, "little"))
        if seg:
            out += b"\x00\x01"
        out += varint(len(self.inputs))
        for i in self.inputs:
            out += i.outpoint() + varint(len(i.script_sig)) + i.script_sig + i.sequence.to_bytes(4, "little")
        out += varint(len(self.outputs))
        for o in self.outputs:
            out += o.serialize()
        if seg:
            for i in self.inputs:
                out += varint(len(i.witness))
                for item in i.witness:
                    out += varint(len(item)) + item
        out += self.locktime.to_bytes(4, "little")
        return bytes(out)

    def txid(self) -> bytes:
        """txid in display order (reverse of the hash bytes)."""
        return hash256(self.serialize(include_witness=False))[::-1]

    def weight(self) -> int:
        return 3 * len(self.serialize(False)) + len(self.serialize(True))

    @classmethod
    def parse(cls, raw: bytes) -> "Tx":
        pos = 4
        version = int.from_bytes(raw[:4], "little")
        seg = raw[4] == 0 and raw[5] == 1
        if seg:
            pos = 6
        n, pos = read_varint(raw, pos)
        ins = []
        for _ in range(n):
            txid = raw[pos:pos + 32][::-1]
            vout = int.from_bytes(raw[pos + 32:pos + 36], "little")
            ln, pos = read_varint(raw, pos + 36)
            ss = raw[pos:pos + ln]
            pos += ln
            seq = int.from_bytes(raw[pos:pos + 4], "little")
            pos += 4
            ins.append(TxIn(txid, vout, ss, seq))
        n, pos = read_varint(raw, pos)
        outs = []
        for _ in range(n):
            val = int.from_bytes(raw[pos:pos + 8], "little")
            ln, pos = read_varint(raw, pos + 8)
            outs.append(TxOut(val, raw[pos:pos + ln]))
            pos += ln
        if seg:
            for i in ins:
                cnt, pos = read_varint(raw, pos)
                for _ in range(cnt):
                    ln, pos = read_varint(raw, pos)
                    i.witness.append(raw[pos:pos + ln])
                    pos += ln
        locktime = int.from_bytes(raw[pos:pos + 4], "little")
        if pos + 4 != len(raw):
            raise ValueError("trailing bytes after transaction")
        return cls(version, ins, outs, locktime)


# ---------------------------------------------------------------- sighash

def sighash_legacy(tx: Tx, index: int, script_code: bytes, hashtype: int = SIGHASH_ALL) -> bytes:
    """Pre-segwit signature hash (SIGHASH_ALL only, enough for P2PKH)."""
    if hashtype != SIGHASH_ALL:
        raise NotImplementedError("only SIGHASH_ALL for legacy inputs")
    copy = Tx(tx.version, [TxIn(i.txid, i.vout, script_code if k == index else b"", i.sequence)
                           for k, i in enumerate(tx.inputs)], list(tx.outputs), tx.locktime)
    return hash256(copy.serialize(include_witness=False) + hashtype.to_bytes(4, "little"))


def sighash_segwit_v0(tx: Tx, index: int, script_code: bytes, amount: int,
                      hashtype: int = SIGHASH_ALL) -> bytes:
    """BIP143 digest. Supports ALL, NONE, SINGLE and the ANYONECANPAY flag."""
    base = hashtype & 0x1F
    acp = bool(hashtype & SIGHASH_ANYONECANPAY)
    zero = bytes(32)
    hash_prevouts = zero if acp else hash256(b"".join(i.outpoint() for i in tx.inputs))
    hash_sequence = zero if (acp or base in (SIGHASH_SINGLE, SIGHASH_NONE)) else \
        hash256(b"".join(i.sequence.to_bytes(4, "little") for i in tx.inputs))
    if base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = hash256(b"".join(o.serialize() for o in tx.outputs))
    elif base == SIGHASH_SINGLE and index < len(tx.outputs):
        hash_outputs = hash256(tx.outputs[index].serialize())
    else:
        hash_outputs = zero
    i = tx.inputs[index]
    pre = (tx.version.to_bytes(4, "little") + hash_prevouts + hash_sequence + i.outpoint()
           + varint(len(script_code)) + script_code + amount.to_bytes(8, "little")
           + i.sequence.to_bytes(4, "little") + hash_outputs + tx.locktime.to_bytes(4, "little")
           + hashtype.to_bytes(4, "little"))
    return hash256(pre)


def sign_der(seckey: int, digest: bytes, hashtype: int = SIGHASH_ALL) -> bytes:
    """DER signature with the sighash byte appended (RFC 6979, low S)."""
    r, s = ecdsa.sign(seckey, digest)
    return ecdsa.der_encode(r, s) + bytes([hashtype])


def verify_der(pubkey, digest: bytes, sig_with_type: bytes) -> bool:
    r, s = ecdsa.der_decode(sig_with_type[:-1])
    return ecdsa.verify(pubkey, digest, r, s)


def find_output(tx: Tx, script_pubkey: bytes) -> Optional[int]:
    for k, o in enumerate(tx.outputs):
        if o.script_pubkey == script_pubkey:
            return k
    return None
