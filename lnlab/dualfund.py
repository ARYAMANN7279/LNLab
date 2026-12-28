"""Dual-funded (v2) funding transaction (BOLT 3 appendix G, BOLT 2 interactive tx).

Both peers add inputs and outputs with tx_add_input / tx_add_output, each
tagged with a serial_id. The final transaction orders inputs and outputs by
serial_id. Each side pays the fee for the weight it adds, rounded up:

  opener weight      = common fields (version, counts, locktime) * 4 + 2 (segwit marker, flag)
                     + 41 * 4 per input + output bytes * 4
                     + max(107 * inputs, actual witness bytes)
  contributor weight = 41 * 4 per input + output bytes * 4
                     + max(107 * inputs, actual witness bytes)
  fee = ceil(weight * feerate_per_kw / 1000)

107 is the minimum witness weight a contributor is charged per input (the
size of a P2WPKH witness), so nobody can underpay with tiny claimed witnesses.
"""

from dataclasses import dataclass, field
from typing import List

from .tx import Tx, TxIn, TxOut, varint

MIN_WITNESS_WEIGHT = 107
INPUT_NONWITNESS_BYTES = 32 + 4 + 1 + 4      # outpoint, empty scriptSig, sequence
COMMON_BYTES = 1 + 1 + 4 + 4                # input count, output count, version, locktime


@dataclass
class AddInput:
    serial_id: int
    prevtx: Tx
    prev_vout: int
    sequence: int
    witness: List[bytes] = field(default_factory=list)

    @property
    def value(self) -> int:
        return self.prevtx.outputs[self.prev_vout].value

    @property
    def prevtx_len(self) -> int:
        return len(self.prevtx.serialize())


@dataclass
class AddOutput:
    serial_id: int
    sats: int
    script: bytes

    @property
    def weight(self) -> int:
        return 4 * (8 + len(varint(len(self.script))) + len(self.script))


def witness_bytes(items: List[bytes]) -> int:
    return len(varint(len(items))) + sum(len(varint(len(i))) + len(i) for i in items)


def contribution_weight(inputs: List[AddInput], outputs: List[AddOutput], is_opener: bool) -> int:
    w = sum(4 * INPUT_NONWITNESS_BYTES for _ in inputs) + sum(o.weight for o in outputs)
    w += max(MIN_WITNESS_WEIGHT * len(inputs), sum(witness_bytes(i.witness) for i in inputs))
    if is_opener:
        w += 4 * COMMON_BYTES + 2
    return w


def contribution_fee(weight: int, feerate_per_kw: int) -> int:
    return -(-weight * feerate_per_kw // 1000)   # ceiling division


def build_tx(inputs: List[AddInput], outputs: List[AddOutput], locktime: int) -> Tx:
    ins = sorted(inputs, key=lambda i: i.serial_id)
    outs = sorted(outputs, key=lambda o: o.serial_id)
    return Tx(2, [TxIn(i.prevtx.txid(), i.prev_vout, b"", i.sequence, list(i.witness)) for i in ins],
              [TxOut(o.sats, o.script) for o in outs], locktime)


def input_index(tx: Tx, inp: AddInput) -> int:
    for k, i in enumerate(tx.inputs):
        if i.txid == inp.prevtx.txid() and i.vout == inp.prev_vout:
            return k
    raise ValueError("input not in transaction")


def serialize_witness(items: List[bytes]) -> bytes:
    return varint(len(items)) + b"".join(varint(len(i)) + i for i in items)
