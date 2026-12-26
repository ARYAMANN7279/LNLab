"""BOLT 4 error onions: build, wrap, unwrap and attribute failures.

The erring node builds
  hmac (32) | failure_len (u16) | failuremsg | pad_len (u16) | pad
with hmac = HMAC(um, everything after it), then XORs the whole packet with
the ChaCha20 stream of its ammag key. Every hop on the way back XORs again
with its own ammag stream. The origin knows all shared secrets, so it peels
one layer per hop and checks the HMAC with that hop's um key: the first hop
whose HMAC matches is the one that sent the error.

Attribution data (option_attribution_data) is also implemented: 20 hold
times (u32, 100 ms units) plus 210 truncated 4-byte HMACs, so the origin can
blame the exact hop that corrupted a message.
"""

import hmac as _hmac
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from keyforge.hashes import hmac_sha256

from . import tlv
from .chacha20 import chacha20_stream, xor
from .sphinx import generate_key

BADONION = 0x8000
PERM = 0x4000
NODE = 0x2000
UPDATE = 0x1000

FAILURE_CODES: Dict[int, str] = {
    NODE | 2: "temporary_node_failure",
    PERM | NODE | 2: "permanent_node_failure",
    PERM | NODE | 3: "required_node_feature_missing",
    BADONION | PERM | 4: "invalid_onion_version",
    BADONION | PERM | 5: "invalid_onion_hmac",
    BADONION | PERM | 6: "invalid_onion_key",
    UPDATE | 7: "temporary_channel_failure",
    PERM | 8: "permanent_channel_failure",
    PERM | 9: "required_channel_feature_missing",
    PERM | 10: "unknown_next_peer",
    UPDATE | 11: "amount_below_minimum",
    UPDATE | 12: "fee_insufficient",
    UPDATE | 13: "incorrect_cltv_expiry",
    UPDATE | 14: "expiry_too_soon",
    PERM | 15: "incorrect_or_unknown_payment_details",
    18: "final_incorrect_cltv_expiry",
    19: "final_incorrect_htlc_amount",
    UPDATE | 20: "channel_disabled",
    21: "expiry_too_far",
    PERM | 22: "invalid_onion_payload",
    23: "mpp_timeout",
    BADONION | PERM | 24: "invalid_onion_blinding",
}
CODE_BY_NAME = {v: k for k, v in FAILURE_CODES.items()}

MAX_HOPS = 20
HOLD_TIME_LEN = 4
TRUNC_HMAC_LEN = 4
NUM_HMACS = MAX_HOPS * (MAX_HOPS + 1) // 2          # 210
ATTRIBUTION_LEN = MAX_HOPS * HOLD_TIME_LEN + NUM_HMACS * TRUNC_HMAC_LEN  # 920
MAX_ORIGIN_ROUNDS = 27


class FailureError(ValueError):
    pass


# ---------------------------------------------------------------- messages

def incorrect_or_unknown_payment_details(htlc_msat: int, height: int, tlvs: Optional[Dict[int, bytes]] = None) -> bytes:
    data = htlc_msat.to_bytes(8, "big") + height.to_bytes(4, "big")
    return failure_message(PERM | 15, data, tlvs)


def failure_message(code: int, data: bytes = b"", tlvs: Optional[Dict[int, bytes]] = None) -> bytes:
    """failure_code (u16) | data | optional TLV extension."""
    return code.to_bytes(2, "big") + data + (tlv.encode_tlv_stream(tlvs) if tlvs else b"")


@dataclass
class Failure:
    code: int
    data: bytes

    @property
    def name(self) -> str:
        return FAILURE_CODES.get(self.code, f"unknown_{self.code:#06x}")

    def flags(self) -> List[str]:
        return [n for bit, n in ((BADONION, "BADONION"), (PERM, "PERM"), (NODE, "NODE"), (UPDATE, "UPDATE"))
                if self.code & bit]


def parse_failure_message(msg: bytes) -> Failure:
    if len(msg) < 2:
        raise FailureError("failure message shorter than 2 bytes")
    return Failure(int.from_bytes(msg[:2], "big"), msg[2:])


# ---------------------------------------------------------------- return packet

def build_return_payload(failure_msg: bytes, pad_to: int = 256) -> bytes:
    """failure_len | failuremsg | pad_len | pad with failure_len + pad_len >= pad_to."""
    pad_len = max(pad_to - len(failure_msg), 0)
    return (len(failure_msg).to_bytes(2, "big") + failure_msg
            + pad_len.to_bytes(2, "big") + bytes(pad_len))


def create_error_packet(shared_secret: bytes, failure_msg: bytes, pad_to: int = 256) -> Tuple[bytes, bytes]:
    """Erring node. Returns (raw packet before obfuscation, obfuscated packet)."""
    payload = build_return_payload(failure_msg, pad_to)
    um = generate_key(b"um", shared_secret)
    raw = hmac_sha256(um, payload) + payload
    if len(raw) > 32768:
        raise FailureError("return packet longer than 32768 bytes")
    return raw, obfuscate(shared_secret, raw)


def obfuscate(shared_secret: bytes, packet: bytes) -> bytes:
    """XOR with the ammag stream. Same call for the erring node, every hop
    on the way back, and the origin when it peels."""
    return xor(packet, chacha20_stream(generate_key(b"ammag", shared_secret), len(packet)))


@dataclass
class DecodedFailure:
    hop_index: int          # position in the route, 0 = first hop
    failure: Failure
    failure_msg: bytes


def decrypt_error(shared_secrets: Sequence[bytes], packet: bytes, pad_rounds: bool = True) -> DecodedFailure:
    """Origin node: find which hop sent the error.

    With pad_rounds the loop keeps running to MAX_ORIGIN_ROUNDS with a fixed
    key, so timing does not leak the failing hop's position (BOLT 4 SHOULD).
    """
    found: Optional[DecodedFailure] = None
    rounds = MAX_ORIGIN_ROUNDS if pad_rounds else len(shared_secrets)
    for i in range(rounds):
        ss = shared_secrets[i] if i < len(shared_secrets) else bytes(32)
        packet = obfuscate(ss, packet)
        if found is not None or i >= len(shared_secrets):
            continue
        um = generate_key(b"um", ss)
        if _hmac.compare_digest(hmac_sha256(um, packet[32:]), packet[:32]):
            flen = int.from_bytes(packet[32:34], "big")
            if 34 + flen + 2 > len(packet):
                raise FailureError("failure_len runs past the packet")
            msg = packet[34:34 + flen]
            found = DecodedFailure(i, parse_failure_message(msg), msg)
    if found is None:
        raise FailureError("no hop HMAC matched: error is corrupted or not ours")
    return found


# ---------------------------------------------------------------- attribution data

def _group_start(x: int) -> int:
    """Index of hmac_{x, MAX_HOPS-1-x} (first slot of node x's group)."""
    return sum(MAX_HOPS - j for j in range(x))


def _hmac_index(x: int, y: int) -> int:
    """Slot of hmac_x_y: node x's group holds y = MAX_HOPS-1-x down to 0."""
    return _group_start(x) + (MAX_HOPS - 1 - x - y)


def _split(attr: bytes) -> Tuple[bytes, List[bytes]]:
    holds = attr[:MAX_HOPS * HOLD_TIME_LEN]
    body = attr[MAX_HOPS * HOLD_TIME_LEN:]
    return holds, [body[i * 4:(i + 1) * 4] for i in range(NUM_HMACS)]


def _join(holds: bytes, hmacs: List[bytes]) -> bytes:
    return holds + b"".join(hmacs)


def _shift(attr: bytes) -> Tuple[bytes, List[bytes]]:
    """Make room for one more upstream hop: shift hold times right by one
    slot and move every node's HMAC group one node further, dropping the
    left-most (now impossible) HMAC of each group."""
    holds, hmacs = _split(attr)
    holds = bytes(HOLD_TIME_LEN) + holds[:-HOLD_TIME_LEN]
    new = [bytes(4)] * NUM_HMACS
    for x in range(MAX_HOPS - 1):
        for y in range(MAX_HOPS - 2 - x, -1, -1):
            new[_hmac_index(x + 1, y)] = hmacs[_hmac_index(x, y)]
    return holds, new


def _own_hmacs(um: bytes, return_packet: bytes, holds: bytes, hmacs: List[bytes]) -> None:
    for y in range(MAX_HOPS - 1, -1, -1):
        msg = return_packet + holds[:(y + 1) * HOLD_TIME_LEN]
        msg += b"".join(hmacs[_hmac_index(j, y - j)] for j in range(1, y + 1))
        hmacs[_hmac_index(0, y)] = hmac_sha256(um, msg)[:TRUNC_HMAC_LEN]


def update_attribution(shared_secret: bytes, return_packet: bytes, hold_time: int,
                       downstream: Optional[bytes] = None) -> bytes:
    """Erring node (downstream=None) or intermediate node: add our hold time
    and 20 HMACs, then obfuscate with the ammagext stream.

    return_packet is the packet as this node got or built it, before its own
    ammag XOR.
    """
    holds, hmacs = _shift(downstream if downstream is not None else bytes(ATTRIBUTION_LEN))
    holds = hold_time.to_bytes(HOLD_TIME_LEN, "big") + holds[HOLD_TIME_LEN:]
    _own_hmacs(generate_key(b"um", shared_secret), return_packet, holds, hmacs)
    attr = _join(holds, hmacs)
    return xor(attr, chacha20_stream(generate_key(b"ammagext", shared_secret), ATTRIBUTION_LEN))


def verify_attribution(shared_secrets: Sequence[bytes], packet: bytes, attr: bytes,
                       erring_index: Optional[int] = None) -> Tuple[List[int], Optional[int]]:
    """Origin node: check each hop's HMAC in route order, up to the erring
    hop (default: the last hop). Hop i is checked at position
    y = erring_index - i, its distance from the erring node.

    Returns (hold times of the hops that verified, index of the first hop
    whose HMAC failed, or None if all verified).
    """
    holds_out: List[int] = []
    last = len(shared_secrets) - 1 if erring_index is None else erring_index
    for i, ss in enumerate(shared_secrets[:last + 1]):
        attr = xor(attr, chacha20_stream(generate_key(b"ammagext", ss), ATTRIBUTION_LEN))
        packet = obfuscate(ss, packet)   # the packet as this hop saw it
        holds, hmacs = _split(attr)
        y = last - i      # distance from the erring node
        um = generate_key(b"um", ss)
        msg = packet + holds[:(y + 1) * HOLD_TIME_LEN]
        msg += b"".join(hmacs[_hmac_index(j, y - j)] for j in range(1, y + 1))
        if hmac_sha256(um, msg)[:TRUNC_HMAC_LEN] != hmacs[_hmac_index(0, y)]:
            return holds_out, i
        holds_out.append(int.from_bytes(holds[:HOLD_TIME_LEN], "big"))
        # Undo this hop's shift so the next hop's data sits at position 0.
        holds = holds[HOLD_TIME_LEN:] + bytes(HOLD_TIME_LEN)
        new = [bytes(4)] * NUM_HMACS
        for x in range(1, MAX_HOPS):
            for yy in range(MAX_HOPS - 1 - x, -1, -1):
                new[_hmac_index(x - 1, yy)] = hmacs[_hmac_index(x, yy)]
        attr = _join(holds, new)
    return holds_out, None
