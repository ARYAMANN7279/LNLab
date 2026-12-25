"""BOLT 4 Sphinx onion packets: build, peel, filler, hop payloads.

Packet (1366 bytes): version (1) | ephemeral pubkey (33) | hop_payloads (1300) | hmac (32)

For each hop i the sender knows an ephemeral key e_i (e_0 = session key,
e_{i+1} = e_i * blinding_i) and computes:
  ss_i       = sha256(compressed(e_i * NodeKey_i))           shared secret
  blinding_i = sha256(compressed(e_i*G) || ss_i)
  rho_i = HMAC("rho", ss_i)   stream key that hides hop_payloads
  mu_i  = HMAC("mu", ss_i)    HMAC key over hop_payloads || associated data
The packet is built from the last hop backwards. Each hop decrypts with
rho, reads its own payload (bigsize length | payload | next hmac) and shifts
the rest left. Because every hop pads with 1300 zero bytes before XOR, the
sender must predict that tail ("filler") to make the HMACs line up.

Not constant time; for learning and tests only.
"""

import hmac as _hmac
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from keyforge.hashes import hmac_sha256, sha256
from keyforge.secp256k1 import N, Point, g_mul

from . import tlv
from .chacha20 import chacha20_stream, xor

HOP_PAYLOADS_LEN = 1300
HMAC_LEN = 32
PACKET_LEN = 1 + 33 + HOP_PAYLOADS_LEN + HMAC_LEN  # 1366
VERSION = 0


class OnionError(ValueError):
    pass


# ---------------------------------------------------------------- keys

def generate_key(key_type: bytes, secret: bytes) -> bytes:
    """rho / mu / um / pad / ammag keys: HMAC-SHA256 keyed by the type name."""
    return hmac_sha256(key_type, secret)


def ecdh(seckey: int, pub: Point) -> bytes:
    """libsecp256k1 style ECDH: sha256 of the compressed shared point."""
    pt = pub * seckey
    if pt.is_infinity:
        raise OnionError("ECDH gave the point at infinity")
    return sha256(pt.sec())


def blinding_factor(ephemeral_pub: Point, shared_secret: bytes) -> int:
    return int.from_bytes(sha256(ephemeral_pub.sec() + shared_secret), "big")


def shared_secrets(session_key: int, hop_pubkeys: Sequence[Point]) -> List[Tuple[Point, bytes]]:
    """(ephemeral pubkey seen by hop i, shared secret with hop i) for every hop."""
    out = []
    e = session_key % N
    for pub in hop_pubkeys:
        epk = g_mul(e)
        ss = ecdh(e, pub)
        out.append((epk, ss))
        e = e * blinding_factor(epk, ss) % N
    return out


# ---------------------------------------------------------------- hop payloads

@dataclass
class HopPayload:
    """The BOLT 4 `payload` TLV stream (types 2, 4, 6, 8, 10, 12, 16, 18)."""

    amt_to_forward: Optional[int] = None
    outgoing_cltv_value: Optional[int] = None
    short_channel_id: Optional[int] = None
    payment_secret: Optional[bytes] = None
    total_msat: Optional[int] = None
    encrypted_recipient_data: Optional[bytes] = None
    current_path_key: Optional[bytes] = None
    payment_metadata: Optional[bytes] = None
    total_amount_msat: Optional[int] = None
    unknown: Dict[int, bytes] = field(default_factory=dict)

    def encode(self) -> bytes:
        r: Dict[int, bytes] = dict(self.unknown)
        if self.amt_to_forward is not None:
            r[2] = tlv.encode_tu(self.amt_to_forward, 8)
        if self.outgoing_cltv_value is not None:
            r[4] = tlv.encode_tu(self.outgoing_cltv_value, 4)
        if self.short_channel_id is not None:
            r[6] = self.short_channel_id.to_bytes(8, "big")
        if self.payment_secret is not None:
            r[8] = self.payment_secret + tlv.encode_tu(self.total_msat or 0, 8)
        if self.encrypted_recipient_data is not None:
            r[10] = self.encrypted_recipient_data
        if self.current_path_key is not None:
            r[12] = self.current_path_key
        if self.payment_metadata is not None:
            r[16] = self.payment_metadata
        if self.total_amount_msat is not None:
            r[18] = tlv.encode_tu(self.total_amount_msat, 8)
        return tlv.encode_tlv_stream(r)

    @classmethod
    def decode(cls, data: bytes) -> "HopPayload":
        def payment_data(v: bytes):
            if len(v) < 32 or len(v) > 40:
                raise ValueError("payment_data must be 32 bytes + tu64")
            return v[:32], tlv.decode_tu(v[32:], 8)

        def point(v: bytes):
            Point.parse(tlv.fixed(33)(v))
            return v

        parsers = {2: tlv.tu64, 4: tlv.tu32, 6: lambda v: int.from_bytes(tlv.fixed(8)(v), "big"),
                   8: payment_data, 10: bytes, 12: point, 16: bytes, 18: tlv.tu64}
        s = tlv.decode_tlv_stream(data, parsers)
        rec = s.records
        p = cls(unknown=dict(s.unknown))
        p.amt_to_forward = rec.get(2)
        p.outgoing_cltv_value = rec.get(4)
        p.short_channel_id = rec.get(6)
        if 8 in rec:
            p.payment_secret, p.total_msat = rec[8]
        p.encrypted_recipient_data = rec.get(10)
        p.current_path_key = rec.get(12)
        p.payment_metadata = rec.get(16)
        p.total_amount_msat = rec.get(18)
        return p

    def check(self, final: bool) -> None:
        """Basic BOLT 4 reader rules for a non-blinded payment payload."""
        if self.amt_to_forward is None or self.outgoing_cltv_value is None:
            raise OnionError("amt_to_forward and outgoing_cltv_value are required")
        if not final and self.short_channel_id is None:
            raise OnionError("intermediate hop needs short_channel_id")

    def describe(self) -> dict:
        d = {"amt_to_forward": self.amt_to_forward, "outgoing_cltv_value": self.outgoing_cltv_value}
        if self.short_channel_id is not None:
            d["short_channel_id"] = tlv.format_scid(self.short_channel_id)
        if self.payment_secret is not None:
            d["payment_secret"] = self.payment_secret.hex()
            d["total_msat"] = self.total_msat
        if self.payment_metadata is not None:
            d["payment_metadata"] = self.payment_metadata.hex()
        if self.unknown:
            d["unknown_odd_types"] = sorted(self.unknown)
        return d


# ---------------------------------------------------------------- filler

def shift_size(payload: bytes) -> int:
    return len(tlv.encode_bigsize(len(payload))) + len(payload) + HMAC_LEN


def generate_filler(key_type: bytes, payloads: Sequence[bytes], secrets: Sequence[bytes],
                    packet_len: int = HOP_PAYLOADS_LEN) -> bytes:
    """Predict the tail that hops 0..n-2 append while peeling.

    F_0 = empty; F_{k+1} = (F_k || 0^shift_k) XOR stream_k[L - |F_k| : L + shift_k]
    where L = packet_len and stream_k is hop k's rho stream. The last hop's
    padding is never seen by anyone, so it is not included.
    """
    filler = b""
    for k in range(len(payloads) - 1):
        sh = shift_size(payloads[k])
        stream = chacha20_stream(generate_key(key_type, secrets[k]), packet_len + sh)
        start = packet_len - len(filler)
        filler = xor(filler + bytes(sh), stream[start:packet_len + sh])
    return filler


# ---------------------------------------------------------------- build

@dataclass
class OnionPacket:
    version: int
    public_key: bytes
    hop_payloads: bytes
    hmac: bytes

    def serialize(self) -> bytes:
        return bytes([self.version]) + self.public_key + self.hop_payloads + self.hmac

    @classmethod
    def parse(cls, raw: bytes, payloads_len: int = HOP_PAYLOADS_LEN) -> "OnionPacket":
        if len(raw) != 1 + 33 + payloads_len + HMAC_LEN:
            raise OnionError("bad onion packet length")
        return cls(raw[0], raw[1:34], raw[34:34 + payloads_len], raw[34 + payloads_len:])


def build_onion(session_key: int, hop_pubkeys: Sequence[Point], payloads: Sequence[bytes],
                associated_data: bytes = b"", packet_len: int = HOP_PAYLOADS_LEN) -> Tuple[OnionPacket, List[bytes]]:
    """Build an onion for the route. payloads[i] is hop i's raw TLV payload
    (without its length prefix). Returns (packet, shared secrets)."""
    if len(hop_pubkeys) != len(payloads) or not payloads:
        raise OnionError("need one payload per hop")
    if sum(shift_size(p) for p in payloads) > packet_len:
        raise OnionError("payloads do not fit in the onion")
    keys = shared_secrets(session_key, hop_pubkeys)
    secrets = [ss for _, ss in keys]
    filler = generate_filler(b"rho", payloads, secrets, packet_len)

    mix = chacha20_stream(generate_key(b"pad", session_key.to_bytes(32, "big")), packet_len)
    next_hmac = bytes(HMAC_LEN)
    for i in range(len(payloads) - 1, -1, -1):
        rho = generate_key(b"rho", secrets[i])
        mu = generate_key(b"mu", secrets[i])
        hop = tlv.encode_bigsize(len(payloads[i])) + payloads[i] + next_hmac
        mix = (hop + mix)[:packet_len]
        mix = xor(mix, chacha20_stream(rho, packet_len))
        if i == len(payloads) - 1 and filler:
            mix = mix[:packet_len - len(filler)] + filler
        next_hmac = hmac_sha256(mu, mix + associated_data)
    packet = OnionPacket(VERSION, keys[0][0].sec(), mix, next_hmac)
    return packet, secrets


# ---------------------------------------------------------------- peel

@dataclass
class PeeledOnion:
    payload: bytes
    shared_secret: bytes
    next_packet: Optional[OnionPacket]   # None at the final hop

    @property
    def is_final(self) -> bool:
        return self.next_packet is None


def peel_onion(packet: OnionPacket, node_seckey: int, associated_data: bytes = b"") -> PeeledOnion:
    """One hop's processing per BOLT 4 "Onion Decryption"."""
    if packet.version != VERSION:
        raise OnionError("unknown onion version")
    try:
        epk = Point.parse(packet.public_key)
    except ValueError:
        raise OnionError("invalid onion public key") from None
    ss = ecdh(node_seckey, epk)
    mu = generate_key(b"mu", ss)
    expected = hmac_sha256(mu, packet.hop_payloads + associated_data)
    if not _hmac.compare_digest(expected, packet.hmac):
        raise OnionError("onion HMAC mismatch")
    n = len(packet.hop_payloads)
    rho = generate_key(b"rho", ss)
    plain = xor(packet.hop_payloads + bytes(n), chacha20_stream(rho, 2 * n))
    try:
        length, pos = tlv.decode_bigsize(plain)
    except tlv.TlvError:
        raise OnionError("malformed payload length") from None
    if length < 2:
        raise OnionError("payload length 0 and 1 are reserved")
    if pos + length + HMAC_LEN > n:
        raise OnionError("payload longer than the onion")
    payload = plain[pos:pos + length]
    next_hmac = plain[pos + length:pos + length + HMAC_LEN]
    rest = plain[pos + length + HMAC_LEN:]
    if next_hmac == bytes(HMAC_LEN):
        return PeeledOnion(payload, ss, None)
    next_epk = epk * blinding_factor(epk, ss)
    nxt = OnionPacket(VERSION, next_epk.sec(), rest[:n], next_hmac)
    return PeeledOnion(payload, ss, nxt)
