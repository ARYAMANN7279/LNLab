"""BOLT 4 route blinding: build a blinded path, unblind it hop by hop.

The recipient picks a path N_0 -> ... -> N_r and a random e_0:
  E_i      = e_i * G                                  path_key handed to N_i
  ss_i     = SHA256(e_i * N_i) = SHA256(k_i * E_i)    shared with N_i
  rho_i    = HMAC("rho", ss_i)                        ChaCha20-Poly1305 key, zero nonce
  B_i      = HMAC("blinded_node_id", ss_i) * N_i      blinded node id
  e_{i+1}  = SHA256(E_i || ss_i) * e_i
Each hop decrypts its encrypted_recipient_data (where to forward, fee and
CLTV rules) and derives the next path key, unless the data carries a
next_path_key_override (used when two blinded paths are concatenated).
A sender encrypts onion layers to the blinded ids B_i, so the hops can
peel them with the blinded private key b_i = HMAC(..) * k_i.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from keyforge.hashes import hmac_sha256, sha256
from keyforge.secp256k1 import N, Point, g_mul

from . import sphinx, tlv
from .chacha20 import aead_decrypt, aead_encrypt

ZERO_NONCE = bytes(12)


@dataclass
class EncryptedData:
    """encrypted_data_tlv (types 1, 2, 4, 6, 8, 10, 12, 14)."""
    padding: Optional[bytes] = None
    short_channel_id: Optional[int] = None
    next_node_id: Optional[bytes] = None
    path_id: Optional[bytes] = None
    next_path_key_override: Optional[bytes] = None
    payment_relay: Optional[Tuple[int, int, int]] = None        # cltv_delta, fee_ppm, fee_base
    payment_constraints: Optional[Tuple[int, int]] = None       # max_cltv_expiry, htlc_minimum_msat
    allowed_features: Optional[bytes] = None
    unknown: Dict[int, bytes] = field(default_factory=dict)

    def encode(self) -> bytes:
        r: Dict[int, bytes] = dict(self.unknown)
        if self.padding is not None:
            r[1] = self.padding
        if self.short_channel_id is not None:
            r[2] = self.short_channel_id.to_bytes(8, "big")
        if self.next_node_id is not None:
            r[4] = self.next_node_id
        if self.path_id is not None:
            r[6] = self.path_id
        if self.next_path_key_override is not None:
            r[8] = self.next_path_key_override
        if self.payment_relay is not None:
            d, ppm, base = self.payment_relay
            r[10] = d.to_bytes(2, "big") + ppm.to_bytes(4, "big") + tlv.encode_tu(base, 4)
        if self.payment_constraints is not None:
            mx, mn = self.payment_constraints
            r[12] = mx.to_bytes(4, "big") + tlv.encode_tu(mn, 8)
        if self.allowed_features is not None:
            r[14] = self.allowed_features
        return tlv.encode_tlv_stream(r)

    @classmethod
    def decode(cls, data: bytes) -> "EncryptedData":
        def point(v: bytes) -> bytes:
            Point.parse(tlv.fixed(33)(v))
            return v

        def relay(v: bytes):
            if len(v) < 6:
                raise ValueError("payment_relay too short")
            return int.from_bytes(v[:2], "big"), int.from_bytes(v[2:6], "big"), tlv.decode_tu(v[6:], 4)

        def constraints(v: bytes):
            if len(v) < 4:
                raise ValueError("payment_constraints too short")
            return int.from_bytes(v[:4], "big"), tlv.decode_tu(v[4:], 8)

        parsers = {1: bytes, 2: lambda v: int.from_bytes(tlv.fixed(8)(v), "big"), 4: point, 6: bytes,
                   8: point, 10: relay, 12: constraints, 14: bytes}
        s = tlv.decode_tlv_stream(data, parsers)
        rec = s.records
        return cls(rec.get(1), rec.get(2), rec.get(4), rec.get(6), rec.get(8), rec.get(10), rec.get(12),
                   rec.get(14), dict(s.unknown))


def blinding_tweak(shared_secret: bytes) -> int:
    return int.from_bytes(hmac_sha256(b"blinded_node_id", shared_secret), "big")


def next_path_key(path_key: Point, shared_secret: bytes) -> Point:
    return path_key * int.from_bytes(sha256(path_key.sec() + shared_secret), "big")


@dataclass
class BlindedHop:
    blinded_node_id: bytes
    encrypted_data: bytes


@dataclass
class BlindedPath:
    first_node_id: bytes
    first_path_key: bytes
    hops: List[BlindedHop]

    def serialize(self) -> bytes:
        """blinded_path subtype (first_node_id given as a 33-byte pubkey)."""
        out = self.first_node_id + self.first_path_key + bytes([len(self.hops)])
        for h in self.hops:
            out += h.blinded_node_id + len(h.encrypted_data).to_bytes(2, "big") + h.encrypted_data
        return out


@dataclass
class HopSecrets:
    path_privkey: int
    path_key: Point
    shared_secret: bytes
    rho: bytes
    blinded_node_id: Point


def path_secrets(session_key: int, node_ids: Sequence[Point]) -> List[HopSecrets]:
    out = []
    e = session_key % N
    for node in node_ids:
        E = g_mul(e)
        ss = sphinx.ecdh(e, node)
        out.append(HopSecrets(e, E, ss, sphinx.generate_key(b"rho", ss), node * blinding_tweak(ss)))
        e = e * int.from_bytes(sha256(E.sec() + ss), "big") % N
    return out


def create_blinded_path(session_key: int, nodes: Sequence[Tuple[Point, bytes]]) -> Tuple[BlindedPath, List[HopSecrets]]:
    """nodes = [(node_id, encoded encrypted_data_tlv)] from introduction point to recipient."""
    secrets = path_secrets(session_key, [n for n, _ in nodes])
    hops = [BlindedHop(s.blinded_node_id.sec(), aead_encrypt(s.rho, ZERO_NONCE, data))
            for s, (_, data) in zip(secrets, nodes)]
    return BlindedPath(nodes[0][0].sec(), secrets[0].path_key.sec(), hops), secrets


@dataclass
class Unblinded:
    blinded_privkey: int
    data: bytes
    decoded: EncryptedData
    next_path_key: Point            # the one to send on (override if present)
    computed_next_path_key: Point   # SHA256(E_i || ss_i) * E_i


def unblind(node_privkey: int, path_key: Point, encrypted_data: bytes) -> Unblinded:
    """What hop i does with the path_key it got and its encrypted_recipient_data."""
    ss = sphinx.ecdh(node_privkey, path_key)
    data = aead_decrypt(sphinx.generate_key(b"rho", ss), ZERO_NONCE, encrypted_data)
    decoded = EncryptedData.decode(data)
    computed = next_path_key(path_key, ss)
    nxt = computed
    if decoded.next_path_key_override is not None:
        nxt = Point.parse(decoded.next_path_key_override)
    return Unblinded(node_privkey * blinding_tweak(ss) % N, data, decoded, nxt, computed)


def blinded_privkey(node_privkey: int, path_key: Point) -> int:
    return node_privkey * blinding_tweak(sphinx.ecdh(node_privkey, path_key)) % N


def aggregate_payinfo(relays: Sequence[Tuple[int, int, int]]) -> Tuple[int, int, int]:
    """Total (fee_base_msat, fee_proportional_millionths, cltv_expiry_delta) of
    a blinded path from the hops' payment_relay (cltv_delta, ppm, base),
    folded from the last forwarding hop backwards, rounding fees up so the
    sender never underpays any hop."""
    base, ppm, cltv = 0, 0, 0
    for delta, p, b in reversed(relays):
        base = -(-(b * 1_000_000 + base * (1_000_000 + p)) // 1_000_000)
        ppm = -(-((ppm + p) * 1_000_000 + ppm * p) // 1_000_000)
        cltv += delta
    return base, ppm, cltv


# ---------------------------------------------------------------- onion messages

ONION_MESSAGE_TYPE = 513


def encode_onion_message(path_key: Point, packet: sphinx.OnionPacket) -> bytes:
    """Lightning message onion_message: type 513, path_key, u16 len, onion packet."""
    raw = packet.serialize()
    return ONION_MESSAGE_TYPE.to_bytes(2, "big") + path_key.sec() + len(raw).to_bytes(2, "big") + raw


def decode_onion_message(msg: bytes) -> Tuple[Point, sphinx.OnionPacket]:
    if len(msg) < 37 or int.from_bytes(msg[:2], "big") != ONION_MESSAGE_TYPE:
        raise ValueError("not an onion_message")
    n = int.from_bytes(msg[35:37], "big")
    if len(msg) != 37 + n:
        raise ValueError("onion_message length mismatch")
    return Point.parse(msg[2:35]), sphinx.OnionPacket.parse(msg[37:], n - 66)


@dataclass
class ReceivedOnionMessage:
    payload: tlv.TlvStream                 # onionmsg_tlv, type 4 is encrypted_recipient_data
    unblinded: Unblinded
    next_node_id: Optional[bytes]
    next_message: Optional[bytes]          # None when we are the final recipient


def process_onion_message(node_privkey: int, msg: bytes) -> ReceivedOnionMessage:
    """What one node does with an incoming onion_message (BOLT 4 "Onion Messages")."""
    path_key, packet = decode_onion_message(msg)
    peeled = sphinx.peel_onion(packet, blinded_privkey(node_privkey, path_key))
    payload = tlv.decode_tlv_stream(peeled.payload, {2: bytes, 4: bytes})
    erd = payload.records.get(4)
    if erd is None:
        raise ValueError("onion message hop without encrypted_recipient_data")
    u = unblind(node_privkey, path_key, erd)
    if peeled.next_packet is None:
        return ReceivedOnionMessage(payload, u, None, None)
    if u.decoded.next_node_id is None and u.decoded.short_channel_id is None:
        raise ValueError("intermediate hop without next_node_id")
    return ReceivedOnionMessage(payload, u, u.decoded.next_node_id,
                                encode_onion_message(u.next_path_key, peeled.next_packet))
