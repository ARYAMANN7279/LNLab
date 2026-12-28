"""BOLT 3 key derivation and per-commitment secrets (shachain).

  per_commitment_point = per_commitment_secret * G
  pubkey   = basepoint + SHA256(per_commitment_point || basepoint) * G
  privkey  = basepoint_secret + SHA256(per_commitment_point || basepoint)
  revocationpubkey = revocation_basepoint * SHA256(revocation_basepoint || pcp)
                   + pcp * SHA256(pcp || revocation_basepoint)
  revocationprivkey = rb_secret * SHA256(rb || pcp) + pcs * SHA256(pcp || rb)

Neither side alone knows the revocation private key: the remote holds the
revocation basepoint secret, the local holds the per-commitment secret and
reveals it only when it revokes that commitment.

Shachain: secret I is derived from the seed by flipping bit B and hashing,
for each set bit B of I from 47 down to 0. A receiver can store all
(up to 2^48) old secrets in 49 slots, because a secret whose index ends in
k zero bits lets you derive every index that shares its upper bits.
"""

from typing import List, Optional, Tuple

from keyforge.hashes import sha256
from keyforge.secp256k1 import N, Point, g_mul, lin_comb

MAX_INDEX = (1 << 48) - 1


def _h(a: Point, b: Point) -> int:
    return int.from_bytes(sha256(a.sec() + b.sec()), "big")


def per_commitment_point(secret: bytes) -> Point:
    return g_mul(int.from_bytes(secret, "big"))


def derive_pubkey(basepoint: Point, pcp: Point) -> Point:
    return basepoint + g_mul(_h(pcp, basepoint))


def derive_privkey(base_secret: int, pcp: Point) -> int:
    basepoint = g_mul(base_secret)
    return (base_secret + _h(pcp, basepoint)) % N


def derive_revocation_pubkey(revocation_basepoint: Point, pcp: Point) -> Point:
    return lin_comb(_h(revocation_basepoint, pcp), revocation_basepoint, _h(pcp, revocation_basepoint), pcp)


def derive_revocation_privkey(revocation_base_secret: int, per_commitment_secret: int) -> int:
    rb = g_mul(revocation_base_secret)
    pcp = g_mul(per_commitment_secret)
    return (revocation_base_secret * _h(rb, pcp) + per_commitment_secret * _h(pcp, rb)) % N


# ---------------------------------------------------------------- shachain

def _flip(p: bytearray, b: int) -> None:
    p[b // 8] ^= 1 << (b % 8)


def derive_secret(base: bytes, bits: int, index: int) -> bytes:
    """derive_secret(base, bits, I) from BOLT 3."""
    p = bytearray(base)
    for b in range(bits - 1, -1, -1):
        if index >> b & 1:
            _flip(p, b)
            p = bytearray(sha256(bytes(p)))
    return bytes(p)


def generate_from_seed(seed: bytes, index: int) -> bytes:
    return derive_secret(seed, 48, index)


def where_to_put_secret(index: int) -> int:
    """Count trailing zero bits (48 for index 0)."""
    for b in range(48):
        if index >> b & 1:
            return b
    return 48


class ShachainError(ValueError):
    pass


class ShachainStore:
    """Receiver side compact storage: at most 49 (index, secret) entries."""

    def __init__(self) -> None:
        self.known: List[Optional[Tuple[int, bytes]]] = [None] * 49

    def insert_secret(self, secret: bytes, index: int) -> None:
        pos = where_to_put_secret(index)
        for b in range(pos):
            entry = self.known[b]
            if entry is not None and derive_secret(secret, pos, entry[0]) != entry[1]:
                raise ShachainError(f"secret for index {index} does not derive older secrets")
        self.known[pos] = (index, secret)

    def get_secret(self, index: int) -> bytes:
        for b, entry in enumerate(self.known):
            if entry is None:
                continue
            mask = ~((1 << b) - 1) & MAX_INDEX
            if index & mask == entry[0]:
                return derive_secret(entry[1], b, index)
        raise ShachainError(f"index {index} not received yet")

    def stored(self) -> int:
        return sum(e is not None for e in self.known)
