"""ECDSA public key recovery and recoverable signatures on secp256k1.

An ECDSA signature (r, s) on hash z proves knowledge of the key d for
Q = d*G. Given (r, s) and z, Q can be computed back:

  R is a curve point with R.x = r (+ N for the rare case r + N < P),
  and s*R = z*G + r*Q, so Q = r^-1 * (s*R - z*G).

Two y values (and possibly two x values) fit, so the signer adds a
recovery id: bit 0 = parity of R.y, bit 1 = whether R.x was r + N.
BOLT 11 invoices carry this 65-byte form (r || s || recid) so the payee's
node id never has to be written into the invoice.

Builds only on keyforge's curve code. Not constant time: test keys only.
"""

from typing import Optional, Tuple

from keyforge import ecdsa
from keyforge.secp256k1 import G, N, P, Point, g_mul, lift_x, lin_comb


class RecoveryError(ValueError):
    pass


def recover_pubkey(msg32: bytes, r: int, s: int, recid: int) -> Point:
    """Return Q such that (r, s) is a valid signature by Q on msg32.

    Accepts both low-S and high-S signatures (BOLT 11 requires recovery to
    accept both). Raises RecoveryError if no point can be recovered.
    """
    if not 0 <= recid <= 3:
        raise RecoveryError("recovery id must be 0..3")
    if not (1 <= r < N and 1 <= s < N):
        raise RecoveryError("r or s out of range")
    x = r + (recid >> 1) * N
    if x >= P:
        raise RecoveryError("R.x out of field range")
    R = lift_x(x)
    if R is None:
        raise RecoveryError("r is not the x coordinate of a curve point")
    if (R.y & 1) != (recid & 1):
        R = -R
    z = int.from_bytes(msg32, "big") % N
    rinv = pow(r, -1, N)
    Q = lin_comb((-z * rinv) % N, G, (s * rinv) % N, R)
    if Q.is_infinity:
        raise RecoveryError("recovered the point at infinity")
    return Q


def sign_recoverable(seckey: int, msg32: bytes) -> Tuple[int, int, int]:
    """RFC 6979 low-S signature plus the recovery id that gives back our key.

    keyforge.ecdsa.sign does not expose the nonce point, so the id is found
    by trying the (at most four) candidates. This costs a few point
    multiplications and keeps keyforge untouched.
    """
    r, s = ecdsa.sign(seckey, msg32)
    pub = g_mul(seckey)
    for recid in range(4):
        try:
            if recover_pubkey(msg32, r, s, recid) == pub:
                return r, s, recid
        except RecoveryError:
            continue
    raise RecoveryError("no recovery id matches (should not happen)")


def compact_to_rs(sig64: bytes) -> Tuple[int, int]:
    if len(sig64) != 64:
        raise ValueError("compact signature must be 64 bytes")
    return int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")


def rs_to_compact(r: int, s: int) -> bytes:
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_compact(pub: Point, msg32: bytes, sig64: bytes, require_low_s: bool = False) -> bool:
    r, s = compact_to_rs(sig64)
    if require_low_s and not ecdsa.is_low_s(s):
        return False
    return ecdsa.verify(pub, msg32, r, s)


def maybe_recover(msg32: bytes, sig64: bytes, recid: int) -> Optional[Point]:
    try:
        r, s = compact_to_rs(sig64)
        return recover_pubkey(msg32, r, s, recid)
    except (RecoveryError, ValueError):
        return None
