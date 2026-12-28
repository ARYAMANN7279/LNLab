"""Script building and every BOLT 3 witness script.

Scripts are byte strings. push() picks the smallest standard push, num()
encodes small numbers the way Bitcoin Core's CScript << int does (OP_0,
OP_1..OP_16, else a minimal little-endian push).
"""

from keyforge.hashes import hash160, ripemd160, sha256

OP_0 = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_1 = 0x51
OP_16 = 0x60
OP_NOTIF = 0x64
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_DROP = 0x75
OP_IFDUP = 0x73
OP_DUP = 0x76
OP_SWAP = 0x7C
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKMULTISIG = 0xAE
OP_CHECKLOCKTIMEVERIFY = 0xB1
OP_CHECKSEQUENCEVERIFY = 0xB2


def push(data: bytes) -> bytes:
    n = len(data)
    if n < OP_PUSHDATA1:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    return bytes([OP_PUSHDATA2]) + n.to_bytes(2, "little") + data


def num(n: int) -> bytes:
    """Minimal script number push."""
    if n == 0:
        return bytes([OP_0])
    if 1 <= n <= 16:
        return bytes([OP_1 + n - 1])
    neg = n < 0
    v = abs(n)
    out = bytearray()
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0)
    elif neg:
        out[-1] |= 0x80
    return push(bytes(out))


def p2wsh(witness_script: bytes) -> bytes:
    return bytes([OP_0, 32]) + sha256(witness_script)


def p2wpkh(pubkey: bytes) -> bytes:
    return bytes([OP_0, 20]) + hash160(pubkey)


def p2pkh(pubkey: bytes) -> bytes:
    return bytes([OP_DUP, OP_HASH160, 20]) + hash160(pubkey) + bytes([OP_EQUALVERIFY, OP_CHECKSIG])


# ---------------------------------------------------------------- BOLT 3

def funding_script(pubkey_a: bytes, pubkey_b: bytes) -> bytes:
    """2 <lesser pubkey> <greater pubkey> 2 OP_CHECKMULTISIG."""
    k1, k2 = sorted((pubkey_a, pubkey_b))
    return num(2) + push(k1) + push(k2) + num(2) + bytes([OP_CHECKMULTISIG])


def to_local_script(revocation_pubkey: bytes, to_self_delay: int, local_delayed_pubkey: bytes) -> bytes:
    """Delayed output for the commitment owner; also the HTLC tx output."""
    return (bytes([OP_IF]) + push(revocation_pubkey) + bytes([OP_ELSE]) + num(to_self_delay)
            + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + push(local_delayed_pubkey)
            + bytes([OP_ENDIF, OP_CHECKSIG]))


def to_remote_anchor_script(remote_pubkey: bytes) -> bytes:
    """option_anchors to_remote: <remotepubkey> OP_CHECKSIGVERIFY 1 OP_CSV."""
    return push(remote_pubkey) + bytes([OP_CHECKSIGVERIFY]) + num(1) + bytes([OP_CHECKSEQUENCEVERIFY])


def anchor_script(funding_pubkey: bytes) -> bytes:
    """<funding_pubkey> OP_CHECKSIG OP_IFDUP OP_NOTIF OP_16 OP_CSV OP_ENDIF."""
    return push(funding_pubkey) + bytes([OP_CHECKSIG, OP_IFDUP, OP_NOTIF, OP_16,
                                         OP_CHECKSEQUENCEVERIFY, OP_ENDIF])


def offered_htlc_script(revocation_pubkey: bytes, local_htlc_pubkey: bytes, remote_htlc_pubkey: bytes,
                        payment_hash: bytes, anchors: bool = False) -> bytes:
    s = (bytes([OP_DUP, OP_HASH160]) + push(hash160(revocation_pubkey)) + bytes([OP_EQUAL, OP_IF, OP_CHECKSIG, OP_ELSE])
         + push(remote_htlc_pubkey) + bytes([OP_SWAP, OP_SIZE]) + num(32) + bytes([OP_EQUAL, OP_NOTIF, OP_DROP])
         + num(2) + bytes([OP_SWAP]) + push(local_htlc_pubkey) + num(2) + bytes([OP_CHECKMULTISIG, OP_ELSE, OP_HASH160])
         + push(ripemd160(payment_hash)) + bytes([OP_EQUALVERIFY, OP_CHECKSIG, OP_ENDIF]))
    if anchors:
        s += num(1) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
    return s + bytes([OP_ENDIF])


def received_htlc_script(revocation_pubkey: bytes, local_htlc_pubkey: bytes, remote_htlc_pubkey: bytes,
                         payment_hash: bytes, cltv_expiry: int, anchors: bool = False) -> bytes:
    s = (bytes([OP_DUP, OP_HASH160]) + push(hash160(revocation_pubkey)) + bytes([OP_EQUAL, OP_IF, OP_CHECKSIG, OP_ELSE])
         + push(remote_htlc_pubkey) + bytes([OP_SWAP, OP_SIZE]) + num(32) + bytes([OP_EQUAL, OP_IF, OP_HASH160])
         + push(ripemd160(payment_hash)) + bytes([OP_EQUALVERIFY]) + num(2) + bytes([OP_SWAP]) + push(local_htlc_pubkey)
         + num(2) + bytes([OP_CHECKMULTISIG, OP_ELSE, OP_DROP]) + num(cltv_expiry)
         + bytes([OP_CHECKLOCKTIMEVERIFY, OP_DROP, OP_CHECKSIG, OP_ENDIF]))
    if anchors:
        s += num(1) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
    return s + bytes([OP_ENDIF])
