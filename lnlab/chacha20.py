"""ChaCha20 stream cipher (RFC 8439), written from the RFC.

State is 16 little-endian 32-bit words:
  constants "expand 32-byte k" | 8 key words | block counter | 3 nonce words
A block runs 20 rounds (10 column + diagonal double rounds) and adds the
input state back. Encryption XORs the plaintext with consecutive blocks.

Lightning uses ChaCha20 with a zero nonce and counter 0 as a pseudo-random
stream generator: stream(key, n) = ChaCha20(key, 0, 0^12, 0^n).
"""

import struct

_CONST = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)  # "expand 32-byte k"
_M = 0xFFFFFFFF


def _rotl(v: int, c: int) -> int:
    return ((v << c) & _M) | (v >> (32 - c))


def _quarter(s, a, b, c, d) -> None:
    s[a] = (s[a] + s[b]) & _M
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & _M
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & _M
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & _M
    s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """One 64-byte keystream block (RFC 8439 section 2.3)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and a 12-byte nonce")
    state = list(_CONST) + list(struct.unpack("<8I", key)) + [counter & _M] + list(struct.unpack("<3I", nonce))
    w = state[:]
    for _ in range(10):
        _quarter(w, 0, 4, 8, 12)
        _quarter(w, 1, 5, 9, 13)
        _quarter(w, 2, 6, 10, 14)
        _quarter(w, 3, 7, 11, 15)
        _quarter(w, 0, 5, 10, 15)
        _quarter(w, 1, 6, 11, 12)
        _quarter(w, 2, 7, 8, 13)
        _quarter(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + state[i]) & _M for i in range(16)))


def chacha20_encrypt(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    """Encrypt or decrypt (same operation) data (RFC 8439 section 2.4)."""
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        block = chacha20_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        n = len(chunk)
        x = int.from_bytes(chunk, "little") ^ int.from_bytes(block[:n], "little")
        out[i:i + n] = x.to_bytes(n, "little")
    return bytes(out)


def chacha20_stream(key: bytes, length: int) -> bytes:
    """Keystream bytes with zero nonce and counter 0 (BOLT 4 generateCipherStream)."""
    out = bytearray()
    nonce = bytes(12)
    counter = 0
    while len(out) < length:
        out += chacha20_block(key, counter, nonce)
        counter += 1
    return bytes(out[:length])


def xor(a: bytes, b: bytes) -> bytes:
    """XOR two byte strings; result has the length of the shorter one."""
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")


# ---------------------------------------------------------------- Poly1305 and the AEAD

_P1305 = (1 << 130) - 5


def poly1305(key: bytes, msg: bytes) -> bytes:
    """One-time authenticator (RFC 8439 section 2.5). key = r || s, 16 bytes each."""
    if len(key) != 32:
        raise ValueError("Poly1305 key must be 32 bytes")
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:], "little")
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i:i + 16] + b"\x01"
        acc = (acc + int.from_bytes(block, "little")) * r % _P1305
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return bytes(-len(b) % 16)


def _aead_tag(key: bytes, nonce: bytes, aad: bytes, ct: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    mac_data = (aad + _pad16(aad) + ct + _pad16(ct)
                + len(aad).to_bytes(8, "little") + len(ct).to_bytes(8, "little"))
    return poly1305(otk, mac_data)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """ChaCha20-Poly1305 (RFC 8439 section 2.8): ciphertext || 16-byte tag."""
    ct = chacha20_encrypt(key, 1, nonce, plaintext)
    return ct + _aead_tag(key, nonce, aad, ct)


def aead_decrypt(key: bytes, nonce: bytes, data: bytes, aad: bytes = b"") -> bytes:
    import hmac
    if len(data) < 16:
        raise ValueError("ciphertext shorter than the tag")
    ct, tag = data[:-16], data[-16:]
    if not hmac.compare_digest(_aead_tag(key, nonce, aad, ct), tag):
        raise ValueError("Poly1305 tag mismatch")
    return chacha20_encrypt(key, 1, nonce, ct)
