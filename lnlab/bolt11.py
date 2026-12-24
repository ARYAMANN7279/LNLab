"""BOLT 11 Lightning invoices: decode, validate, build and sign.

Layout of an invoice string (bech32, no 90 char limit):

  hrp   = "ln" + currency ("bc", "tb", "tbs", "bcrt") + optional amount
          (digits + optional multiplier m/u/n/p, unit is bitcoin)
  data  = timestamp (7 groups of 5 bits = 35 bits)
          tagged fields: type (5 bits) | data_length (10 bits) | data
          signature: 104 groups = 65 bytes (r || s || recovery id)

The signature covers sha256(hrp as utf-8 || data without signature, as
bytes, zero padded to a byte boundary). If there is no `n` field the payee
node id is recovered from the signature.

Every tag keeps its raw 5-bit groups, so an invoice re-encodes to exactly the
same string (including unknown fields that readers must skip).
"""

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from keyforge import base58, bech32
from keyforge.hashes import sha256
from keyforge.secp256k1 import Point, g_mul

from . import recovery

CHARSET = bech32.CHARSET
TAG = {c: CHARSET.index(c) for c in "psdmnhxcfr9"}
TAG_NAME = {v: k for k, v in TAG.items()}

DEFAULT_EXPIRY = 3600
DEFAULT_MIN_FINAL_CLTV = 18

# currency prefix -> (segwit hrp, p2pkh version, p2sh version)
CURRENCIES = {
    "bc": ("bc", 0x00, 0x05),
    "tb": ("tb", 0x6F, 0xC4),
    "tbs": ("tb", 0x6F, 0xC4),
    "bcrt": ("bcrt", 0x6F, 0xC4),
}
_HRP_RE = re.compile(r"^ln(bcrt|tbs|bc|tb)(\d*)([munp]?)$")

MSAT_PER_BTC = 10 ** 11
_MULT = {"": MSAT_PER_BTC, "m": 10 ** 8, "u": 10 ** 5, "n": 10 ** 2}

# Even bits of every feature named in BOLT 9 (the odd bit is even + 1).
KNOWN_FEATURES = {
    0: "option_data_loss_protect", 4: "option_upfront_shutdown_script",
    6: "gossip_queries", 8: "var_onion_optin", 10: "gossip_queries_ex",
    12: "option_static_remotekey", 14: "payment_secret", 16: "basic_mpp",
    18: "option_support_large_channel", 22: "option_anchors",
    24: "option_route_blinding", 26: "option_shutdown_anysegwit",
    28: "option_dual_fund", 34: "option_quiesce", 36: "option_attribution_data",
    38: "option_onion_messages", 40: "zero_fee_commitments",
    42: "option_provide_storage", 44: "option_channel_type",
    46: "option_scid_alias", 48: "option_payment_metadata",
    50: "option_zeroconf", 60: "option_simple_close", 62: "option_splice",
    66: "option_onion_messages_only_channels",
}
# feature -> feature it depends on (only those that can appear in invoices)
FEATURE_DEPENDS = {16: 14}


class InvoiceError(ValueError):
    """Any reason to reject an invoice ("MUST fail the payment")."""


# ---------------------------------------------------------------- helpers

def groups_to_bytes(groups: Sequence[int]) -> bytes:
    """5-bit groups to bytes, dropping the trailing pad bits."""
    nbits = len(groups) * 5
    acc = 0
    for g in groups:
        acc = acc << 5 | g
    nbytes = nbits // 8
    return (acc >> (nbits - nbytes * 8)).to_bytes(nbytes, "big")


def bytes_to_groups(data: bytes) -> List[int]:
    return bech32.convertbits(data, 8, 5, pad=True)


def groups_to_int(groups: Sequence[int]) -> int:
    v = 0
    for g in groups:
        v = v << 5 | g
    return v


def int_to_groups(v: int) -> List[int]:
    """Minimal big-endian 5-bit groups (no leading zero group). 0 -> []."""
    out = []
    while v:
        out.append(v & 31)
        v >>= 5
    return out[::-1]


def check_bolt1_utf8(raw: bytes) -> str:
    """UTF-8 check from BOLT 1 'Unicode characters validation'."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise InvoiceError("description is not valid UTF-8") from None
    for ch in text:
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
            raise InvoiceError(f"description has forbidden character U+{ord(ch):04X}")
    return text


def amount_to_hrp(msat: Optional[int]) -> str:
    """Shortest amount string (largest multiplier that keeps an integer)."""
    if msat is None:
        return ""
    if msat <= 0:
        raise InvoiceError("amount must be positive")
    for mult in ("", "m", "u", "n"):
        if msat % _MULT[mult] == 0:
            return f"{msat // _MULT[mult]}{mult}"
    return f"{msat * 10}p"


def hrp_to_amount(digits: str, mult: str) -> Optional[int]:
    if digits == "":
        if mult:
            raise InvoiceError("multiplier without amount")
        return None
    n = int(digits)
    if n == 0:
        raise InvoiceError("amount must be positive")
    if mult == "p":
        if n % 10:
            raise InvoiceError("sub-millisatoshi precision with p multiplier")
        return n // 10
    return n * _MULT[mult]


# ---------------------------------------------------------------- field types

@dataclass
class RouteHint:
    pubkey: bytes
    short_channel_id: int
    fee_base_msat: int
    fee_proportional_millionths: int
    cltv_expiry_delta: int

    def to_bytes(self) -> bytes:
        return (self.pubkey + self.short_channel_id.to_bytes(8, "big")
                + self.fee_base_msat.to_bytes(4, "big")
                + self.fee_proportional_millionths.to_bytes(4, "big")
                + self.cltv_expiry_delta.to_bytes(2, "big"))

    @classmethod
    def parse_all(cls, raw: bytes) -> List["RouteHint"]:
        if not raw or len(raw) % 51:
            raise InvoiceError("r field length is not a multiple of 51 bytes")
        hops = []
        for i in range(0, len(raw), 51):
            b = raw[i:i + 51]
            Point.parse(b[:33])  # must be a valid node id
            hops.append(cls(b[:33], int.from_bytes(b[33:41], "big"),
                            int.from_bytes(b[41:45], "big"),
                            int.from_bytes(b[45:49], "big"),
                            int.from_bytes(b[49:51], "big")))
        return hops


@dataclass
class Fallback:
    version: int
    program: bytes
    address: str


@dataclass
class Tag:
    letter: str          # "p", "s", ... or "?<n>" for unknown types
    groups: List[int]    # raw data, exactly as encoded
    value: object = None

    @property
    def type(self) -> int:
        return TAG[self.letter] if self.letter in TAG else int(self.letter[1:])


def _fallback_address(currency: str, version: int, program: bytes) -> str:
    seg_hrp, pkh, sh = CURRENCIES[currency]
    if version == 17:
        if len(program) != 20:
            raise InvoiceError("P2PKH fallback must be 20 bytes")
        return base58.encode_check(bytes([pkh]) + program)
    if version == 18:
        if len(program) != 20:
            raise InvoiceError("P2SH fallback must be 20 bytes")
        return base58.encode_check(bytes([sh]) + program)
    try:
        return bech32.encode_segwit(seg_hrp, version, program)
    except ValueError as e:
        raise InvoiceError(f"bad witness fallback: {e}") from None


def make_tag(letter: str, value, currency: str = "bc") -> Tag:
    """Build a tag from a Python value (used by the encoder)."""
    if letter in ("p", "s", "h"):
        if len(value) != 32:
            raise InvoiceError(f"{letter} must be 32 bytes")
        groups = bytes_to_groups(value)
    elif letter == "n":
        Point.parse(value)
        groups = bytes_to_groups(value)
    elif letter == "d":
        check_bolt1_utf8(value.encode("utf-8"))
        groups = bytes_to_groups(value.encode("utf-8"))
    elif letter == "m":
        groups = bytes_to_groups(value)
    elif letter in ("x", "c"):
        groups = int_to_groups(value)
    elif letter == "9":
        groups = int_to_groups(sum(1 << b for b in set(value)))
        value = sorted(set(value))
    elif letter == "f":
        version, program = value
        _fallback_address(currency, version, program)
        groups = [version] + bytes_to_groups(program)
        value = Fallback(version, program, _fallback_address(currency, version, program))
    elif letter == "r":
        groups = bytes_to_groups(b"".join(h.to_bytes() for h in value))
    else:
        raise InvoiceError(f"unknown tag {letter}")
    if len(groups) >= 1024:
        raise InvoiceError("tagged field too long (max 1023 groups)")
    return Tag(letter, groups, value)


def parse_tag(ftype: int, groups: List[int], currency: str) -> Optional[Tag]:
    """Decode one tagged field. Returns None for fields readers must skip."""
    letter = TAG_NAME.get(ftype)
    if letter is None:
        return Tag(f"?{ftype}", groups, None)   # unknown type: keep raw, ignore
    if letter in ("p", "s", "h"):
        if len(groups) != 52:
            raise InvoiceError(f"{letter} field must have data_length 52")
        return Tag(letter, groups, groups_to_bytes(groups))
    if letter == "n":
        if len(groups) != 53:
            raise InvoiceError("n field must have data_length 53")
        raw = groups_to_bytes(groups)
        try:
            Point.parse(raw)
        except ValueError:
            raise InvoiceError("n field is not a valid public key") from None
        return Tag(letter, groups, raw)
    if letter == "d":
        return Tag(letter, groups, check_bolt1_utf8(groups_to_bytes(groups)))
    if letter == "m":
        return Tag(letter, groups, groups_to_bytes(groups))
    if letter in ("x", "c", "9"):
        if groups and groups[0] == 0:
            raise InvoiceError(f"{letter} field is not minimally encoded")
        v = groups_to_int(groups)
        if letter == "9":
            return Tag(letter, groups, [b for b in range(v.bit_length()) if v >> b & 1])
        return Tag(letter, groups, v)
    if letter == "f":
        if not groups:
            raise InvoiceError("empty f field")
        version = groups[0]
        if version > 18:
            return Tag("f", groups, None)       # unknown version: skip
        program = groups_to_bytes(groups[1:])
        return Tag(letter, groups, Fallback(version, program, _fallback_address(currency, version, program)))
    if letter == "r":
        return Tag(letter, groups, RouteHint.parse_all(groups_to_bytes(groups)))
    raise AssertionError(letter)


# ---------------------------------------------------------------- invoice

@dataclass
class Invoice:
    currency: str
    amount_msat: Optional[int]
    timestamp: int
    tags: List[Tag] = field(default_factory=list)
    signature: bytes = b""      # 64 bytes r || s
    recovery_id: int = 0
    payee: bytes = b""          # 33-byte node id (from n or recovered)
    payee_recovered: bool = False

    # --- convenience accessors -----------------------------------------
    def _one(self, letter: str):
        for t in self.tags:
            if t.letter == letter and t.value is not None:
                return t.value
        return None

    @property
    def hrp(self) -> str:
        return "ln" + self.currency + amount_to_hrp(self.amount_msat)

    @property
    def payment_hash(self) -> bytes:
        return self._one("p")

    @property
    def payment_secret(self) -> bytes:
        return self._one("s")

    @property
    def description(self) -> Optional[str]:
        return self._one("d")

    @property
    def description_hash(self) -> Optional[bytes]:
        return self._one("h")

    @property
    def metadata(self) -> Optional[bytes]:
        return self._one("m")

    @property
    def expiry(self) -> int:
        v = self._one("x")
        return DEFAULT_EXPIRY if v is None else v

    @property
    def min_final_cltv_expiry(self) -> int:
        v = self._one("c")
        return DEFAULT_MIN_FINAL_CLTV if v is None else v

    @property
    def features(self) -> List[int]:
        return self._one("9") or []

    @property
    def fallbacks(self) -> List[Fallback]:
        return [t.value for t in self.tags if t.letter == "f" and t.value is not None]

    @property
    def route_hints(self) -> List[List[RouteHint]]:
        return [t.value for t in self.tags if t.letter == "r"]

    def is_expired(self, now: int) -> bool:
        return now >= self.timestamp + self.expiry

    def feature_names(self) -> List[str]:
        out = []
        for b in self.features:
            name = KNOWN_FEATURES.get(b & ~1)
            out.append(f"{name or 'unknown'}({b}, {'optional' if b & 1 else 'required'})")
        return out

    # --- encoding ------------------------------------------------------
    def data_groups(self) -> List[int]:
        if not 0 <= self.timestamp < 1 << 35:
            raise InvoiceError("timestamp out of range")
        out = [(self.timestamp >> (5 * i)) & 31 for i in range(6, -1, -1)]
        for t in self.tags:
            n = len(t.groups)
            out += [t.type, n >> 5, n & 31] + list(t.groups)
        return out

    def signing_message(self) -> bytes:
        return self.hrp.encode("utf-8") + groups_to_bytes_padded(self.data_groups())

    def sign(self, seckey: int) -> "Invoice":
        r, s, recid = recovery.sign_recoverable(seckey, sha256(self.signing_message()))
        self.signature = recovery.rs_to_compact(r, s)
        self.recovery_id = recid
        self.payee = g_mul(seckey).sec()
        return self

    def encode(self) -> str:
        if len(self.signature) != 64:
            raise InvoiceError("invoice is not signed")
        sig_groups = bytes_to_groups(self.signature + bytes([self.recovery_id]))
        return bech32.encode(self.hrp, self.data_groups() + sig_groups, bech32.BECH32)

    def to_dict(self) -> dict:
        return {
            "currency": self.currency,
            "amount_msat": self.amount_msat,
            "timestamp": self.timestamp,
            "expiry": self.expiry,
            "min_final_cltv_expiry": self.min_final_cltv_expiry,
            "payment_hash": _hex(self.payment_hash),
            "payment_secret": _hex(self.payment_secret),
            "description": self.description,
            "description_hash": _hex(self.description_hash),
            "metadata": _hex(self.metadata),
            "payee": self.payee.hex(),
            "payee_recovered": self.payee_recovered,
            "features": self.feature_names(),
            "fallbacks": [{"version": f.version, "address": f.address} for f in self.fallbacks],
            "route_hints": [[{"pubkey": h.pubkey.hex(), "short_channel_id": _scid(h.short_channel_id),
                              "fee_base_msat": h.fee_base_msat,
                              "fee_proportional_millionths": h.fee_proportional_millionths,
                              "cltv_expiry_delta": h.cltv_expiry_delta} for h in route]
                            for route in self.route_hints],
            "unknown_fields": [t.type for t in self.tags if t.letter.startswith("?")],
            "signature": self.signature.hex(),
            "recovery_id": self.recovery_id,
        }


def groups_to_bytes_padded(groups: Sequence[int]) -> bytes:
    return bytes(bech32.convertbits(groups, 5, 8, pad=True))


def _hex(b: Optional[bytes]) -> Optional[str]:
    return None if b is None else b.hex()


def _scid(v: int) -> str:
    return f"{v >> 40}x{(v >> 16) & 0xFFFFFF}x{v & 0xFFFF}"


# ---------------------------------------------------------------- decode

def parse(invoice: str) -> Invoice:
    """Bech32, hrp and tagged-field parsing only (no field rules, no signature)."""
    s = invoice.strip()
    if s.lower().startswith("lightning:"):
        s = s[10:]
    try:
        hrp, data, spec = bech32.decode(s, max_len=len(s))
    except ValueError as e:
        raise InvoiceError(f"bech32: {e}") from None
    if spec != bech32.BECH32:
        raise InvoiceError("invoices use bech32, not bech32m")
    m = _HRP_RE.match(hrp)
    if not m:
        raise InvoiceError(f"bad human-readable part {hrp!r} (unknown currency or multiplier)")
    currency, digits, mult = m.groups()
    amount = hrp_to_amount(digits, mult)
    if len(data) < 7 + 104:
        raise InvoiceError("too short to hold a timestamp and a signature")

    body, sig_groups = data[:-104], data[-104:]
    inv = Invoice(currency, amount, groups_to_int(body[:7]))
    pos = 7
    while pos < len(body):
        if pos + 3 > len(body):
            raise InvoiceError("truncated tagged field header")
        ftype = body[pos]
        length = body[pos + 1] << 5 | body[pos + 2]
        pos += 3
        if pos + length > len(body):
            raise InvoiceError("tagged field runs past the signature")
        inv.tags.append(parse_tag(ftype, list(body[pos:pos + length]), currency))
        pos += length
    raw_sig = groups_to_bytes(sig_groups)
    inv.signature, inv.recovery_id = raw_sig[:64], raw_sig[64]
    if inv.recovery_id > 3:
        raise InvoiceError("recovery id must be 0..3")
    return inv


def validate_fields(inv: Invoice) -> None:
    """Reader rules on field counts and feature bits."""
    counts = {}
    for t in inv.tags:
        counts[t.letter] = counts.get(t.letter, 0) + 1
    if counts.get("p", 0) != 1:
        raise InvoiceError("need exactly one p (payment_hash) field")
    if counts.get("s", 0) != 1:
        raise InvoiceError("need exactly one s (payment_secret) field")
    if counts.get("d", 0) + counts.get("h", 0) != 1:
        raise InvoiceError("need exactly one of d or h")
    for single in ("n", "x", "c", "9", "m"):
        if counts.get(single, 0) > 1:
            raise InvoiceError(f"more than one {single} field")
    feats = set(inv.features)
    for b in feats:
        if b % 2 == 0 and b not in KNOWN_FEATURES:
            raise InvoiceError(f"unknown required feature bit {b}")
    for f, dep in FEATURE_DEPENDS.items():
        if feats & {f, f + 1} and not feats & {dep, dep + 1}:
            raise InvoiceError(f"feature {f} needs feature {dep}")


def verify_signature(inv: Invoice) -> None:
    """With n: verify against n and demand low S. Without n: recover the
    payee (high S accepted). Sets inv.payee."""
    msg = sha256(inv.signing_message())
    n = inv._one("n")
    if n is not None:
        if not recovery.verify_compact(Point.parse(n), msg, inv.signature, require_low_s=True):
            raise InvoiceError("signature does not match n field (or is high-S)")
        inv.payee = n
        inv.payee_recovered = False
    else:
        pub = recovery.maybe_recover(msg, inv.signature, inv.recovery_id)
        if pub is None:
            raise InvoiceError("signature is not recoverable")
        inv.payee = pub.sec()
        inv.payee_recovered = True


def decode(invoice: str, check_signature: bool = True) -> Invoice:
    """Parse and fully validate an invoice. Raises InvoiceError."""
    inv = parse(invoice)
    validate_fields(inv)
    if check_signature:
        verify_signature(inv)
    return inv


# ---------------------------------------------------------------- build

FieldValue = Union[bytes, str, int, Tuple[int, bytes], List[RouteHint], Iterable[int]]


def build(currency: str, amount_msat: Optional[int], timestamp: int,
          fields: Sequence[Tuple[str, FieldValue]], seckey: int) -> str:
    """Create and sign an invoice. `fields` is an ordered list like
    [("p", hash32), ("s", secret32), ("d", "coffee"), ("x", 60), ("9", [8, 14])].
    """
    if currency not in CURRENCIES:
        raise InvoiceError(f"unknown currency {currency}")
    inv = Invoice(currency, amount_msat, timestamp,
                  [make_tag(letter, value, currency) for letter, value in fields])
    inv.sign(seckey)
    text = inv.encode()
    decode(text)  # self check: everything we write must pass our own reader
    return text
