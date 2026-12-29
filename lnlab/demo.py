"""A 3-hop payment, end to end, printed step by step.

Alice pays Dave through Bob and Carol:  Alice -> Bob -> Carol -> Dave

  1. Dave creates and signs a BOLT 11 invoice.
  2. Alice decodes it, recovers Dave's node id, and computes the route
     amounts and CLTVs from each hop's fee policy.
  3. Alice builds a Sphinx onion with one TLV payload per hop.
  4. Bob, Carol and Dave each peel their layer and check the HTLC against
     their payload.
  5. First attempt: Carol's channel to Dave lacks liquidity, so she returns
     temporary_channel_failure. Bob wraps the error, Alice unwraps it and
     attributes it to Carol (and checks the attribution data hold times).
  6. Second attempt with a fresh session key: Carol now forwards, Dave
     accepts and reveals the preimage.

All keys are derived from fixed labels: test keys only, never real funds.
"""

from dataclasses import dataclass
from typing import Callable, List, Optional

from keyforge.hashes import sha256
from keyforge.secp256k1 import N, Point, g_mul

from . import bolt11, failure, sphinx, tlv


def test_key(label: str) -> int:
    return int.from_bytes(sha256(b"lnlab demo key " + label.encode()), "big") % N


@dataclass
class Node:
    name: str
    seckey: int

    @property
    def pubkey(self) -> Point:
        return g_mul(self.seckey)


@dataclass
class ChannelPolicy:
    """Policy the *forwarding* node charges on its outgoing channel."""
    scid: int
    fee_base_msat: int
    fee_ppm: int
    cltv_delta: int
    liquidity_msat: int

    def fee(self, amount_msat: int) -> int:
        return self.fee_base_msat + amount_msat * self.fee_ppm // 1_000_000


@dataclass
class DemoResult:
    lines: List[str]
    failing_hop: Optional[int]
    failure_name: Optional[str]
    hold_times: List[int]
    preimage_ok: bool


def run(out: Callable[[str], None] = print) -> DemoResult:
    lines: List[str] = []

    def say(s: str = "") -> None:
        lines.append(s)
        out(s)

    alice, bob, carol, dave = (Node(n, test_key(n)) for n in ("alice", "bob", "carol", "dave"))
    hops = [bob, carol, dave]
    # Bob forwards over Bob->Carol, Carol over Carol->Dave.
    policies = {
        "bob": ChannelPolicy(tlv.parse_scid("800000x1x0"), 1000, 100, 40, 10_000_000_000),
        "carol": ChannelPolicy(tlv.parse_scid("800001x7x1"), 500, 200, 80, 40_000_000),
    }
    height = 900_000

    # 1. invoice
    say("== 1. Dave creates an invoice")
    preimage = sha256(b"lnlab demo preimage")
    payment_hash = sha256(preimage)
    secret = sha256(b"lnlab demo payment secret")
    invoice = bolt11.build("bcrt", 50_000_000, 1_766_400_000, [
        ("p", payment_hash), ("s", secret), ("d", "lnlab demo: 50k sat"),
        ("x", 3600), ("c", 18), ("9", [8, 14, 16]),
    ], dave.seckey)
    say(f"invoice: {invoice[:60]}... ({len(invoice)} chars)")

    # 2. decode + route
    say("\n== 2. Alice decodes it and plans the route")
    inv = bolt11.decode(invoice)
    say(f"amount {inv.amount_msat} msat, payee recovered from signature: {inv.payee.hex()}")
    say(f"payee matches Dave's node id: {inv.payee == dave.pubkey.sec()}")
    final_amt, final_cltv = inv.amount_msat, height + inv.min_final_cltv_expiry
    carol_out_amt, carol_out_cltv = final_amt, final_cltv
    bob_out_amt = carol_out_amt + policies["carol"].fee(carol_out_amt)
    bob_out_cltv = carol_out_cltv + policies["carol"].cltv_delta
    alice_amt = bob_out_amt + policies["bob"].fee(bob_out_amt)
    alice_cltv = bob_out_cltv + policies["bob"].cltv_delta
    payloads = [
        sphinx.HopPayload(amt_to_forward=bob_out_amt, outgoing_cltv_value=bob_out_cltv,
                          short_channel_id=policies["bob"].scid),
        sphinx.HopPayload(amt_to_forward=carol_out_amt, outgoing_cltv_value=carol_out_cltv,
                          short_channel_id=policies["carol"].scid),
        sphinx.HopPayload(amt_to_forward=final_amt, outgoing_cltv_value=final_cltv,
                          payment_secret=inv.payment_secret, total_msat=final_amt),
    ]
    say(f"Alice -> Bob HTLC: {alice_amt} msat, cltv {alice_cltv} (fees {alice_amt - final_amt} msat)")
    for node, p in zip(hops, payloads):
        say(f"  {node.name:5} payload: {p.describe()}")

    def attempt(label: str, session_label: str) -> Optional[failure.DecodedFailure]:
        say(f"\n== {label}")
        session = test_key(session_label)
        packet, secrets = sphinx.build_onion(session, [h.pubkey for h in hops],
                                             [p.encode() for p in payloads], payment_hash)
        say(f"onion built: {len(packet.serialize())} bytes, first hop ephemeral key {packet.public_key.hex()[:16]}...")
        in_amt, in_cltv = alice_amt, alice_cltv
        for i, node in enumerate(hops):
            peeled = sphinx.peel_onion(packet, node.seckey, payment_hash)
            p = sphinx.HopPayload.decode(peeled.payload)
            p.check(final=peeled.is_final)
            say(f"{node.name} peels: HMAC ok, payload {p.describe()}")
            if peeled.is_final:
                ok = (in_amt >= inv.amount_msat and p.payment_secret == inv.payment_secret
                      and in_cltv >= p.outgoing_cltv_value)
                say(f"{node.name} is the final hop: amount, secret and cltv ok = {ok}; reveals preimage")
                return None
            pol = policies[node.name]
            fee_ok = in_amt - p.amt_to_forward >= pol.fee(p.amt_to_forward)
            cltv_ok = in_cltv - p.outgoing_cltv_value >= pol.cltv_delta
            say(f"  fee ok {fee_ok}, cltv delta ok {cltv_ok}, next channel {tlv.format_scid(p.short_channel_id)}")
            if p.amt_to_forward > pol.liquidity_msat:
                say(f"  {node.name} cannot forward {p.amt_to_forward} msat (liquidity {pol.liquidity_msat}): failing back")
                msg = failure.failure_message(failure.UPDATE | 7, (0).to_bytes(2, "big"))
                raw, err = failure.create_error_packet(peeled.shared_secret, msg)
                attr = failure.update_attribution(peeled.shared_secret, raw, 3)
                for j in range(i - 1, -1, -1):
                    attr = failure.update_attribution(secrets[j], err, 1, attr)
                    err = failure.obfuscate(secrets[j], err)
                    say(f"  {hops[j].name} wraps the error with its ammag key")
                decoded = failure.decrypt_error(secrets, err)
                holds, bad = failure.verify_attribution(secrets, err, attr, decoded.hop_index)
                say(f"Alice unwraps: hop {decoded.hop_index} ({hops[decoded.hop_index].name}) sent "
                    f"{decoded.failure.name} {decoded.failure.flags()}")
                say(f"attribution data: {'all HMACs valid' if bad is None else f'bad HMAC at hop {bad}'}, "
                    f"hold times (100 ms units): {holds}")
                decoded_holds.extend(holds)
                return decoded
            packet = peeled.next_packet
            in_amt, in_cltv = p.amt_to_forward, p.outgoing_cltv_value
        return None

    decoded_holds: List[int] = []
    first = attempt("3. Attempt 1 (Carol is short on liquidity)", "session 1")
    policies["carol"].liquidity_msat = 1_000_000_000
    say("\nCarol rebalances her channel to Dave.")
    second = attempt("4. Attempt 2 (fresh session key)", "session 2")
    ok = second is None and sha256(preimage) == inv.payment_hash
    say(f"\npayment complete: sha256(preimage) == payment_hash is {ok}")
    return DemoResult(lines, first.hop_index if first else None, first.failure.name if first else None,
                      decoded_holds, ok)


if __name__ == "__main__":
    run()
