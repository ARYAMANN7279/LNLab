# LNLab

Lightning Network building blocks written from scratch in Python: BOLT 11 invoices, BOLT 4 Sphinx onions (with error onions, attribution data, route blinding and onion messages), BOLT 3 commitment transactions, and BOLT 1 TLV. Standard library only.

Every module is checked against the official test vectors in [lightning/bolts](https://github.com/lightning/bolts), commit `191462825ae341f0a27098765c075f01ca9bc6c2` (master on 19 Oct 2026). All vector files in `vectors/` are byte identical to that commit.

Test keys only. Do not use this with real funds.

## Run

Tested on Python 3.14. Nothing to install (pytest only for the tests).

```
python3 -m pytest -q                         # all tests
python3 cli.py decode lnbc20m1pvjluez...     # decode and validate an invoice
python3 cli.py encode --amount-msat 250000000 --description "1 cup coffee" --expiry 60 --feature 8 --feature 14
python3 cli.py onion build --from-vector
python3 cli.py onion peel --privkey 4141...41 --assoc-data 4242...42 <onion hex>
python3 cli.py commitment --name "seven outputs"      # rebuild a BOLT 3 vector
python3 cli.py commitment --anchors --list
python3 cli.py blind                                  # build and unblind a blinded path
python3 cli.py demo                                   # the 3-hop story below
python3 tools/bench.py                                # timings
python3 tools/extract_vectors.py                      # regenerate the JSON vectors
```

`encode` signs with the published BOLT 11 test key unless you pass `--privkey`.

## Tests and results

643 tests pass in about 4 seconds (334 for lnlab, 309 for the vendored keyforge).

| Spec | What is checked | Result |
|------|-----------------|--------|
| BOLT 1 | BigSize decode 18 + encode 8, TLV: 13 "fail in any namespace" vectors run in both namespaces, 24 n1 failures, 1 n2 failure, 7 ignored streams in both namespaces, 12 n1 value vectors, appending rules, 5 `init` extension cases, 23 signed integer vectors (appendix D) | all pass |
| BOLT 11 | 16 valid examples (every field checked, exact re-encode, re-sign reproduces the signature), 15 invalid examples rejected, markdown cross checked against `invoice-test.json` | 31 / 31 |
| BOLT 4 onion | `onion-test.json`: 5-hop onion built byte for byte, all 5 hops peeled | pass |
| BOLT 4 errors | `onion-error-test.json` packet and keys; the markdown trace: all 5 error packets and all 5 attribution data blobs, hold times [5, 4, 3, 2, 1] | pass |
| BOLT 4 blinding | `route-blinding-test.json` (4 hops: create and unblind), `blinded-payment-onion-test.json` (onion built, 5 hops peeled, payinfo 10100 / 251 / 150), `blinded-onion-message-onion-test.json` (route, packet and all 4 forwarding steps) | pass |
| BOLT 3 | appendix B funding tx; C: 16 commitment txs with both signatures and 33 HTLC txs; D: 5 shachain generation + 9 storage sequences (56 steps); E: key derivation; F: 9 anchor commitments and 15 HTLC txs; G: dual funded tx; H: 11 zero fee (v3) commitments and 16 HTLC txs | all pass |
| RFC 8439 | ChaCha20 block, encryption, appendix A.1, Poly1305 | pass |

Coverage: every test vector file and every test vector appendix of BOLT 1, 3, 4 and 11 at the commit above (BOLT 3 appendix A lists expected weights, which are used as the fee constants).

Speed on a Mac (Python 3.14.2, one core, pure Python, `python3 tools/bench.py`):

| Operation | Time |
|-----------|------|
| BOLT 11 decode with pubkey recovery | 2.7 ms (about 370 per second) |
| BOLT 11 parse without signature check | 0.54 ms |
| BOLT 11 sign and encode | 5.4 ms |
| ChaCha20 stream, 1300 bytes | 1.6 ms |
| Sphinx build, 5 hops | 31 ms |
| Sphinx peel, one hop | 6.3 ms |
| Error decrypt and attribution, 27 rounds | 12 ms |
| Commitment tx plus 5 HTLC txs, all signed | 12 ms |

## The demo

`python3 cli.py demo` runs a full payment Alice -> Bob -> Carol -> Dave:

1. Dave creates and signs a 50,000,000 msat regtest invoice.
2. Alice decodes it, recovers Dave's key from the signature, and works out each hop's amount and CLTV from the channel fee policies (16,501 msat of fees in total).
3. Attempt 1: Bob and Carol peel their layers and check fees and CLTV. Carol has only 40,000,000 msat to Dave, so she returns `temporary_channel_failure`. Bob wraps the error. Alice unwraps it, finds that hop 1 (Carol) sent it, and checks the attribution data (all HMACs valid, hold times [1, 3]).
4. Attempt 2 with a new session key goes through. Dave checks amount, payment secret and CLTV, and reveals the preimage, which hashes to the invoice's payment hash.

## Design

```
lnlab/
  tlv.py           BigSize, truncated and signed ints, TLV streams with even/odd rules
  chacha20.py      ChaCha20, Poly1305, ChaCha20-Poly1305
  recovery.py      ECDSA public key recovery, recoverable signatures
  bolt11.py        invoice parse -> validate_fields -> verify_signature; build/sign/encode
  sphinx.py        shared secrets, key derivation, filler, onion build and peel, hop payload TLV
  failure.py       failure messages, error onion create/obfuscate/decrypt, attribution data
  blinding.py      blinded paths: create, unblind, payinfo; onion messages
  tx.py            tx serialization, txid, weight, legacy and BIP143 sighash
  script.py        funding, to_local, to_remote, anchor, offered and received HTLC scripts
  keys.py          BOLT 3 key derivation, revocation keys, shachain
  commitment.py    commitment and HTLC txs, fees, trimming, ordering, signing
  funding.py       appendix B funding tx
  dualfund.py      appendix G interactive (dual funded) tx
  bolt3_testkit.py the BOLT 3 test channel used by tests and the CLI
  demo.py          the 3-hop story
cli.py             command line
tools/             vector extraction and benchmarks
vectors/           spec files from lightning/bolts plus extracted JSON
tests/             test_ln_*.py
keyforge/          vendored keys and crypto library
```

Choices worth knowing:

- Vectors come from the spec text itself. `tools/extract_vectors.py` parses the markdown of BOLT 1, 3, 4 and 11 into JSON, and each JSON file records the source file and commit.
- Invoices keep the raw 5-bit groups of every tagged field, so a decoded invoice re-encodes to exactly the same string, unknown fields included.
- Decoding is split into `parse`, `validate_fields` and `verify_signature`, so each rule can be tested on its own.
- `tx.py` is a small, self contained serializer and sighash module, so lnlab needs nothing but keyforge.
- Constant time compares for every HMAC, and error decryption always runs 27 rounds so the timing does not leak where the error came from.

## Built on keyforge

secp256k1, ECDSA, hashes and bech32 come from keyforge, my from-scratch secp256k1 / BIP32 / address library. It is vendored in `keyforge/` with its own tests, so this repo runs on its own.

## Things found in the spec vectors

My own observations from running the vectors:

- BOLT 11 "high-S" valid example: after negating `s`, the example keeps recovery flag 1. Recovering with flag 1 gives a different key from the example key, while flag 0 gives the example key. Both keys verify the signature, so the invoice is still valid.
- The last BOLT 11 invalid example ("high-S with `n` field") also has two `s` fields, so it fails the duplicate `s` rule before the signature rule. The tests check both rules on it separately and also build a clean high-S + `n` invoice.
- The BOLT 4 attribution trace lists hold times in return order: the erring node uses the first value.
- BOLT 3 appendix G computes the contributor weight as 395 and then writes 398 in the fee line. Both give 100 sat, and the initiator's 155 sat only comes out if fees round up.

## Not covered

BOLT 8 transport (Noise handshake), gossip, channel state machines and on-chain monitoring are out of scope.

## License

MIT, see `LICENSE`.
