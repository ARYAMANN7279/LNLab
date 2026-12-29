# LNLab

Lightning Network building blocks written from scratch in Python (standard library only).

Every module is checked against the official test vectors in [lightning/bolts](https://github.com/lightning/bolts), commit `191462825ae341f0a27098765c075f01ca9bc6c2`.

## Status

- BOLT 1: BigSize and TLV streams, all vectors pass.
- BOLT 11: invoice decode, validation, signing, encoding and pubkey recovery. 31 of 31 examples pass.
- BOLT 4: Sphinx onion build and peel, error onions, attribution data, route blinding and onion messages.
- BOLT 3: commitment and HTLC transactions, anchors, zero fee commitments, shachain, funding and dual funding. All appendices pass.
- A 3-hop payment demo with a failure, attribution and a retry.

```bash
python3 -m pytest -q
python3 cli.py demo
python3 cli.py decode <invoice>
```

Built on `keyforge/`, my from-scratch secp256k1 / BIP32 / address library, vendored here.

Test keys only. MIT license.
