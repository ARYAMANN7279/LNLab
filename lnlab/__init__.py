"""lnlab: Lightning BOLT 1, 3, 4 and 11 from scratch (standard library + keyforge).

Modules
  tlv           BOLT 1 BigSize, truncated ints, TLV streams
  chacha20      ChaCha20 and ChaCha20-Poly1305 (RFC 8439)
  recovery      ECDSA public key recovery and recoverable signatures
  bolt11        invoice parse, validate, verify, build
  sphinx        BOLT 4 onion construction and peeling
  failure       BOLT 4 error onions and attribution data
  blinding      BOLT 4 route blinding
  tx            transaction serialization, legacy and BIP143 sighash
  script        Lightning scripts (funding, to_local, HTLCs, anchors)
  keys          BOLT 3 key derivation and shachain storage
  commitment    commitment and HTLC transactions, fees, trimming, ordering
  funding       the BOLT 3 appendix B funding transaction
  dualfund      the BOLT 3 appendix G dual-funded transaction
  bolt3_testkit rebuilds the BOLT 3 test channel and its vectors
  demo          3-hop payment story with a failure, attribution and retry

Test keys only. Never use with real funds.
"""
