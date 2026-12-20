# Changelog

All notable user-facing changes to this project are documented here.

## v1.0.0

- **Initial release**: cryptography, X.509 and a TLS 1.3 client and server in pure C99 with no
  dependency and no socket: one static library, one header, one CLI of about 150 KB, and the same
  sources as a wasm32 module of about 107 KB with no import (buffers through `atls_alloc`,
  entropy through `atls_rng_seed`).
- **Post-quantum by default**: X25519MLKEM768 (RFC 10024, ML-KEM first) is the first key share;
  ML-KEM-768 passes NIST's ACVP vectors; X25519 and secp256r1 with HelloRetryRequest.
- **Primitives for the whole stack**: SHA-2, SHA-3 / SHAKE, HMAC, HKDF, PBKDF2, bitsliced
  AES-128/256-GCM, ChaCha20-Poly1305, X25519, P-256 ECDH, Ed25519, ECDSA P-256 / P-384, RSA PSS and
  PKCS #1 v1.5 verification, all checked against FIPS, NIST and RFC vectors.
- **Strict X.509**: strict DER and PEM bundles, chains from intermediates in any order, validity,
  key usage, extended key usage, name constraints, RFC 6125 wildcards and IP addresses; SHA-1, MD5
  and RSA under 2048 bits refused; the WebPKI subset of RFC 5280 (critical policy extensions
  refused, no policy tree).
- **TLS 1.3 without I/O**: bytes in, bytes out (or two callbacks); all three suites, ALPN, SNI,
  client certificates, KeyUpdate, tickets, close_notify; checked byte for byte against the RFC 8448
  traces and in real handshakes with OpenSSL both ways.
