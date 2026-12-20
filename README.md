# Acuens / tls

[中文](README_CN.md)

Cryptography, X.509 and TLS 1.3 in pure C99, from scratch: no OpenSSL, BoringSSL, Mbed TLS,
SChannel or WinHTTP, no third-party code, not even libm, and no socket. One static library
(`libacuens_tls.a`), one header (`include/acuens_tls.h`, which includes only `<stddef.h>` and
`<stdint.h>`), one CLI (`acuens-tls`, about 150 KB), and the same sources as a wasm32 module of
about 107 KB that imports nothing. TLS is Sans-I/O: the caller moves ciphertext in and out, so
one core serves event loops, threads, WebAssembly hosts and plain blocking callbacks.

* **Post-quantum first**: X25519MLKEM768 (RFC 10024: ML-KEM-768 first, X25519 second; client
  share 1,216 bytes, server share 1,120, secret 64) is the first key share; X25519 and secp256r1
  follow, with HelloRetryRequest both ways. ML-KEM-768 (FIPS 203) passes NIST's ACVP vectors,
  implicit rejection and both input checks included, and interoperates with OpenSSL 3.5+.
* **Level-0 primitives**: SHA-256/384/512, SHA3-256/512, SHAKE128/256, HMAC, HKDF (with TLS 1.3's
  Expand-Label), PBKDF2-HMAC-SHA256; AES-128/256-GCM (bitsliced AES, no table; constant-time GHASH)
  and ChaCha20-Poly1305 (the tag is checked before anything is decrypted); X25519, P-256 ECDH,
  Ed25519 (strict: canonical encodings, S < L), ECDSA P-256 / P-384 (RFC 6979 nonces), RSA-PSS and
  RSA PKCS #1 v1.5 verification (2048 to 4096 bits). Secrets are compared with `atls_ct_eq` and
  wiped with `atls_wipe`, on error paths too; secret paths have no secret branch and no secret memory
  index (beyond the standard rejection sampling of P-256 keys and RFC 6979 nonces). Primitives check
  their bounds: `atls_aead_seal` / `atls_chacha20` return `ATLS_ERR_LIMIT` past GCM's and ChaCha20's
  limits, before touching a buffer.
* **Strict X.509**: DER with minimal lengths only (no indefinite form, no leading zeros, no
  trailing bytes, bounded depth), PEM bundles such as `cacert.pem`, v3 extensions (basic
  constraints, key usage, extended key usage, subject alternative names, key identifiers, name
  constraints; an unknown critical extension fails), chains from intermediates in any order with a
  bounded search, validity at an explicit time (WebAssembly has no clock), RFC 6125 host names
  (one wildcard, the whole leftmost label) and IPv4 / IPv6 addresses. SHA-1, MD5 and RSA under
  2048 bits are refused. System roots on demand: the Windows "ROOT" store (crypt32.dll, loaded
  only then), the usual Linux bundles, `/etc/ssl/cert.pem` on macOS.
* **TLS 1.3 (RFC 8446), client and server**: TLS 1.3 only (a downgrade ends with
  protocol_version), TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
  TLS_CHACHA20_POLY1305_SHA256; SNI, ALPN, ECDSA / RSA-PSS / Ed25519 signatures, client
  certificates, KeyUpdate both ways, NewSessionTicket kept, close_notify and alerts; records of at
  most 16,384 plaintext bytes, input buffered for two records, sequence numbers that never wrap.
  Checked byte for byte against the RFC 8448 traces and in real handshakes against OpenSSL
  `s_server` and `s_client` (`test/openssl_parity.py`).

## Use

```sh
./build.sh build                                   # build/acuens-tls and build/libacuens_tls.a
acuens-tls hash sha256 file.iso
acuens-tls keygen mlkem768
acuens-tls inspect-cert cacert.pem
acuens-tls verify-cert chain.pem --ca roots.pem --host example.com
acuens-tls loopback --group x25519mlkem768 --cipher chacha20 --hrr --key-update --bytes 100000000
acuens-tls --selftest
acuens-tls --bench
```

Every command but `--help` and `--version` takes `--json` (`"schema": "acuens-tls/1"`, one object,
errors too); exit status 0 success, 1 error, 2 bad arguments. Options, fields and the C API in
practice: [`skills/acuens-tls/SKILL.md`](skills/acuens-tls/SKILL.md); the inside:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## In C

```c
atls_trust *roots; atls_trust_new(&roots); atls_trust_load_system(roots, NULL);
atls_config cfg; atls_config_init(&cfg); cfg.trust = roots;
atls_conn *c; atls_conn_new_client(&c, &cfg, "example.com");
for (;;) {                       /* your socket, your event loop: acuens/tls only sees bytes */
    int rc = atls_handshake_step(c);
    if (rc == ATLS_OK) break;
    if (rc == ATLS_WANT_WRITE) { /* atls_drain_cipher -> send */ }
    else if (rc == ATLS_WANT_READ) { /* recv -> atls_feed_cipher */ }
    else { /* rc < 0: atls_strerror(rc), atls_conn_error(c) */ break; }
}
```

Link `libacuens_tls.a` (Windows: and `-lbcrypt`; Linux: libc only). For WebAssembly, build
`./build.sh wasm`: the module imports nothing; take buffers from `atls_alloc` (free them with
`atls_free`) and seed its DRBG once with `atls_rng_seed` (at least 32 bytes, for example from
`crypto.getRandomValues`). C hosts can install a callback with `atls_set_rng` instead.

## Build and check

`./build.sh` builds, tests (known answers from FIPS, NIST and RFC documents, negative cases,
TLS in memory, injected allocation failures, mutation fuzzing of every parser, the CLI contract,
OpenSSL interoperability when `openssl` is installed), benchmarks and audits (size, imports,
symbols, sources, workflows, privacy, ARM64, wasm32). GCC or Clang, Linux, macOS or Windows
(MSYS2 MinGW-w64). MIT License.
