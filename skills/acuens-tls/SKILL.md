---
name: acuens-tls
description: Hash files, make keys, inspect and verify X.509 certificate chains, and run TLS 1.3 (post-quantum X25519MLKEM768 first) with acuens/tls, pure C99 with no OpenSSL and no socket, from the command line or C. Use it to check a certificate chain against roots for a host name or IP at a given time, to read a certificate's subject, SAN, usages and fingerprint, to get SHA-2 / SHA-3 digests, Ed25519 / X25519 / ML-KEM-768 keys, to embed a Sans-I/O TLS 1.3 client or server (bytes in, bytes out) in an event loop, a thread or WebAssembly, or to call its primitives (AES-GCM, ChaCha20-Poly1305, HKDF, PBKDF2, ECDSA, RSA verification).
---

# Certificates, keys and TLS 1.3 with acuens/tls

One program, `acuens-tls`, built with `./build.sh build` (see `AGENTS.md`). With `--json`, a command
prints exactly one object on stdout and nothing on stderr: `"schema": "acuens-tls/1"`, `"version"`,
`"command"` (`selftest` and `bench` for `--selftest` and `--bench`), `"ok"`, and on failure
`"error"` (the reason first). Exit status: 0 success, 1 a file, certificate or runtime error, 2 bad
arguments. Never parse the plain-text output.

```sh
acuens-tls hash sha256 big.iso --json                 # sha256 sha384 sha512 sha3-256; "-" reads stdin
acuens-tls keygen ed25519 --json                      # ed25519 x25519 mlkem768
acuens-tls inspect-cert cacert.pem --json             # every certificate of a PEM bundle, or one DER file
acuens-tls verify-cert chain.pem --ca roots.pem --host example.com --json
acuens-tls verify-cert chain.pem --ca roots.pem --host 192.0.2.7 --time 1800000000 --json
acuens-tls loopback --group p256 --cipher aes256 --hrr --key-update --bytes 1000000 --json
acuens-tls --selftest --json                          # run this first when anything looks wrong
acuens-tls --bench --json
```

## Arguments

- `--json` works everywhere but `--help` / `--version`, anywhere on the line (before the command
  too), also when the arguments are wrong (the error is that object).
- A value never starts with `-`: `--ca --json` is a missing value (exit 2). After `--` every
  argument is a path: `hash sha256 -- -odd.bin`. A lone `-` is stdin (hash only).
- Each command takes only its own options; an option given twice (`--json` too), a missing or extra
  argument, an unknown algorithm: exit 2. Numbers are whole decimals: `1e3`, `+5`, `0x10`, `-1` exit 2.

| Command | Arguments and options |
|---|---|
| `hash ALG FILE` | ALG `sha256` `sha384` `sha512` `sha3-256` |
| `keygen ALG` | ALG `ed25519` `x25519` `mlkem768` |
| `inspect-cert FILE` | PEM (every CERTIFICATE block, text between ignored) or DER |
| `verify-cert CHAIN` | `--ca ROOTS` (required; PEM bundle or one DER); `--host NAME\|IP` (none: no name check); `--time UNIX` (now; 0..253402300799) |
| `loopback` | `--group x25519mlkem768\|x25519\|p256` (x25519mlkem768); `--cipher aes128\|aes256\|chacha20` (aes128); `--hrr` (force a HelloRetryRequest); `--key-update`; `--bytes N` (each way, 1048576; 0..1073741824) |

- `verify-cert` checks the chain for a TLS server (extended key usage serverAuth when present).
  The chain file holds the leaf first, the intermediates in any order; at most 10 certificates.
  A leaf that is itself in `--ca` verifies alone.
- The WebPKI subset of RFC 5280: no policy tree, so a certificate with a critical policy extension
  fails (`ATLS_ERR_CERT_CRITICAL`); name constraints of DNS and IP subtrees only.
- Host names follow RFC 6125: case and one trailing dot ignored, `*` only as the whole leftmost
  label matching one label (`*.example.com` matches `a.example.com`, not `example.com` or
  `a.b.example.com`), never `*.com`. IPs (`192.0.2.7`, `2001:db8::7`, `[::1]`) match IP SANs only.
  The subject CN is never used.

## Results (`--json`)

| Command | Fields |
|---|---|
| `hash` | `algorithm`, `file`, `bytes`, `digest` (hex) |
| `keygen` | `algorithm`, `public_key`, `private_key` (hex; mlkem768: ek 1184 B, dk 2400 B), `seed` (mlkem768: d \|\| z) |
| `inspect-cert` | `file`, `format` (pem der), `count`, `certificates[]` {`version`, `serial`, `subject`, `issuer` ("CN=..., O=..." in DER order), `not_before`, `not_after` (seconds), `not_before_utc`, `not_after_utc`, `key_type` (rsa ec-p256 ec-p384 ed25519), `key_bits`, `signature_algorithm` ("weak (SHA-1, MD5 or MD2)" for those), `is_ca`, `path_len` (null: none), `key_usage` [], `extended_key_usage` [] (null: absent), `subject_alt_names` [{`type` dns ip, `value`}], `subject_key_id`, `authority_key_id`, `self_issued`, `sha256`} |
| `verify-cert` | `chain`, `ca`, `host`, `time`, `certificates`, `roots`, `verified`; success: `path` (subjects, leaf to anchor); failure: `error`, `error_index` (chain index, -1 the anchor) |
| `loopback` | `protocol`, `group`, `cipher`, `hrr`, `key_updates`, `server_signature`, `chain` (3), `peer_verified`, `alpn`, `bytes_each_way`, `records_out`, `records_in`, `handshake_ms`, `transfer_ms`, `throughput_mb_s` |
| `--selftest` | `report` (text; `ok` false and exit 1 when a check failed) |
| `--bench` | `sha256_mb_s`, `aes128_gcm_mb_s`, `aes256_gcm_mb_s`, `chacha20_poly1305_mb_s`, `x25519_ops_s`, `ed25519_sign_s`, `ed25519_verify_s`, `p256_sign_s`, `p256_verify_s`, `mlkem768_encaps_decaps_s`, `tls_handshakes_s`, `tls_mb_s`, `report` |

Verification errors (`error`): "certificate expired or not yet valid", "certificate not trusted (no
path to a trust anchor)", "certificate does not match the host name or address", "certificate
signature does not verify", "certificate not allowed for this use (...)", "certificate uses a weak
algorithm (...)", "certificate has an unknown critical extension".

## In C

Include `acuens_tls.h`, link `libacuens_tls.a` (Windows: also `-lbcrypt`; Linux: libc only). Every
call returns `ATLS_OK` (0) or a status; errors are negative, `atls_strerror(rc)` names them.

```c
atls_config cfg; atls_config_init(&cfg);
cfg.trust = roots;                      /* atls_trust_new + atls_trust_add_pem / atls_trust_load_system */
static const char *alpn[] = {"h2", "http/1.1"}; cfg.alpn = alpn; cfg.n_alpn = 2;
atls_conn *c; atls_conn_new_client(&c, &cfg, "example.com");   /* DNS name or IP: SNI and the check; NULL only with ATLS_VERIFY_NONE */
for (;;) {
    int rc = atls_handshake_step(c);
    if (rc == ATLS_OK) break;
    if (rc == ATLS_WANT_WRITE) { uint8_t b[16384]; size_t n; atls_drain_cipher(c, b, sizeof b, &n); /* send(b, n) */ }
    else if (rc == ATLS_WANT_READ) { /* n = recv(...); */ size_t t; atls_feed_cipher(c, buf, n, &t); /* keep the rest if t < n */ }
    else { fprintf(stderr, "%s: %s\n", atls_strerror(rc), atls_conn_error(c)); break; }
}
atls_write_plain(c, "GET / HTTP/1.1\r\n...", len, &taken);    /* then drain; taken may be short: drain and retry */
rc = atls_read_plain(c, buf, sizeof buf, &n);                 /* ATLS_OK, ATLS_WANT_READ (feed more), ATLS_CLOSED, error */
atls_close_notify(c); /* drain */ atls_conn_free(c);
```

- Zero copy: `atls_cipher_in_buf` / `atls_cipher_in_commit` (recv straight into the buffer) and
  `atls_cipher_out_buf` / `atls_cipher_out_commit`. Blocking: `atls_handshake`, `atls_io_read`,
  `atls_io_write`, `atls_io_close` over an `atls_io` {read, write, ctx}.
- Server: `atls_identity_new_pem(&id, chain_pem, n, key_pem, m)` (Ed25519 or P-256, PKCS #8 or SEC 1),
  `cfg.identity = id`, `atls_conn_new_server`. Client certificates: `cfg.verify =
  ATLS_VERIFY_CLIENT` (or `_OPTIONAL`) with `cfg.trust`; a client sets `cfg.identity`.
- `cfg.groups` / `cfg.ciphers` restrict and order (`ATLS_GROUP_*`, `ATLS_TLS_*`); `cfg.now` fixes the
  time for certificates (required in WebAssembly); `cfg.verify = ATLS_VERIFY_NONE` skips the chain
  (tests only). `atls_negotiated_info` tells the suite, group, peer scheme, ALPN, HelloRetryRequest,
  key updates, tickets and alerts. `atls_key_update(c, 1)` rotates both directions.
- Primitives: `atls_sha256`, `atls_hash`, `atls_hmac`, `atls_hkdf_*`, `atls_pbkdf2_sha256`,
  `atls_aead_init/seal/open` (return int; the tag is checked first; out untouched on `ATLS_ERR_VERIFY`; `ATLS_ERR_LIMIT` past the bounds),
  `atls_x25519`, `atls_p256_ecdh`, `atls_mlkem768_*`, `atls_x25519mlkem768_*`, `atls_ed25519_*`,
  `atls_ecdsa_sign/verify` (r || s), `atls_rsa_verify_pss/pkcs1`, `atls_random`, `atls_ct_eq`, `atls_wipe`.
- One connection per thread at a time; trust stores and identities can be shared read-only.
  `atls_set_allocator` and `atls_set_rng` are global: set them before the first call.
- WebAssembly (`./build.sh wasm`, no import): buffers from `atls_alloc` / `atls_free`; seed once with
  `atls_rng_seed(p, 32)` (32+ bytes of `crypto.getRandomValues`), else every key or handshake gives `ATLS_ERR_RNG`.
