# acuens/tls: architecture

## Layers

| File | What it holds |
| --- | --- |
| `include/acuens_tls.h` | the whole public API; `<stddef.h>` and `<stdint.h>` only |
| `src/atls_internal.h` | what the sources share: byte order, buffers, DER slices, big numbers, `struct atls_cert` |
| `src/atls_util.c` | the allocator hook, the entropy hook, the seeded DRBG, `atls_ct_eq`, `atls_wipe`, error strings, table-free base64 |
| `src/atls_os.c` | the only platform code: entropy, clocks, system roots; the wasm32 allocator |
| `src/atls_sha2.c`, `atls_sha3.c` | SHA-2, the hash dispatcher, HMAC, HKDF, PBKDF2; Keccak, SHA-3, SHAKE |
| `src/atls_aead.c` | bitsliced AES, GHASH, GCM, ChaCha20, Poly1305 |
| `src/atls_rsa.c` | 32-bit-limb big numbers (Montgomery), RSA PKCS #1 v1.5 and PSS verification |
| `src/atls_ec.c` | P-256 and P-384: ECDH, ECDSA |
| `src/atls_c25519.c` | X25519, Ed25519 |
| `src/atls_mlkem.c` | ML-KEM-768, X25519MLKEM768 |
| `src/atls_der.c`, `atls_x509.c` | DER, PEM; certificates, chains, trust stores, identities, the certificate maker |
| `src/atls_tls.c` | the TLS 1.3 record layer and both handshakes |
| `src/atls_self.c` | `atls_selftest`, the in-memory loopback, the benchmark |
| `src/atls_cli.c` | the CLI; the only file besides `atls_os.c` that touches stdio |

## Constant time

AES runs four blocks at a time in eight 64-bit words: the bytes are transposed into bit planes,
the S-box is the Boyar-Peralta circuit of 113 logic gates, ShiftRows and MixColumns are shifts and
XORs. No table is indexed by a key or data byte. GHASH multiplies in GF(2)[x] with integer
multiplications of operands masked to every fourth bit, so a carry never reaches a data bit.
Poly1305 works in five 26-bit limbs. X25519 and Ed25519 use sixteen 16-bit limbs in 64-bit
integers; the ladder and the Ed25519 scalar multiplication swap points with masks. P-256 and
P-384 use Montgomery multiplication over 32-bit limbs with a masked final subtraction, the
complete addition formulas of Renes, Costello and Batina (a = -3: no exceptional case, doubling
included) and a 4-bit fixed window whose entry is gathered from all 16 with masks; inversions are
exponentiations by the public p - 2 and n - 2. ML-KEM keeps coefficients fully reduced, reduces
products with a Barrett multiplication and replaces Compress's division by q with an exact
multiply-and-shift (checked over every input); decapsulation always re-encrypts and selects the
key with a mask. Base64 maps characters arithmetically, the CLI's hex output too. RSA and
signature verification work on public data and may branch. Two loops do repeat on a secret
candidate, as the standards require: P-256 key generation draws again when a value is outside
[1, q) (rejection sampling, FIPS 186-5 A.2.2) and RFC 6979 3.2 takes the next k when k, r or s is
out of range; each candidate is still handled in constant time, and a retry only shows that one was
thrown away (for P-256 about once in 2^32 draws).

Secrets live no longer than needed: the handshake secrets (early, handshake and master secrets,
the handshake traffic secrets, the key shares) are wiped as soon as the handshake ends (RFC 8446
7.1); a fatal error queues its alert, then wipes them and both record keys (RFC 8446 6). Error
paths wipe partial results too: a key from a failing random source, a parsed private key the
identity refused.

## X.509

A certificate is copied once and parsed into slices of that copy. Parsing is strict DER: minimal
lengths only, no indefinite length, no high tag numbers, INTEGERs minimal and non-negative where
they must be, BOOLEAN TRUE only where DEFAULT FALSE applies, the two signature algorithm fields
equal, no extension twice, no byte after the certificate, the whole tree at most 24 deep. Known
extensions: basic constraints, key usage, extended key usage, subject alternative names, key
identifiers, name constraints (DNS and IP subtrees, IP bases of 8 or 32 bytes, no minimum or
maximum; any other subtree type fails). The authority key identifier holds [0], [1] and [2] in that
order and nothing else, [1] and [2] together or not at all (RFC 5280 A.2). A GeneralName, there and
in subject alternative names, is one of the nine RFC 5280 forms: IA5 text, a visible DNS name, a
4- or 16-byte address, an OID, or non-empty DER (a directory name holds exactly one Name). A PKCS #8
key holds nothing after its attributes and (version 1) public key, a BIT STRING of at least one
byte with its unused bits zero. This is the WebPKI subset of RFC 5280 path validation: the policy
extensions are checked as DER but never processed (no policy tree), so a critical
certificatePolicies, policyMappings, policyConstraints or inhibitAnyPolicy fails like any extension
this library does not enforce (RFC 5280 4.2); non-critical ones pass. An unknown critical extension
is remembered and fails verification, so `inspect-cert` can still show the certificate.

`atls_x509_verify_chain` checks the leaf (time, extended key usage, digitalSignature, host), then
searches depth first from the leaf: trust anchors first, then the other certificates passed, in
any order, each at most once on a path; at most 16 deep, 64 signature checks and 250,000 name-constraint comparisons in all. A step
needs the subject's issuer name to equal the candidate's subject and, when both are present, the
authority key identifier to equal the subject key identifier; then the signature (SHA-1, MD5 and
RSA under 2048 bits fail as weak), the candidate's basic constraints, keyCertSign, path length,
extended key usage, validity and name constraints over the path below (an excluded DNS subtree also catches a wildcard
that could stand for a name inside it; a self-issued intermediate below is exempt, the leaf never,
RFC 5280 4.2.1.10). When no path is found, the
most specific error seen on the way is returned (expired, signature, usage, weak, critical), else
"untrusted".

## TLS 1.3

The connection owns an input buffer of two records (2 x 16,645 bytes), a reassembly buffer for
one handshake message (at most `max_handshake`, 64 KiB by default, 16,777,215 bytes at most) and an output buffer that grows
up to 4 MiB (application writes stop at 64 KiB pending). `atls_feed_cipher` only copies;
`atls_handshake_step` and `atls_read_plain` take whole records from the front: plaintext records
before the keys, AEAD records after (nonce = IV XOR sequence number, additional data the record
header, padding stripped; the inner plaintext, padding included, at most 16,385 bytes: RFC 8446
5.4), change_cipher_spec dropped during the handshake. legacy_record_version is ignored for all
purposes (RFC 8446 5.1: the version is negotiated by supported_versions, and an encrypted record's
header is authenticated); an unknown content type fails at the header. Handshake bytes are
reassembled and dispatched by state; a message that changes the read keys must end its record.
Application data is decrypted in place and handed out from the buffer.

The transcript runs SHA-256 and SHA-384 side by side until the suite is known, so a
HelloRetryRequest can replace ClientHello1 by its message_hash in either. The key schedule is RFC
8446's: Early Secret from zeros (no PSK), Handshake Secret from the (EC)DHE or KEM secret, Master
Secret, traffic keys with HKDF-Expand-Label, Finished as HMAC over the transcript, KeyUpdate with
"traffic upd". The client offers a 32-byte legacy session id (middlebox compatibility: it sends
one change_cipher_spec), its shares (X25519MLKEM768 and X25519 by default), the signature schemes
it verifies plus the PKCS #1 ones certificates use, psk_dhe_ke (so servers send tickets, which are
kept but never used), SNI for DNS names, ALPN. The server picks the suite and the group in its own
order, asks again (HelloRetryRequest) when no share fits a group both support, signs with its
Ed25519 or P-256 key, and can require a client certificate. With X25519MLKEM768 a bad share from
the server (wrong length, all-zero X25519 result) is illegal_parameter, a failure of the client's
own decapsulation key internal_error (RFC 10024 4.2); a changed ML-KEM ciphertext is implicitly
rejected, so the keys differ and the first encrypted record fails. Errors send the matching alert once
and stick: decode_error, illegal_parameter, unexpected_message, bad_record_mac, record_overflow,
handshake_failure, protocol_version, decrypt_error, bad_certificate, certificate_expired,
unknown_ca, certificate_required, no_application_protocol, internal_error.

## wasm32

`--target=wasm32 -nostdlib -mbulk-memory`: memory functions are compiler built-ins (memory.copy,
memory.fill), the allocator in `atls_os.c` grows memory with `memory.grow`, there is no clock (pass
`atls_config.now`) and no OS entropy. A host with no way to pass a C function pointer seeds the
built-in DRBG instead: `atls_rng_seed` (at least 32 bytes first, any later call mixes more in, `NULL, 0`
resets) runs SHAKE256 over "atls-seed", the key and the seed; every request (`atls_drbg_bytes`, which
`atls_random` uses when the OS has no source) squeezes the next key before the output (fast key
erasure: earlier output cannot be recomputed from a later state). Buffers come from `atls_alloc`.
Every public function is exported, nothing is imported; `./build.sh audit wasm` checks both and the
size, and with `node` on the path runs `test/wasm_host.mjs`: the module in V8 with no import object,
seeded from `crypto.getRandomValues`, then the self-test.
