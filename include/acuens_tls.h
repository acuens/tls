/*
 * acuens_tls.h - acuens/tls 1.0.0: cryptography, X.509 and a Sans-I/O TLS 1.3 client and
 * server in pure C99. No socket, no file and no third-party code: bytes in, bytes out.
 *
 *   Level 0   SHA-2, SHA-3 / SHAKE, HMAC, HKDF, PBKDF2, AES-GCM, ChaCha20-Poly1305, X25519,
 *             P-256 ECDH, ML-KEM-768, X25519MLKEM768, Ed25519, ECDSA, RSA (PSS, PKCS #1 v1.5)
 *   X.509     strict DER and PEM, certificates, trust stores, chain and host name checks
 *   TLS 1.3   RFC 8446 client and server over caller-owned buffers (atls_feed_cipher,
 *             atls_drain_cipher, atls_read_plain, atls_write_plain), or over two callbacks
 *
 * Every function returns ATLS_OK (0) or a status below; errors are negative. Secrets are
 * compared in constant time and wiped when freed. MIT License.
 */
#ifndef ACUENS_TLS_H
#define ACUENS_TLS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ATLS_VERSION "1.0.0"
#define ATLS_SCHEMA "acuens-tls/1"

/* ------------------------------------------------------------------ status */

#define ATLS_OK 0
#define ATLS_WANT_READ 1  /* feed more ciphertext from the peer */
#define ATLS_WANT_WRITE 2 /* drain the ciphertext waiting for the peer */
#define ATLS_CLOSED 3     /* the peer sent close_notify (or: no more items) */
#define ATLS_ERR (-1)
#define ATLS_ERR_ARG (-2)         /* a bad argument */
#define ATLS_ERR_NOMEM (-3)       /* an allocation failed */
#define ATLS_ERR_RNG (-4)         /* no entropy (WebAssembly: see atls_set_rng) */
#define ATLS_ERR_UNSUPPORTED (-5) /* an algorithm, group or key this library does not do */
#define ATLS_ERR_DECODE (-6)      /* malformed DER, PEM, key or TLS message */
#define ATLS_ERR_VERIFY (-7)      /* a signature, MAC, tag or Finished that does not verify */
#define ATLS_ERR_LIMIT (-8)       /* a size or count above the limits */
#define ATLS_ERR_STATE (-9)       /* a call that does not fit the connection's state */
#define ATLS_ERR_PROTOCOL (-10)   /* a TLS message or record out of order or not allowed */
#define ATLS_ERR_VERSION (-11)    /* the peer does not speak TLS 1.3 (downgrade refused) */
#define ATLS_ERR_HANDSHAKE (-12)  /* no common cipher suite, group, signature or protocol */
#define ATLS_ERR_ALERT (-13)      /* the peer sent a fatal alert (atls_info.alert_received) */
#define ATLS_ERR_CERT_UNTRUSTED (-20) /* no path to a trust anchor */
#define ATLS_ERR_CERT_EXPIRED (-21)   /* outside its validity period */
#define ATLS_ERR_CERT_SIGNATURE (-22) /* a certificate signature does not verify */
#define ATLS_ERR_CERT_NAME (-23)      /* the host name or address does not match */
#define ATLS_ERR_CERT_USAGE (-24)     /* basic constraints, key usage, extended key usage */
#define ATLS_ERR_CERT_WEAK (-25)      /* SHA-1, MD5 or an RSA key under 2048 bits */
#define ATLS_ERR_CERT_CRITICAL (-26)  /* an unknown critical extension */

const char *atls_strerror(int code);

/* ------------------------------------------------------------------ utilities */

int atls_random(void *dst, size_t n); /* the callback of atls_set_rng, else the OS CSPRNG, else the seeded DRBG */
/* fn fills dst with n random bytes and returns 0. NULL restores the OS source. */
void atls_set_rng(int (*fn)(void *ctx, void *dst, size_t n), void *ctx);
int atls_ct_eq(const void *a, const void *b, size_t n); /* 1 equal, 0 not; constant time */
void atls_wipe(void *p, size_t n);                      /* zeroes, not optimized away */
/* every allocation of the library; NULL functions restore malloc / free */
void atls_set_allocator(void *(*alloc_fn)(void *ctx, size_t n), void (*free_fn)(void *ctx, void *p), void *ctx);
void *atls_alloc(size_t n); /* memory from the library's allocator (WebAssembly hosts: buffers in linear memory) */
void atls_free(void *p);    /* memory the library handed out (atls_alloc, atls_pem_next) */
/* Seed the built-in forward-secure DRBG for targets without an OS CSPRNG (WebAssembly).
 * First call requires n >= 32 bytes; subsequent calls mix additional entropy (n > 0).
 * Passing (NULL, 0) wipes and resets the DRBG state. Native OS targets still prefer the OS CSPRNG. */
int atls_rng_seed(const void *seed, size_t n);

/* ------------------------------------------------------------------ hashes */

#define ATLS_SHA256 1
#define ATLS_SHA384 2
#define ATLS_SHA512 3
#define ATLS_SHA3_256 4
#define ATLS_SHA3_512 5
#define ATLS_SHAKE128 6
#define ATLS_SHAKE256 7

typedef struct atls_sha256_ctx { /* FIPS 180-4: messages under 2^61 bytes (2^64 bits) */
    uint32_t h[8];
    uint64_t len;
    uint8_t buf[64];
} atls_sha256_ctx;

typedef struct atls_sha512_ctx { /* SHA-384 too; the length in bytes over 128 bits: len_hi, len */
    uint64_t h[8];
    uint64_t len, len_hi;
    uint8_t buf[128];
    unsigned outlen;
} atls_sha512_ctx;

typedef struct atls_sha3_ctx { /* SHA3-256, SHA3-512, SHAKE128, SHAKE256 */
    uint64_t st[25];
    unsigned rate, pos, outlen;
    uint8_t pad, squeezing;
} atls_sha3_ctx;

typedef struct atls_hash_ctx {
    int alg;
    union {
        atls_sha256_ctx s256;
        atls_sha512_ctx s512;
        atls_sha3_ctx s3;
    } u;
} atls_hash_ctx;

void atls_sha256_init(atls_sha256_ctx *c);
void atls_sha256_update(atls_sha256_ctx *c, const void *data, size_t n);
void atls_sha256_final(atls_sha256_ctx *c, uint8_t out[32]);
void atls_sha256(const void *data, size_t n, uint8_t out[32]);
void atls_sha384_init(atls_sha512_ctx *c);
void atls_sha384_update(atls_sha512_ctx *c, const void *data, size_t n);
void atls_sha384_final(atls_sha512_ctx *c, uint8_t out[48]);
void atls_sha384(const void *data, size_t n, uint8_t out[48]);
void atls_sha512_init(atls_sha512_ctx *c);
void atls_sha512_update(atls_sha512_ctx *c, const void *data, size_t n);
void atls_sha512_final(atls_sha512_ctx *c, uint8_t out[64]);
void atls_sha512(const void *data, size_t n, uint8_t out[64]);

int atls_sha3_init(atls_sha3_ctx *c, int alg); /* ATLS_SHA3_256, _SHA3_512, _SHAKE128, _SHAKE256 */
void atls_sha3_update(atls_sha3_ctx *c, const void *data, size_t n);
void atls_sha3_final(atls_sha3_ctx *c, uint8_t *out);             /* SHA3: the digest */
void atls_shake_squeeze(atls_sha3_ctx *c, uint8_t *out, size_t n); /* SHAKE: n more bytes, again and again */
void atls_sha3_256(const void *data, size_t n, uint8_t out[32]);
void atls_sha3_512(const void *data, size_t n, uint8_t out[64]);
void atls_shake128(const void *data, size_t n, uint8_t *out, size_t outlen);
void atls_shake256(const void *data, size_t n, uint8_t *out, size_t outlen);

size_t atls_hash_len(int alg); /* 0 for an unknown algorithm or a XOF */
int atls_hash_init(atls_hash_ctx *c, int alg);
void atls_hash_update(atls_hash_ctx *c, const void *data, size_t n);
void atls_hash_final(atls_hash_ctx *c, uint8_t *out);
int atls_hash(int alg, const void *data, size_t n, uint8_t *out);

/* ------------------------------------------------------------------ MAC and key derivation */

typedef struct atls_hmac_ctx { /* SHA-256, SHA-384, SHA-512 */
    atls_hash_ctx in, out;
} atls_hmac_ctx;

int atls_hmac_init(atls_hmac_ctx *c, int alg, const void *key, size_t klen);
void atls_hmac_update(atls_hmac_ctx *c, const void *data, size_t n);
void atls_hmac_final(atls_hmac_ctx *c, uint8_t *out);
int atls_hmac(int alg, const void *key, size_t klen, const void *data, size_t n, uint8_t *out);
int atls_hkdf_extract(int alg, const void *salt, size_t slen, const void *ikm, size_t ilen, uint8_t *prk);
int atls_hkdf_expand(int alg, const uint8_t *prk, size_t prklen, const void *info, size_t ilen, uint8_t *out, size_t outlen);
/* TLS 1.3 HKDF-Expand-Label: secret of atls_hash_len(alg) bytes, label without "tls13 " */
int atls_hkdf_expand_label(int alg, const uint8_t *secret, const char *label, const void *ctx, size_t clen, uint8_t *out,
                           size_t outlen);
int atls_pbkdf2_sha256(const void *pw, size_t pwlen, const void *salt, size_t slen, uint32_t iterations, uint8_t *out, size_t outlen);

/* ------------------------------------------------------------------ authenticated encryption */

#define ATLS_AES128_GCM 1
#define ATLS_AES256_GCM 2
#define ATLS_CHACHA20_POLY1305 3

typedef struct atls_aead { /* bitsliced AES (no table), constant-time GHASH; ChaCha20-Poly1305 */
    int alg;
    unsigned rounds;
    uint64_t sk[120];
    uint8_t h[16], key[32];
} atls_aead;

int atls_aead_init(atls_aead *a, int alg, const uint8_t *key, size_t klen); /* 16 or 32 bytes */
/* 12-byte nonce, 16-byte tag; out may be in (in place). ATLS_ERR_LIMIT past the algorithm's
 * bounds, before any buffer is touched: GCM text at most 2^36 - 32 bytes and AAD under 2^61 bytes
 * (SP 800-38D 5.2.1.1); ChaCha20-Poly1305 text at most 274,877,906,880 bytes (RFC 8439 2.8) */
int atls_aead_seal(const atls_aead *a, const uint8_t nonce[12], const void *aad, size_t alen, const uint8_t *in, size_t n, uint8_t *out,
                   uint8_t tag[16]);
/* the tag is checked before anything is decrypted: on ATLS_ERR_VERIFY out is untouched */
int atls_aead_open(const atls_aead *a, const uint8_t nonce[12], const void *aad, size_t alen, const uint8_t *in, size_t n,
                   const uint8_t tag[16], uint8_t *out);
/* ATLS_ERR_LIMIT when n needs the 32-bit block counter to wrap: at most (2^32 - counter) * 64 bytes */
int atls_chacha20(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t *in, uint8_t *out, size_t n);
void atls_poly1305(const uint8_t key[32], const void *msg, size_t n, uint8_t tag[16]);

/* ------------------------------------------------------------------ key exchange */

int atls_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]); /* ATLS_ERR_VERIFY: all-zero result */
void atls_x25519_base(uint8_t pub[32], const uint8_t priv[32]);
int atls_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);
int atls_p256_keygen(uint8_t priv[32], uint8_t pub[65]); /* pub: 0x04 || X || Y */
int atls_p256_public(uint8_t pub[65], const uint8_t priv[32]);
int atls_p256_ecdh(uint8_t shared[32], const uint8_t priv[32], const uint8_t peer[65]); /* checks the point */

#define ATLS_MLKEM768_EK 1184
#define ATLS_MLKEM768_DK 2400
#define ATLS_MLKEM768_CT 1088
#define ATLS_MLKEM768_SS 32
int atls_mlkem768_keygen(uint8_t ek[1184], uint8_t dk[2400]);
void atls_mlkem768_keygen_internal(uint8_t ek[1184], uint8_t dk[2400], const uint8_t d[32], const uint8_t z[32]);
int atls_mlkem768_encaps(uint8_t ct[1088], uint8_t ss[32], const uint8_t ek[1184]);
int atls_mlkem768_encaps_internal(uint8_t ct[1088], uint8_t ss[32], const uint8_t ek[1184], const uint8_t m[32]);
int atls_mlkem768_decaps(uint8_t ss[32], const uint8_t ct[1088], const uint8_t dk[2400]); /* implicit rejection */

/* RFC 10024 X25519MLKEM768 (TLS group 0x11EC): ML-KEM first, X25519 second */
#define ATLS_X25519MLKEM768_CLIENT 1216 /* ek (1184) || X25519 public key (32) */
#define ATLS_X25519MLKEM768_SERVER 1120 /* ciphertext (1088) || X25519 public key (32) */
#define ATLS_X25519MLKEM768_SECRET 2432 /* dk (2400) || X25519 private key (32): the client keeps it */
#define ATLS_X25519MLKEM768_SS 64       /* ML-KEM shared secret (32) || X25519 shared secret (32) */
int atls_x25519mlkem768_keygen(uint8_t share[1216], uint8_t secret[2432]);
int atls_x25519mlkem768_encaps(uint8_t share[1120], uint8_t ss[64], const uint8_t peer[1216]);
int atls_x25519mlkem768_decaps(uint8_t ss[64], const uint8_t peer[1120], const uint8_t secret[2432]);

/* ------------------------------------------------------------------ signatures */

#define ATLS_P256 23
#define ATLS_P384 24

int atls_ed25519_keygen(uint8_t pub[32], uint8_t seed[32]);
void atls_ed25519_public(uint8_t pub[32], const uint8_t seed[32]);
void atls_ed25519_sign(uint8_t sig[64], const void *msg, size_t n, const uint8_t seed[32], const uint8_t pub[32]);
int atls_ed25519_verify(const uint8_t sig[64], const void *msg, size_t n, const uint8_t pub[32]); /* strict: S < L, canonical points */
/* ECDSA over a hash (RFC 6979 nonces); sig is r || s, 64 bytes (P-256) or 96 (P-384); pub is 0x04 || X || Y */
int atls_ecdsa_sign(int curve, uint8_t *sig, const uint8_t *hash, size_t hlen, const uint8_t *priv);
int atls_ecdsa_verify(int curve, const uint8_t *pub, size_t publen, const uint8_t *hash, size_t hlen, const uint8_t *sig, size_t siglen);
/* RSA public-key verification, 2048 to 4096 bits; digest of atls_hash_len(hash) bytes (SHA-2) */
int atls_rsa_verify_pkcs1(int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest, const uint8_t *sig,
                          size_t siglen);
int atls_rsa_verify_pss(int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest, const uint8_t *sig,
                        size_t siglen); /* MGF1 with the same hash, salt as long as the digest */

/* ------------------------------------------------------------------ PEM, X.509, trust */

/* The next PEM block from *pos on: ATLS_OK with label and a DER copy (atls_free), ATLS_CLOSED
 * when no block is left, ATLS_ERR_DECODE for a broken one. Text between blocks is skipped. */
int atls_pem_next(const char *pem, size_t len, size_t *pos, char *label, size_t labelcap, uint8_t **der, size_t *derlen);

#define ATLS_KEY_RSA 1
#define ATLS_KEY_P256 2
#define ATLS_KEY_P384 3
#define ATLS_KEY_ED25519 4

#define ATLS_SIG_RSA_PKCS1_SHA256 1
#define ATLS_SIG_RSA_PKCS1_SHA384 2
#define ATLS_SIG_RSA_PKCS1_SHA512 3
#define ATLS_SIG_RSA_PSS_SHA256 4
#define ATLS_SIG_RSA_PSS_SHA384 5
#define ATLS_SIG_RSA_PSS_SHA512 6
#define ATLS_SIG_ECDSA_SHA256 7
#define ATLS_SIG_ECDSA_SHA384 8
#define ATLS_SIG_ECDSA_SHA512 9
#define ATLS_SIG_ED25519 10

#define ATLS_KU_DIGITAL_SIGNATURE 0x80
#define ATLS_KU_NON_REPUDIATION 0x40
#define ATLS_KU_KEY_ENCIPHERMENT 0x20
#define ATLS_KU_DATA_ENCIPHERMENT 0x10
#define ATLS_KU_KEY_AGREEMENT 0x08
#define ATLS_KU_KEY_CERT_SIGN 0x04
#define ATLS_KU_CRL_SIGN 0x02

#define ATLS_EKU_SERVER 1
#define ATLS_EKU_CLIENT 2
#define ATLS_EKU_ANY 4
#define ATLS_EKU_OTHER 8

#define ATLS_SAN_DNS 2
#define ATLS_SAN_IP 7

#define ATLS_PURPOSE_ANY 0
#define ATLS_PURPOSE_SERVER 1
#define ATLS_PURPOSE_CLIENT 2

typedef struct atls_cert atls_cert;
typedef struct atls_trust atls_trust;

typedef struct atls_x509_info {
    int version; /* 1 or 3 */
    const uint8_t *serial;
    size_t serial_len;
    int64_t not_before, not_after; /* seconds since 1970 (UTC) */
    int key_type, key_bits, sig_alg; /* sig_alg 0: unknown or weak */
    int sig_weak;                     /* signed with SHA-1, MD5 or MD2: never accepted in a chain */
    int is_ca, path_len; /* path_len -1: no limit */
    int has_key_usage, has_ext_key_usage;
    unsigned key_usage, ext_key_usage;
    const uint8_t *ski, *aki; /* key identifiers, NULL when absent */
    size_t ski_len, aki_len;
    size_t n_san; /* DNS names and IP addresses */
    int self_issued;
    const uint8_t *der, *pubkey; /* pubkey: the subjectPublicKey bits (RSAPublicKey, EC point, Ed25519 key) */
    size_t der_len, pubkey_len;
    uint8_t sha256[32]; /* fingerprint */
} atls_x509_info;

int atls_x509_parse(atls_cert **out, const uint8_t *der, size_t len); /* copies der */
int atls_x509_parse_pem(atls_cert ***out, size_t *n, const char *pem, size_t len); /* every CERTIFICATE block */
void atls_x509_free(atls_cert *c);
void atls_x509_free_list(atls_cert **list, size_t n);
void atls_x509_get_info(const atls_cert *c, atls_x509_info *info);
int atls_x509_name(const atls_cert *c, int issuer, char *buf, size_t cap); /* "CN=..., O=..." in UTF-8 */
int atls_x509_san(const atls_cert *c, size_t i, int *type, char *buf, size_t cap); /* ATLS_CLOSED past the last */
int atls_x509_match_host(const atls_cert *c, const char *host); /* DNS (RFC 6125 wildcards) or IPv4 / IPv6 */

typedef struct atls_verify_result {
    size_t depth;          /* certificates in the path, the anchor included */
    size_t path[16];       /* chain indexes from the leaf up; the anchor is (size_t)-1 */
    const atls_cert *anchor;
    int error_index;       /* the chain index the error is about, -1 the anchor or none */
} atls_verify_result;

/* chain[0] is the leaf; the others in any order. now: seconds since 1970. host may be NULL. */
int atls_x509_verify_chain(const atls_trust *t, atls_cert *const *chain, size_t n, const char *host, int64_t now, int purpose,
                           atls_verify_result *res);

int atls_trust_new(atls_trust **out);
int atls_trust_add_der(atls_trust *t, const uint8_t *der, size_t len);
int atls_trust_add_pem(atls_trust *t, const char *pem, size_t len, size_t *added); /* bundles (cacert.pem) too */
int atls_trust_load_system(atls_trust *t, size_t *added); /* WebAssembly: ATLS_ERR_UNSUPPORTED */
size_t atls_trust_count(const atls_trust *t);
void atls_trust_free(atls_trust *t);

/* ------------------------------------------------------------------ TLS 1.3 */

#define ATLS_TLS_AES_128_GCM_SHA256 0x1301
#define ATLS_TLS_AES_256_GCM_SHA384 0x1302
#define ATLS_TLS_CHACHA20_POLY1305_SHA256 0x1303
#define ATLS_GROUP_SECP256R1 0x0017
#define ATLS_GROUP_X25519 0x001D
#define ATLS_GROUP_X25519MLKEM768 0x11EC

#define ATLS_VERIFY_PEER 0          /* client: the server's chain and name (default); server: no client certificate */
#define ATLS_VERIFY_NONE 1          /* client: accept any server certificate (tests only) */
#define ATLS_VERIFY_CLIENT 2        /* server: require and verify a client certificate */
#define ATLS_VERIFY_CLIENT_OPTIONAL 3 /* server: ask for one, verify it when sent */

typedef struct atls_identity atls_identity; /* a certificate chain and its private key */

/* chain: PEM certificates, leaf first; key: PEM PKCS #8 or SEC 1 (Ed25519, ECDSA P-256) */
int atls_identity_new_pem(atls_identity **out, const char *chain, size_t clen, const char *key, size_t klen);
int atls_identity_new_der(atls_identity **out, const uint8_t *const *certs, const size_t *lens, size_t n, const uint8_t *key, size_t klen);
void atls_identity_free(atls_identity *id);

typedef struct atls_config { /* atls_config_init sets the defaults; what it points to must outlive the connections */
    const uint16_t *ciphers;  /* NULL: 0x1301, 0x1302, 0x1303 */
    size_t n_ciphers;
    const uint16_t *groups;   /* NULL: X25519MLKEM768, X25519, secp256r1 */
    size_t n_groups;
    size_t key_shares;        /* client: key shares in the first ClientHello for the first N groups (0: 1, and X25519
                                 too when X25519MLKEM768 comes first) */
    const char *const *alpn;  /* protocols in order of preference ("h2", "http/1.1") */
    size_t n_alpn;
    const atls_trust *trust;  /* client: roots for the server; server: roots for client certificates */
    const atls_identity *identity; /* server: required; client: for client authentication */
    int verify;               /* ATLS_VERIFY_* */
    int64_t now;              /* seconds since 1970 for certificate checks; 0: the OS clock */
    size_t max_handshake;     /* largest handshake message accepted: 0 for 65,536; at most 16,777,215 (else ATLS_ERR_LIMIT) */
    size_t max_fragment;      /* largest plaintext per record sent (0: 16384; else 64 or more) */
} atls_config;

typedef struct atls_conn atls_conn;

typedef struct atls_info {
    int done, server, hrr, peer_verified, client_auth, closed;
    uint16_t version, cipher, group, sig_scheme; /* sig_scheme: the peer's CertificateVerify */
    char alpn[256], sni[256];
    uint32_t key_updates_sent, key_updates_received, tickets;
    uint64_t app_bytes_in, app_bytes_out, records_in, records_out;
    int alert_sent, alert_received; /* -1: none */
    size_t peer_certs;
} atls_info;

void atls_config_init(atls_config *cfg);
/* server_name: a DNS name or IP for SNI and the certificate check; NULL only with ATLS_VERIFY_NONE */
int atls_conn_new_client(atls_conn **out, const atls_config *cfg, const char *server_name);
int atls_conn_new_server(atls_conn **out, const atls_config *cfg);
void atls_conn_free(atls_conn *c);

/* Sans-I/O: the caller moves bytes; nothing here blocks or touches a socket */
int atls_feed_cipher(atls_conn *c, const void *data, size_t n, size_t *taken);
int atls_drain_cipher(atls_conn *c, void *buf, size_t cap, size_t *n);
size_t atls_pending_cipher(const atls_conn *c);
int atls_handshake_step(atls_conn *c); /* ATLS_OK done, ATLS_WANT_READ, ATLS_WANT_WRITE, or an error */
int atls_read_plain(atls_conn *c, void *buf, size_t cap, size_t *n); /* ATLS_OK, _WANT_READ, _CLOSED, error */
int atls_write_plain(atls_conn *c, const void *data, size_t n, size_t *taken);
int atls_key_update(atls_conn *c, int request_peer);
int atls_close_notify(atls_conn *c);
/* zero copy: read straight into the input buffer, send straight from the output buffer */
int atls_cipher_in_buf(atls_conn *c, uint8_t **p, size_t *cap);
int atls_cipher_in_commit(atls_conn *c, size_t n);
int atls_cipher_out_buf(atls_conn *c, const uint8_t **p, size_t *n);
int atls_cipher_out_commit(atls_conn *c, size_t n);

int atls_negotiated_info(const atls_conn *c, atls_info *info);
const char *atls_conn_error(const atls_conn *c); /* why the connection failed, "" when it did not */
size_t atls_peer_cert_count(const atls_conn *c);
const atls_cert *atls_peer_cert(const atls_conn *c, size_t i);

/* the same over blocking callbacks: read returns > 0 bytes, 0 at the end, < 0 an error; write
 * returns the bytes written (> 0) or < 0 */
typedef struct atls_io {
    int (*read)(void *ctx, void *buf, size_t cap);
    int (*write)(void *ctx, const void *buf, size_t n);
    void *ctx;
} atls_io;

int atls_handshake(atls_conn *c, const atls_io *io);
int atls_io_read(atls_conn *c, const atls_io *io, void *buf, size_t cap, size_t *n);
int atls_io_write(atls_conn *c, const atls_io *io, const void *buf, size_t n);
int atls_io_close(atls_conn *c, const atls_io *io);

/* known-answer tests of every primitive and a TLS 1.3 handshake in memory: 0 when all pass */
int atls_selftest(char *report, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
