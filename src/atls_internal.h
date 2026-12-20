/*
 * atls_internal.h - shared by the library's sources, its tests and the CLI; never installed.
 * Every global symbol is atls_*. WebAssembly builds (__wasm__) see no C library header at all:
 * memory functions are compiler built-ins (memory.copy / memory.fill).
 */
#ifndef ATLS_INTERNAL_H
#define ATLS_INTERNAL_H

#include "acuens_tls.h"

#if defined(__wasm__)
#define ATLS_MEMCPY(d, s, n) __builtin_memcpy((d), (s), (n))
#define ATLS_MEMMOVE(d, s, n) __builtin_memmove((d), (s), (n))
#define ATLS_MEMSET(d, c, n) __builtin_memset((d), (c), (n))
#else
#include <string.h>
#define ATLS_MEMCPY(d, s, n) memcpy((d), (s), (n))
#define ATLS_MEMMOVE(d, s, n) memmove((d), (s), (n))
#define ATLS_MEMSET(d, c, n) memset((d), (c), (n))
#endif

/* never called with a null pointer, not even for 0 bytes */
static inline void atls_cpy(void *d, const void *s, size_t n) {
    if (n) ATLS_MEMCPY(d, s, n);
}
static inline void atls_mov(void *d, const void *s, size_t n) {
    if (n) ATLS_MEMMOVE(d, s, n);
}
static inline void atls_zero(void *d, size_t n) {
    if (n) ATLS_MEMSET(d, 0, n);
}
static inline int atls_cmp(const void *a, const void *b, size_t n) { /* public data only */
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    size_t i;
    for (i = 0; i < n; i++)
        if (x[i] != y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
}
static inline size_t atls_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

/* ------------------------------------------------------------------ bytes */

static inline uint32_t atls_be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static inline uint64_t atls_be64(const uint8_t *p) { return (uint64_t)atls_be32(p) << 32 | atls_be32(p + 4); }
static inline uint32_t atls_le32(const uint8_t *p) {
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
}
static inline uint64_t atls_le64(const uint8_t *p) { return (uint64_t)atls_le32(p + 4) << 32 | atls_le32(p); }
static inline void atls_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24), p[1] = (uint8_t)(v >> 16), p[2] = (uint8_t)(v >> 8), p[3] = (uint8_t)v;
}
static inline void atls_put_be64(uint8_t *p, uint64_t v) {
    atls_put_be32(p, (uint32_t)(v >> 32));
    atls_put_be32(p + 4, (uint32_t)v);
}
static inline void atls_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)(v >> 16), p[3] = (uint8_t)(v >> 24);
}
static inline void atls_put_le64(uint8_t *p, uint64_t v) {
    atls_put_le32(p, (uint32_t)v);
    atls_put_le32(p + 4, (uint32_t)(v >> 32));
}

/* ------------------------------------------------------------------ memory */

void *atls_zalloc(size_t n); /* zeroed; atls_alloc (public) gives NULL on failure or n == 0 */
int atls_drbg_bytes(void *dst, size_t n);
/* v > max over 64 bits: a size_t bound that no compiler folds away on 32-bit targets */
int atls_above(uint64_t v, uint64_t max); /* the DRBG of atls_rng_seed: ATLS_ERR_RNG until seeded */
void atls_free_wipe(void *p, size_t n);

typedef struct atls_buf { /* a growable byte buffer; oom is sticky */
    uint8_t *p;
    size_t n, cap, max;   /* max: 0 no limit */
    int oom;
} atls_buf;

int atls_buf_reserve(atls_buf *b, size_t extra);
void atls_buf_put(atls_buf *b, const void *d, size_t n);
void atls_buf_u8(atls_buf *b, unsigned v);
void atls_buf_u16(atls_buf *b, unsigned v);
void atls_buf_u24(atls_buf *b, uint32_t v);
void atls_buf_free(atls_buf *b); /* wipes */

/* ------------------------------------------------------------------ hashing helpers */

int atls_hash_block(int alg); /* HMAC block size: 64 or 128 */
void atls_hash_copy(atls_hash_ctx *dst, const atls_hash_ctx *src);
void atls_keccak_f1600(uint64_t st[25]);
void atls_shake_absorb2(atls_sha3_ctx *c, int alg, const uint8_t *a, size_t an, const uint8_t *b, size_t bn);

/* ------------------------------------------------------------------ big numbers (32-bit limbs, little-endian order) */

#define ATLS_BN_MAX 130 /* 4096 bits and two spare limbs */

uint32_t atls_bn_m0(uint32_t m0); /* -m^-1 mod 2^32 for odd m0 */
void atls_bn_decode(uint32_t *x, size_t n, const uint8_t *b, size_t blen); /* big-endian bytes, blen <= 4n */
void atls_bn_encode(uint8_t *b, size_t blen, const uint32_t *x, size_t n);
uint32_t atls_bn_add(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n); /* carry */
uint32_t atls_bn_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n); /* borrow */
void atls_bn_select(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t mask, size_t n); /* mask ? a : b */
int atls_bn_cmp(const uint32_t *a, const uint32_t *b, size_t n); /* public data only */
uint32_t atls_bn_is_zero(const uint32_t *a, size_t n);           /* 1 or 0, constant time */
uint32_t atls_bn_lt(const uint32_t *a, const uint32_t *b, size_t n); /* 1 when a < b, constant time */
void atls_bn_mont_mul(uint32_t *r, const uint32_t *a, const uint32_t *b, const uint32_t *m, uint32_t m0i, size_t n);
void atls_bn_rr(uint32_t *rr, const uint32_t *m, size_t n); /* R^2 mod m, R = 2^(32n) */
size_t atls_bn_bits(const uint32_t *a, size_t n);

/* ------------------------------------------------------------------ elliptic curves (P-256, P-384) */

int atls_ec_size(int curve); /* 32, 48 or 0 */
int atls_ec_check_point(int curve, const uint8_t *pub, size_t len);
int atls_ec_mul(int curve, uint8_t *out_x, uint8_t *out_pub, const uint8_t *scalar, const uint8_t *pub); /* pub NULL: the generator */
int atls_ecdsa_sig_from_der(int curve, const uint8_t *der, size_t len, uint8_t *rs);
size_t atls_ecdsa_sig_to_der(const uint8_t *rs, size_t half, uint8_t *der); /* der: 2 * half + 9 bytes */

/* RSA without the key size floor: the RFC 8448 traces use a 1024-bit key */
int atls_rsa_verify_raw(int pss, int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest,
                        const uint8_t *sig, size_t siglen, int salt);

/* ------------------------------------------------------------------ DER */

typedef struct atls_slice {
    const uint8_t *p;
    size_t n;
} atls_slice;

int atls_der_next(atls_slice *in, unsigned *tag, atls_slice *val);    /* strict DER; advances in */
int atls_der_get(atls_slice *in, unsigned tag, atls_slice *val);      /* the next element, of this tag */
int atls_der_opt(atls_slice *in, unsigned tag, atls_slice *val);      /* 1 present, 0 absent, < 0 malformed */
int atls_der_uint(atls_slice v, atls_slice *mag);                     /* a non-negative minimal INTEGER, its magnitude */
int atls_der_small(atls_slice v, long max, long *out);               /* a small non-negative INTEGER */
int atls_der_check(const uint8_t *p, size_t n, int depth);           /* a well-formed TLV tree, depth bounded */
int atls_oid_is(atls_slice oid, const char *der_oid);                /* der_oid: "\x06\x09..." as written in DER */

size_t atls_derw_begin(atls_buf *b, unsigned tag);
void atls_derw_end(atls_buf *b, size_t pos);
void atls_derw_put(atls_buf *b, unsigned tag, const void *d, size_t n);

/* base64 without tables (private keys pass through it) */
int atls_b64_decode(const char *s, size_t n, uint8_t *out, size_t *outlen);

/* ------------------------------------------------------------------ X.509 */

#define ATLS_MAX_CHAIN 10

struct atls_cert {
    uint8_t *der;
    size_t len;
    atls_slice tbs, sig, serial, issuer, subject, spki, pub, rsa_n, rsa_e, san, ski, aki, nc;
    int unknown_critical, version, key_type, key_bits, sig_alg, sig_hash, pss_salt;
    int64_t not_before, not_after;
    int is_ca, path_len, has_bc, has_ku, has_eku;
    unsigned ku, eku;
    uint8_t fp[32];
};

struct atls_trust {
    atls_cert **c;
    size_t n, cap;
};

struct atls_identity {
    atls_cert *chain[ATLS_MAX_CHAIN];
    size_t n;
    int key_type;
    uint8_t priv[32], pub[65];
};

/* a signature by cert's key over msg; scheme: a TLS SignatureScheme (0x0403, 0x0804, 0x0807...) */
int atls_x509_verify_scheme(const atls_cert *c, unsigned scheme, const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen, int min_rsa);
/* tests: a client that already sent ch (RFC 8448 traces), with RSA keys down to 1024 bits */
int atls_test_client_replay(atls_conn *c, const uint8_t *ch, size_t chlen, const uint8_t x25519_priv[32]);
/* tests: 1 a wrong Finished, 2 a wrong CertificateVerify, 4 a Hello without supported_versions, 8 every
 * outgoing plaintext handshake message mutated from seed, 16 a KeyUpdate of value 2, 32 a server
 * CertificateRequest of 40 schemes with Ed25519 last, 64 atls_write_plain of 0 bytes sends an empty record,
 * 128 seed zero bytes of padding in every encrypted record, 256 a server key share one byte short,
 * 1024 the client's X25519MLKEM768 decapsulation key fails its hash check */
void atls_test_set(atls_conn *c, unsigned flags, uint32_t seed);
int atls_test_wiped(const atls_conn *c); /* tests: 1 the handshake secrets are zero, 2 both record keys too */
int atls_x509_parse_ip(const char *s, uint8_t ip[16], size_t *len); /* 4 or 16 bytes; 0 when not an address */
int atls_time_to_unix(int y, int mo, int d, int h, int mi, int s, int64_t *out);

typedef struct atls_certgen { /* the self-test, loopback and tests make their certificates */
    const char *cn;
    const char *const *dns;
    size_t n_dns;
    const uint8_t *ip;
    size_t ip_len;
    int64_t not_before, not_after;
    int ca, path_len; /* path_len < 0: none */
    int has_ku;
    unsigned ku, eku; /* eku 0: no extension; ATLS_EKU_* bits */
    int key_type;     /* ATLS_KEY_ED25519 or ATLS_KEY_P256 */
    const uint8_t *pub;
    const atls_cert *issuer; /* NULL: self-signed with the subject key */
    int signer_type;
    const uint8_t *signer_priv, *signer_pub;
    int critical_unknown, sha1, dup_ski; /* tests: an unknown critical extension, a SHA-1 OID, SKI twice */
    const char *nc_dns;                  /* name constraints: one DNS subtree, permitted (excluded with nc_exclude) */
    int nc_exclude, nc_minimum; /* tests: a GeneralSubtree with minimum 1 (never allowed) */
    const uint8_t *ext;         /* tests: whole Extension TLVs added as they are */
    size_t ext_len;
    uint32_t serial;
} atls_certgen;

int atls_certgen_make(uint8_t **der, size_t *len, const atls_certgen *g);
int atls_identity_new_raw(atls_identity **out, const uint8_t *const *certs, const size_t *lens, size_t n, int key_type, const uint8_t *priv);
int atls_pkcs8_make(atls_buf *out, int key_type, const uint8_t *priv); /* tests: a PKCS #8 DER private key */

/* ------------------------------------------------------------------ OS (atls_os.c) */

int atls_os_random(void *dst, size_t n);
int64_t atls_os_time(void);        /* seconds since 1970, -1 without a clock */
uint64_t atls_os_ticks_ns(void);   /* a monotonic clock for --bench, 0 without one */
int atls_os_system_roots(atls_trust *t, size_t *added);

/* ------------------------------------------------------------------ text */

size_t atls_put_str(char *buf, size_t cap, size_t at, const char *s); /* NUL-terminated append, cut at cap */
size_t atls_put_uint(char *buf, size_t cap, size_t at, uint64_t v);
size_t atls_put_hex(char *buf, size_t cap, size_t at, const uint8_t *p, size_t n);
int atls_hex_decode(const char *s, uint8_t *out, size_t outlen); /* exactly 2 * outlen hex digits */

/* the in-memory client-server run of the self-test, --bench and the CLI's loopback (atls_self.c) */
typedef struct atls_loop_opts {
    uint16_t group, cipher; /* 0: the defaults */
    int hrr, key_update, ed25519_leaf, mutual;
    uint64_t bytes;         /* each way */
} atls_loop_opts;

typedef struct atls_loop_result {
    int rc;
    char error[200];
    atls_info client, server;
    size_t chain_len;
    uint64_t hs_ns, xfer_ns;
} atls_loop_result;

int atls_loopback(const atls_loop_opts *o, atls_loop_result *r);
int atls_bench(char *report, size_t cap, double *vals, size_t nvals);

#endif
