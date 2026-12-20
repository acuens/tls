/*
 * atls_sha2.c - SHA-256, SHA-384, SHA-512 (FIPS 180-4), the hash dispatcher, HMAC (RFC 2104),
 * HKDF (RFC 5869) with TLS 1.3's HKDF-Expand-Label (RFC 8446), PBKDF2-HMAC-SHA256 (RFC 8018).
 * SHA-256's round constants and initial value are the high halves of SHA-512's.
 */
#include "atls_internal.h"

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull,
    0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull, 0x12835b0145706fbeull,
    0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull, 0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull, 0x983e5152ee66dfabull,
    0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull,
    0x53380d139d95b3dfull, 0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull, 0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull,
    0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull,
    0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull, 0xca273eceea26619cull,
    0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull,
    0x113f9804bef90daeull, 0x1b710b35131c471bull, 0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull};

static const uint64_t IV512[8] = {0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
                                  0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull};
static const uint64_t IV384[8] = {0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
                                  0x67332667ffc00b31ull, 0x8eb44a8768581511ull, 0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull};

#define ROR32(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define ROR64(x, n) ((x) >> (n) | (x) << (64 - (n)))

static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[16], s[8];
    int i, j;
    for (i = 0; i < 16; i++) w[i] = atls_be32(p + 4 * i);
    for (i = 0; i < 8; i++) s[i] = h[i];
    for (i = 0; i < 64; i++) {
        uint32_t t1, t2, a = s[0], e = s[4];
        if (i >= 16) {
            uint32_t x = w[(i + 1) & 15], y = w[(i + 14) & 15];
            w[i & 15] += (ROR32(y, 17) ^ ROR32(y, 19) ^ (y >> 10)) + w[(i + 9) & 15] + (ROR32(x, 7) ^ ROR32(x, 18) ^ (x >> 3));
        }
        t1 = s[7] + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & s[5]) ^ (~e & s[6])) + (uint32_t)(K512[i] >> 32) + w[i & 15];
        t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
        for (j = 7; j > 0; j--) s[j] = s[j - 1];
        s[4] += t1;
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) h[i] += s[i];
}

static void sha512_block(uint64_t h[8], const uint8_t *p) {
    uint64_t w[16], s[8];
    int i, j;
    for (i = 0; i < 16; i++) w[i] = atls_be64(p + 8 * i);
    for (i = 0; i < 8; i++) s[i] = h[i];
    for (i = 0; i < 80; i++) {
        uint64_t t1, t2, a = s[0], e = s[4];
        if (i >= 16) {
            uint64_t x = w[(i + 1) & 15], y = w[(i + 14) & 15];
            w[i & 15] += (ROR64(y, 19) ^ ROR64(y, 61) ^ (y >> 6)) + w[(i + 9) & 15] + (ROR64(x, 1) ^ ROR64(x, 8) ^ (x >> 7));
        }
        t1 = s[7] + (ROR64(e, 14) ^ ROR64(e, 18) ^ ROR64(e, 41)) + ((e & s[5]) ^ (~e & s[6])) + K512[i] + w[i & 15];
        t2 = (ROR64(a, 28) ^ ROR64(a, 34) ^ ROR64(a, 39)) + ((a & s[1]) ^ (a & s[2]) ^ (s[1] & s[2]));
        for (j = 7; j > 0; j--) s[j] = s[j - 1];
        s[4] += t1;
        s[0] = t1 + t2;
    }
    for (i = 0; i < 8; i++) h[i] += s[i];
}

/* ------------------------------------------------------------------ SHA-256 */

void atls_sha256_init(atls_sha256_ctx *c) {
    int i;
    for (i = 0; i < 8; i++) c->h[i] = (uint32_t)(IV512[i] >> 32);
    c->len = 0;
}

void atls_sha256_update(atls_sha256_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    size_t used = (size_t)(c->len & 63);
    c->len += n;
    if (used) {
        size_t k = 64 - used < n ? 64 - used : n;
        atls_cpy(c->buf + used, p, k);
        p += k, n -= k;
        if (used + k < 64) return;
        sha256_block(c->h, c->buf);
    }
    for (; n >= 64; p += 64, n -= 64) sha256_block(c->h, p);
    atls_cpy(c->buf, p, n);
}

void atls_sha256_final(atls_sha256_ctx *c, uint8_t out[32]) {
    size_t used = (size_t)(c->len & 63);
    uint64_t bits = c->len << 3;
    int i;
    c->buf[used++] = 0x80;
    if (used > 56) {
        atls_zero(c->buf + used, 64 - used);
        sha256_block(c->h, c->buf);
        used = 0;
    }
    atls_zero(c->buf + used, 56 - used);
    atls_put_be64(c->buf + 56, bits);
    sha256_block(c->h, c->buf);
    for (i = 0; i < 8; i++) atls_put_be32(out + 4 * i, c->h[i]);
    atls_wipe(c, sizeof *c);
}

void atls_sha256(const void *data, size_t n, uint8_t out[32]) {
    atls_sha256_ctx c;
    atls_sha256_init(&c);
    atls_sha256_update(&c, data, n);
    atls_sha256_final(&c, out);
}

/* ------------------------------------------------------------------ SHA-512, SHA-384 */

static void sha512_start(atls_sha512_ctx *c, const uint64_t *iv, unsigned outlen) {
    int i;
    for (i = 0; i < 8; i++) c->h[i] = iv[i];
    c->len = c->len_hi = 0;
    c->outlen = outlen;
}

void atls_sha512_init(atls_sha512_ctx *c) { sha512_start(c, IV512, 64); }
void atls_sha384_init(atls_sha512_ctx *c) { sha512_start(c, IV384, 48); }

void atls_sha512_update(atls_sha512_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    size_t used = (size_t)(c->len & 127);
    uint64_t prev = c->len;
    c->len += (uint64_t)n;
    if (c->len < prev) c->len_hi++; /* the carry into the high 64 bits (FIPS 180-4 5.1.2) */
    if (used) {
        size_t k = 128 - used < n ? 128 - used : n;
        atls_cpy(c->buf + used, p, k);
        p += k, n -= k;
        if (used + k < 128) return;
        sha512_block(c->h, c->buf);
    }
    for (; n >= 128; p += 128, n -= 128) sha512_block(c->h, p);
    atls_cpy(c->buf, p, n);
}

void atls_sha384_update(atls_sha512_ctx *c, const void *data, size_t n) { atls_sha512_update(c, data, n); }

static void sha512_finish(atls_sha512_ctx *c, uint8_t *out) {
    size_t used = (size_t)(c->len & 127);
    uint8_t full[64];
    unsigned i;
    c->buf[used++] = 0x80;
    if (used > 112) {
        atls_zero(c->buf + used, 128 - used);
        sha512_block(c->h, c->buf);
        used = 0;
    }
    atls_zero(c->buf + used, 112 - used);
    atls_put_be64(c->buf + 112, (c->len_hi << 3) | (c->len >> 61)); /* the 128-bit bit length, big-endian */
    atls_put_be64(c->buf + 120, c->len << 3);
    sha512_block(c->h, c->buf);
    for (i = 0; i < 8; i++) atls_put_be64(full + 8 * i, c->h[i]);
    atls_cpy(out, full, c->outlen);
    atls_wipe(full, sizeof full);
    atls_wipe(c, sizeof *c);
}

void atls_sha512_final(atls_sha512_ctx *c, uint8_t out[64]) { sha512_finish(c, out); }
void atls_sha384_final(atls_sha512_ctx *c, uint8_t out[48]) { sha512_finish(c, out); }

void atls_sha512(const void *data, size_t n, uint8_t out[64]) {
    atls_sha512_ctx c;
    atls_sha512_init(&c);
    atls_sha512_update(&c, data, n);
    atls_sha512_final(&c, out);
}

void atls_sha384(const void *data, size_t n, uint8_t out[48]) {
    atls_sha512_ctx c;
    atls_sha384_init(&c);
    atls_sha512_update(&c, data, n);
    sha512_finish(&c, out);
}

/* ------------------------------------------------------------------ any hash */

size_t atls_hash_len(int alg) {
    switch (alg) {
    case ATLS_SHA256: case ATLS_SHA3_256: return 32;
    case ATLS_SHA384: return 48;
    case ATLS_SHA512: case ATLS_SHA3_512: return 64;
    default: return 0;
    }
}

int atls_hash_block(int alg) { return alg == ATLS_SHA256 ? 64 : 128; }

int atls_hash_init(atls_hash_ctx *c, int alg) {
    c->alg = alg;
    switch (alg) {
    case ATLS_SHA256: atls_sha256_init(&c->u.s256); return ATLS_OK;
    case ATLS_SHA384: atls_sha384_init(&c->u.s512); return ATLS_OK;
    case ATLS_SHA512: atls_sha512_init(&c->u.s512); return ATLS_OK;
    case ATLS_SHA3_256: case ATLS_SHA3_512: return atls_sha3_init(&c->u.s3, alg);
    default: return ATLS_ERR_UNSUPPORTED;
    }
}

void atls_hash_update(atls_hash_ctx *c, const void *data, size_t n) {
    if (c->alg == ATLS_SHA256)
        atls_sha256_update(&c->u.s256, data, n);
    else if (c->alg == ATLS_SHA384 || c->alg == ATLS_SHA512)
        atls_sha512_update(&c->u.s512, data, n);
    else
        atls_sha3_update(&c->u.s3, data, n);
}

void atls_hash_final(atls_hash_ctx *c, uint8_t *out) {
    if (c->alg == ATLS_SHA256)
        atls_sha256_final(&c->u.s256, out);
    else if (c->alg == ATLS_SHA384 || c->alg == ATLS_SHA512)
        sha512_finish(&c->u.s512, out);
    else
        atls_sha3_final(&c->u.s3, out);
}

void atls_hash_copy(atls_hash_ctx *dst, const atls_hash_ctx *src) { atls_cpy(dst, src, sizeof *dst); }

int atls_hash(int alg, const void *data, size_t n, uint8_t *out) {
    atls_hash_ctx c;
    int rc = atls_hash_init(&c, alg);
    if (rc) return rc;
    atls_hash_update(&c, data, n);
    atls_hash_final(&c, out);
    return ATLS_OK;
}

/* ------------------------------------------------------------------ HMAC */

int atls_hmac_init(atls_hmac_ctx *c, int alg, const void *key, size_t klen) {
    uint8_t k[128], pad[128];
    size_t bl, i;
    if (alg != ATLS_SHA256 && alg != ATLS_SHA384 && alg != ATLS_SHA512) return ATLS_ERR_UNSUPPORTED;
    bl = (size_t)atls_hash_block(alg);
    atls_zero(k, sizeof k);
    if (klen > bl)
        atls_hash(alg, key, klen, k);
    else
        atls_cpy(k, key, klen);
    for (i = 0; i < bl; i++) pad[i] = (uint8_t)(k[i] ^ 0x36);
    atls_hash_init(&c->in, alg);
    atls_hash_update(&c->in, pad, bl);
    for (i = 0; i < bl; i++) pad[i] = (uint8_t)(k[i] ^ 0x5c);
    atls_hash_init(&c->out, alg);
    atls_hash_update(&c->out, pad, bl);
    atls_wipe(k, sizeof k);
    atls_wipe(pad, sizeof pad);
    return ATLS_OK;
}

void atls_hmac_update(atls_hmac_ctx *c, const void *data, size_t n) { atls_hash_update(&c->in, data, n); }

void atls_hmac_final(atls_hmac_ctx *c, uint8_t *out) {
    uint8_t ih[64];
    atls_hash_final(&c->in, ih);
    atls_hash_update(&c->out, ih, atls_hash_len(c->out.alg));
    atls_hash_final(&c->out, out);
    atls_wipe(ih, sizeof ih);
}

int atls_hmac(int alg, const void *key, size_t klen, const void *data, size_t n, uint8_t *out) {
    atls_hmac_ctx c;
    int rc = atls_hmac_init(&c, alg, key, klen);
    if (rc) return rc;
    atls_hmac_update(&c, data, n);
    atls_hmac_final(&c, out);
    return ATLS_OK;
}

/* ------------------------------------------------------------------ HKDF, PBKDF2 */

int atls_hkdf_extract(int alg, const void *salt, size_t slen, const void *ikm, size_t ilen, uint8_t *prk) {
    return atls_hmac(alg, salt, slen, ikm, ilen, prk);
}

int atls_hkdf_expand(int alg, const uint8_t *prk, size_t prklen, const void *info, size_t ilen, uint8_t *out, size_t outlen) {
    uint8_t t[64], ctr = 0;
    size_t hl = atls_hash_len(alg), done = 0, tl = 0;
    if (!hl || alg >= ATLS_SHA3_256) return ATLS_ERR_UNSUPPORTED;
    if (outlen > 255 * hl) return ATLS_ERR_LIMIT;
    while (done < outlen) {
        atls_hmac_ctx c;
        size_t k;
        ctr++;
        atls_hmac_init(&c, alg, prk, prklen);
        atls_hmac_update(&c, t, tl);
        atls_hmac_update(&c, info, ilen);
        atls_hmac_update(&c, &ctr, 1);
        atls_hmac_final(&c, t);
        tl = hl;
        k = outlen - done < hl ? outlen - done : hl;
        atls_cpy(out + done, t, k);
        done += k;
    }
    atls_wipe(t, sizeof t);
    return ATLS_OK;
}

int atls_hkdf_expand_label(int alg, const uint8_t *secret, const char *label, const void *ctx, size_t clen, uint8_t *out,
                           size_t outlen) {
    uint8_t info[2 + 1 + 255 + 1 + 255];
    size_t ll = atls_strlen(label), n = 0;
    if (ll + 6 > 255 || clen > 255 || outlen > 65535) return ATLS_ERR_ARG;
    info[n++] = (uint8_t)(outlen >> 8);
    info[n++] = (uint8_t)outlen;
    info[n++] = (uint8_t)(ll + 6);
    atls_cpy(info + n, "tls13 ", 6);
    atls_cpy(info + n + 6, label, ll);
    n += ll + 6;
    info[n++] = (uint8_t)clen;
    atls_cpy(info + n, ctx, clen);
    n += clen;
    return atls_hkdf_expand(alg, secret, atls_hash_len(alg), info, n, out, outlen);
}

int atls_pbkdf2_sha256(const void *pw, size_t pwlen, const void *salt, size_t slen, uint32_t iterations, uint8_t *out, size_t outlen) {
    atls_hmac_ctx base, c;
    uint8_t u[32], t[32], ctr[4];
    uint32_t blk = 0, i;
    size_t done = 0, j;
    if (!iterations) return ATLS_ERR_ARG;
    if (atls_above(outlen, 0xffffffffull * 32u)) return ATLS_ERR_LIMIT; /* RFC 8018 5.2: (2^32 - 1) * hLen */
    atls_hmac_init(&base, ATLS_SHA256, pw, pwlen);
    while (done < outlen) {
        size_t k;
        atls_put_be32(ctr, ++blk);
        c = base;
        atls_hmac_update(&c, salt, slen);
        atls_hmac_update(&c, ctr, 4);
        atls_hmac_final(&c, u);
        atls_cpy(t, u, 32);
        for (i = 1; i < iterations; i++) {
            c = base;
            atls_hmac_update(&c, u, 32);
            atls_hmac_final(&c, u);
            for (j = 0; j < 32; j++) t[j] ^= u[j];
        }
        k = outlen - done < 32 ? outlen - done : 32;
        atls_cpy(out + done, t, k);
        done += k;
    }
    atls_wipe(&base, sizeof base);
    atls_wipe(&c, sizeof c);
    atls_wipe(u, sizeof u);
    atls_wipe(t, sizeof t);
    return ATLS_OK;
}
