/*
 * atls_mlkem.c - ML-KEM-768 (FIPS 203) and the X25519MLKEM768 hybrid (RFC 10024).
 *
 * Coefficients stay fully reduced in [0, q), q = 3329; products are reduced with a Barrett
 * multiplication, never a division, and Compress uses an exact multiply-and-shift in place of
 * the division by q, so no instruction's timing depends on a secret. Matrix entries are sampled
 * when they are needed (one polynomial at a time), which keeps the stack small for WebAssembly.
 * Decapsulation always re-encrypts and selects the key with masks (implicit rejection).
 */
#include "atls_internal.h"

#define Q 3329u
#define K 3
#define POLYB 384 /* a 12-bit encoded polynomial */

static const uint16_t ZETAS[128] = {
    1,    1729, 2580, 3289, 2642, 630,  1897, 848,  1062, 1919, 193,  797,  2786, 3260, 569,  1746, 296,  2447, 1339, 1476, 3046, 56,
    2240, 1333, 1426, 2094, 535,  2882, 2393, 2879, 1974, 821,  289,  331,  3253, 1756, 1197, 2304, 2277, 2055, 650,  1977, 2513, 632,
    2865, 33,   1320, 1915, 2319, 1435, 807,  452,  1438, 2868, 1534, 2402, 2647, 2617, 1481, 648,  2474, 3110, 1227, 910,  17,   2761,
    583,  2649, 1637, 723,  2288, 1100, 1409, 2662, 3281, 233,  756,  2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952,  1461, 2687,
    939,  2308, 2437, 2388, 733,  2337, 268,  641,  1584, 2298, 2037, 3220, 375,  2549, 2090, 1645, 1063, 319,  2773, 757,  2099, 561,
    2466, 2594, 2804, 1092, 403,  1026, 1143, 2150, 2775, 886,  1722, 1212, 1874, 1029, 2110, 2935, 885,  2154};

static uint16_t red(uint32_t x) { /* x mod q for x < 2^32: one Barrett step, one masked subtraction */
    uint32_t t = (uint32_t)(((uint64_t)x * 1290167u) >> 32), r = x - t * Q;
    r -= Q;
    r += Q & (0u - (r >> 31));
    return (uint16_t)r;
}

static uint16_t addq(uint32_t a, uint32_t b) {
    uint32_t r = a + b - Q;
    return (uint16_t)(r + (Q & (0u - (r >> 31))));
}

static uint16_t subq(uint32_t a, uint32_t b) {
    uint32_t r = a - b;
    return (uint16_t)(r + (Q & (0u - (r >> 31))));
}

static void ntt(uint16_t f[256]) {
    unsigned len, start, j, k = 1;
    for (len = 128; len >= 2; len >>= 1)
        for (start = 0; start < 256; start += 2 * len) {
            uint32_t z = ZETAS[k++];
            for (j = start; j < start + len; j++) {
                uint16_t t = red(z * f[j + len]);
                f[j + len] = subq(f[j], t);
                f[j] = addq(f[j], t);
            }
        }
}

static void invntt(uint16_t f[256]) {
    unsigned len, start, j, k = 127;
    for (len = 2; len <= 128; len <<= 1)
        for (start = 0; start < 256; start += 2 * len) {
            uint32_t z = ZETAS[k--];
            for (j = start; j < start + len; j++) {
                uint16_t t = f[j];
                f[j] = addq(t, f[j + len]);
                f[j + len] = red(z * subq(f[j + len], t));
            }
        }
    for (j = 0; j < 256; j++) f[j] = red(f[j] * 3303u); /* 128^-1 mod q */
}

static void basemul_acc(uint16_t r[256], const uint16_t a[256], const uint16_t b[256]) { /* r += a o b in the NTT domain */
    unsigned i;
    for (i = 0; i < 128; i++) {
        uint32_t g = ZETAS[64 + (i >> 1)], a0 = a[2 * i], a1 = a[2 * i + 1], b0 = b[2 * i], b1 = b[2 * i + 1];
        if (i & 1) g = Q - g;
        r[2 * i] = addq(r[2 * i], red(a0 * b0 + red(a1 * b1) * g));
        r[2 * i + 1] = addq(r[2 * i + 1], red(a0 * b1 + a1 * b0));
    }
}

static void sample_ntt(uint16_t a[256], const uint8_t rho[32], uint8_t x, uint8_t y) {
    atls_sha3_ctx c;
    uint8_t xy[2], b[168];
    unsigned n = 0, k;
    xy[0] = x, xy[1] = y;
    atls_shake_absorb2(&c, ATLS_SHAKE128, rho, 32, xy, 2);
    while (n < 256) {
        atls_shake_squeeze(&c, b, sizeof b);
        for (k = 0; k + 3 <= sizeof b && n < 256; k += 3) {
            uint16_t d1 = (uint16_t)(b[k] | (b[k + 1] & 15) << 8), d2 = (uint16_t)(b[k + 1] >> 4 | b[k + 2] << 4);
            if (d1 < Q) a[n++] = d1;
            if (d2 < Q && n < 256) a[n++] = d2;
        }
    }
}

static void cbd2(uint16_t f[256], const uint8_t seed[32], uint8_t nonce) { /* SamplePolyCBD_2(PRF_2(seed, nonce)) */
    uint8_t b[128];
    unsigned i;
    atls_sha3_ctx c;
    atls_shake_absorb2(&c, ATLS_SHAKE256, seed, 32, &nonce, 1);
    atls_shake_squeeze(&c, b, sizeof b);
    atls_wipe(&c, sizeof c);
    for (i = 0; i < 128; i++) {
        uint32_t v = b[i], x0 = (v & 1) + ((v >> 1) & 1), y0 = ((v >> 2) & 1) + ((v >> 3) & 1), x1 = ((v >> 4) & 1) + ((v >> 5) & 1),
                 y1 = ((v >> 6) & 1) + ((v >> 7) & 1);
        f[2 * i] = subq(x0, y0);
        f[2 * i + 1] = subq(x1, y1);
    }
    atls_wipe(b, sizeof b);
}

static void pack_bits(uint8_t *out, const uint16_t *a, unsigned d) {
    uint32_t acc = 0;
    unsigned bits = 0, i;
    for (i = 0; i < 256; i++) {
        acc |= (uint32_t)a[i] << bits;
        bits += d;
        while (bits >= 8) *out++ = (uint8_t)acc, acc >>= 8, bits -= 8;
    }
}

static void unpack_bits(uint16_t *a, const uint8_t *in, unsigned d) {
    uint32_t acc = 0;
    unsigned bits = 0, i;
    for (i = 0; i < 256; i++) {
        while (bits < d) acc |= (uint32_t)*in++ << bits, bits += 8;
        a[i] = (uint16_t)(acc & ((1u << d) - 1));
        acc >>= d;
        bits -= d;
    }
}

static void decode12(uint16_t *a, const uint8_t *in) { /* ByteDecode_12, mod q */
    unsigned i;
    unpack_bits(a, in, 12);
    for (i = 0; i < 256; i++) a[i] = subq(a[i], Q); /* below 4096 < 2q: one masked subtraction */
}

static uint16_t compress(uint16_t x, unsigned d) { /* round(2^d x / q) mod 2^d, exact without a division */
    uint64_t v = ((uint64_t)x << (d + 1)) + Q;
    return (uint16_t)((uint32_t)((v * 42276205574ull) >> 48) & ((1u << d) - 1));
}

static uint16_t decompress(uint16_t y, unsigned d) { return (uint16_t)(((uint32_t)y * Q + (1u << (d - 1))) >> d); }

/* ------------------------------------------------------------------ K-PKE */

static void pke_keygen(uint8_t ek[1184], uint8_t dkp[1152], const uint8_t d[32]) {
    uint8_t in[33], g[64];
    uint16_t s[K][256], e[256], t[256], a[256];
    int i, j;
    atls_cpy(in, d, 32);
    in[32] = K;
    atls_sha3_512(in, 33, g); /* rho = g[0..32), sigma = g[32..64) */
    for (i = 0; i < K; i++) {
        cbd2(s[i], g + 32, (uint8_t)i);
        ntt(s[i]);
    }
    for (i = 0; i < K; i++) {
        cbd2(e, g + 32, (uint8_t)(K + i));
        ntt(e);
        atls_cpy(t, e, sizeof t);
        for (j = 0; j < K; j++) {
            sample_ntt(a, g, (uint8_t)j, (uint8_t)i); /* A[i][j] = SampleNTT(rho || j || i) */
            basemul_acc(t, a, s[j]);
        }
        pack_bits(ek + POLYB * i, t, 12);
        pack_bits(dkp + POLYB * i, s[i], 12);
    }
    atls_cpy(ek + POLYB * K, g, 32);
    atls_wipe(in, sizeof in), atls_wipe(g, sizeof g), atls_wipe(s, sizeof s), atls_wipe(e, sizeof e);
}

static void pke_encrypt(uint8_t ct[1088], const uint8_t ek[1184], const uint8_t m[32], const uint8_t r[32]) {
    uint16_t y[K][256], u[256], v[256], a[256], t[256];
    const uint8_t *rho = ek + POLYB * K;
    int i, j;
    unsigned b, n;
    for (i = 0; i < K; i++) {
        cbd2(y[i], r, (uint8_t)i);
        ntt(y[i]);
    }
    for (i = 0; i < K; i++) { /* u = NTT^-1(A^T o y) + e1 */
        atls_zero(u, sizeof u);
        for (j = 0; j < K; j++) {
            sample_ntt(a, rho, (uint8_t)i, (uint8_t)j); /* A[j][i] */
            basemul_acc(u, a, y[j]);
        }
        invntt(u);
        cbd2(a, r, (uint8_t)(K + i));
        for (n = 0; n < 256; n++) u[n] = compress(addq(u[n], a[n]), 10);
        pack_bits(ct + 320 * i, u, 10);
    }
    atls_zero(v, sizeof v); /* v = NTT^-1(t^T o y) + e2 + mu */
    for (j = 0; j < K; j++) {
        decode12(t, ek + POLYB * j);
        basemul_acc(v, t, y[j]);
    }
    invntt(v);
    cbd2(a, r, 2 * K);
    for (n = 0; n < 256; n++) {
        b = (m[n >> 3] >> (n & 7)) & 1;
        v[n] = compress(addq(addq(v[n], a[n]), (0u - b) & 1665u), 4);
    }
    pack_bits(ct + 320 * K, v, 4);
    atls_wipe(y, sizeof y), atls_wipe(v, sizeof v), atls_wipe(a, sizeof a), atls_wipe(u, sizeof u);
}

static void pke_decrypt(uint8_t m[32], const uint8_t dkp[1152], const uint8_t ct[1088]) {
    uint16_t w[256], u[256], s[256];
    int i;
    unsigned n;
    atls_zero(w, sizeof w);
    for (i = 0; i < K; i++) {
        unpack_bits(u, ct + 320 * i, 10);
        for (n = 0; n < 256; n++) u[n] = decompress(u[n], 10);
        ntt(u);
        decode12(s, dkp + POLYB * i);
        basemul_acc(w, s, u);
    }
    invntt(w);
    unpack_bits(u, ct + 320 * K, 4);
    atls_zero(m, 32);
    for (n = 0; n < 256; n++) m[n >> 3] |= (uint8_t)(compress(subq(decompress(u[n], 4), w[n]), 1) << (n & 7));
    atls_wipe(w, sizeof w), atls_wipe(s, sizeof s);
}

/* ------------------------------------------------------------------ ML-KEM */

void atls_mlkem768_keygen_internal(uint8_t ek[1184], uint8_t dk[2400], const uint8_t d[32], const uint8_t z[32]) {
    pke_keygen(ek, dk, d);
    atls_cpy(dk + 1152, ek, 1184);
    atls_sha3_256(ek, 1184, dk + 2336);
    atls_cpy(dk + 2368, z, 32);
}

int atls_mlkem768_keygen(uint8_t ek[1184], uint8_t dk[2400]) {
    uint8_t dz[64];
    int rc = atls_random(dz, 64);
    if (!rc) atls_mlkem768_keygen_internal(ek, dk, dz, dz + 32);
    atls_wipe(dz, sizeof dz); /* a failed source may have written part of it */
    return rc;
}

static int ek_ok(const uint8_t ek[1184]) { /* the modulus check: every coefficient below q */
    uint16_t a[256];
    int i, j;
    for (i = 0; i < K; i++) {
        unpack_bits(a, ek + POLYB * i, 12);
        for (j = 0; j < 256; j++)
            if (a[j] >= Q) return 0;
    }
    return 1;
}

int atls_mlkem768_encaps_internal(uint8_t ct[1088], uint8_t ss[32], const uint8_t ek[1184], const uint8_t m[32]) {
    uint8_t in[64], g[64];
    if (!ek_ok(ek)) return ATLS_ERR_DECODE;
    atls_cpy(in, m, 32);
    atls_sha3_256(ek, 1184, in + 32);
    atls_sha3_512(in, 64, g); /* (K, r) = G(m || H(ek)) */
    pke_encrypt(ct, ek, m, g + 32);
    atls_cpy(ss, g, 32);
    atls_wipe(in, sizeof in), atls_wipe(g, sizeof g);
    return ATLS_OK;
}

int atls_mlkem768_encaps(uint8_t ct[1088], uint8_t ss[32], const uint8_t ek[1184]) {
    uint8_t m[32];
    int rc = atls_random(m, 32);
    if (!rc) rc = atls_mlkem768_encaps_internal(ct, ss, ek, m);
    atls_wipe(m, sizeof m); /* a failed source may have written part of it */
    return rc;
}

int atls_mlkem768_decaps(uint8_t ss[32], const uint8_t ct[1088], const uint8_t dk[2400]) {
    uint8_t h[32], in[64], g[64], kbar[32], c2[1088], mask;
    atls_sha3_ctx c;
    int i;
    atls_sha3_256(dk + 1152, 1184, h); /* the hash check */
    if (!atls_ct_eq(h, dk + 2336, 32)) return ATLS_ERR_DECODE;
    pke_decrypt(in, dk, ct);
    atls_cpy(in + 32, dk + 2336, 32);
    atls_sha3_512(in, 64, g);                     /* (K', r') = G(m' || h) */
    atls_shake_absorb2(&c, ATLS_SHAKE256, dk + 2368, 32, ct, 1088);
    atls_shake_squeeze(&c, kbar, 32);             /* K-bar = J(z || c) */
    atls_wipe(&c, sizeof c);
    pke_encrypt(c2, dk + 1152, in, g + 32);
    mask = (uint8_t)(0u - (unsigned)atls_ct_eq(c2, ct, 1088)); /* 0xff when c' == c */
    for (i = 0; i < 32; i++) ss[i] = (uint8_t)((g[i] & mask) | (kbar[i] & ~mask));
    atls_wipe(in, sizeof in), atls_wipe(g, sizeof g), atls_wipe(kbar, sizeof kbar), atls_wipe(c2, sizeof c2);
    return ATLS_OK;
}

/* ------------------------------------------------------------------ X25519MLKEM768 */

int atls_x25519mlkem768_keygen(uint8_t share[1216], uint8_t secret[2432]) {
    int rc = atls_mlkem768_keygen(share, secret);
    if (!rc) rc = atls_x25519_keygen(secret + 2400, share + 1184);
    if (rc) atls_wipe(secret, 2432);
    return rc;
}

int atls_x25519mlkem768_encaps(uint8_t share[1120], uint8_t ss[64], const uint8_t peer[1216]) {
    uint8_t priv[32];
    int rc = atls_mlkem768_encaps(share, ss, peer);
    if (!rc) rc = atls_x25519_keygen(priv, share + 1088);
    if (!rc) rc = atls_x25519(ss + 32, priv, peer + 1184);
    atls_wipe(priv, sizeof priv);
    if (rc) atls_wipe(ss, 64);
    return rc;
}

int atls_x25519mlkem768_decaps(uint8_t ss[64], const uint8_t peer[1120], const uint8_t secret[2432]) {
    int rc = atls_mlkem768_decaps(ss, peer, secret);
    if (!rc) rc = atls_x25519(ss + 32, secret + 2400, peer + 1088);
    if (rc) atls_wipe(ss, 64);
    return rc;
}
