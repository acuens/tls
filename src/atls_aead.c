/*
 * atls_aead.c - AES-128/256-GCM (SP 800-38D) and ChaCha20-Poly1305 (RFC 8439).
 *
 * AES is bitsliced over 64-bit words, four blocks at a time: the S-box is the Boyar-Peralta
 * circuit (113 gates), so no table is ever indexed by key or data. GHASH multiplies in
 * GF(2)[x] with integer multiplications whose operands keep 3-bit holes between data bits, so
 * carries never mix: no table, no secret-dependent branch. Poly1305 uses five 26-bit limbs.
 * Opening always checks the tag first and decrypts only when it matches.
 */
#include "atls_internal.h"

/* ------------------------------------------------------------------ bitsliced AES */

static void sbox(uint64_t *q) {
    uint64_t x0, x1, x2, x3, x4, x5, x6, x7, y1, y2, y3, y4, y5, y6, y7, y8, y9, y10, y11, y12, y13, y14, y15, y16, y17, y18, y19, y20,
        y21, z0, z1, z2, z3, z4, z5, z6, z7, z8, z9, z10, z11, z12, z13, z14, z15, z16, z17, t0, t1, t2, t3, t4, t5, t6, t7, t8, t9,
        t10, t11, t12, t13, t14, t15, t16, t17, t18, t19, t20, t21, t22, t23, t24, t25, t26, t27, t28, t29, t30, t31, t32, t33, t34,
        t35, t36, t37, t38, t39, t40, t41, t42, t43, t44, t45, t46, t47, t48, t49, t50, t51, t52, t53, t54, t55, t56, t57, t58, t59,
        t60, t61, t62, t63, t64, t65, t66, t67, s0, s1, s2, s3, s4, s5, s6, s7;
    x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];
    /* top linear transformation */
    y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5, t0 = x1 ^ x2, y1 = t0 ^ x7, y4 = y1 ^ x3, y12 = y13 ^ y14;
    y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8, t1 = x4 ^ y12, y15 = t1 ^ x5, y20 = t1 ^ x1, y6 = y15 ^ x7, y10 = y15 ^ t0;
    y11 = y20 ^ y9, y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8, y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;
    /* the non-linear middle */
    t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7, t6 = t5 ^ t2, t7 = y13 & y16, t8 = y5 & y1, t9 = t8 ^ t7;
    t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17, t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12;
    t17 = t4 ^ t14, t18 = t6 ^ t16, t19 = t9 ^ t14, t20 = t11 ^ t16, t21 = t17 ^ y20, t22 = t18 ^ y19, t23 = t19 ^ y21;
    t24 = t20 ^ y18, t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27, t29 = t28 ^ t22, t30 = t23 ^ t24;
    t31 = t22 ^ t26, t32 = t31 & t30, t33 = t32 ^ t24, t34 = t23 ^ t33, t35 = t27 ^ t33, t36 = t24 & t35, t37 = t36 ^ t34;
    t38 = t27 ^ t36, t39 = t29 & t38, t40 = t25 ^ t39, t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37;
    t45 = t42 ^ t41, z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16, z4 = t40 & y1, z5 = t29 & y7, z6 = t42 & y11;
    z7 = t45 & y17, z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4, z12 = t43 & y13, z13 = t40 & y5;
    z14 = t29 & y2, z15 = t42 & y9, z16 = t45 & y14, z17 = t41 & y8;
    /* bottom linear transformation */
    t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10, t50 = z2 ^ z12, t51 = z2 ^ z5, t52 = z7 ^ z8, t53 = z0 ^ z3;
    t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53, t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57;
    t61 = z14 ^ t57, t62 = t52 ^ t58, t63 = t49 ^ t58, t64 = z4 ^ t59, t65 = t61 ^ t62, t66 = z1 ^ t63, s0 = t59 ^ t63;
    s6 = t56 ^ ~t62, s7 = t48 ^ ~t60, t67 = t64 ^ t65, s3 = t53 ^ t66, s4 = t51 ^ t66, s5 = t47 ^ t65, s1 = t64 ^ ~s3;
    s2 = t55 ^ ~t67;
    q[7] = s0, q[6] = s1, q[5] = s2, q[4] = s3, q[3] = s4, q[2] = s5, q[1] = s6, q[0] = s7;
}

#define SWAPN(cl, ch, s, x, y)                                                                                                             \
    do {                                                                                                                                   \
        uint64_t a_ = (x), b_ = (y);                                                                                                       \
        (x) = (a_ & (uint64_t)(cl)) | ((b_ & (uint64_t)(cl)) << (s));                                                                      \
        (y) = ((a_ & (uint64_t)(ch)) >> (s)) | (b_ & (uint64_t)(ch));                                                                      \
    } while (0)

static void ortho(uint64_t *q) {
    int i;
    for (i = 0; i < 8; i += 2) SWAPN(0x5555555555555555ull, 0xAAAAAAAAAAAAAAAAull, 1, q[i], q[i + 1]);
    for (i = 0; i < 8; i++)
        if (!(i & 2)) SWAPN(0x3333333333333333ull, 0xCCCCCCCCCCCCCCCCull, 2, q[i], q[i + 2]);
    for (i = 0; i < 4; i++) SWAPN(0x0F0F0F0F0F0F0F0Full, 0xF0F0F0F0F0F0F0F0ull, 4, q[i], q[i + 4]);
}

static void interleave_in(uint64_t *q0, uint64_t *q1, const uint32_t *w) {
    uint64_t x[4];
    int i;
    for (i = 0; i < 4; i++) {
        x[i] = w[i];
        x[i] |= x[i] << 16;
        x[i] &= 0x0000FFFF0000FFFFull;
        x[i] |= x[i] << 8;
        x[i] &= 0x00FF00FF00FF00FFull;
    }
    *q0 = x[0] | (x[2] << 8);
    *q1 = x[1] | (x[3] << 8);
}

static void interleave_out(uint32_t *w, uint64_t q0, uint64_t q1) {
    uint64_t x[4];
    int i;
    x[0] = q0 & 0x00FF00FF00FF00FFull;
    x[1] = q1 & 0x00FF00FF00FF00FFull;
    x[2] = (q0 >> 8) & 0x00FF00FF00FF00FFull;
    x[3] = (q1 >> 8) & 0x00FF00FF00FF00FFull;
    for (i = 0; i < 4; i++) {
        x[i] |= x[i] >> 8;
        x[i] &= 0x0000FFFF0000FFFFull;
        w[i] = (uint32_t)x[i] | (uint32_t)(x[i] >> 16);
    }
}

static uint32_t sub_word(uint32_t x) {
    uint64_t q[8];
    atls_zero(q, sizeof q);
    q[0] = x;
    ortho(q);
    sbox(q);
    ortho(q);
    x = (uint32_t)q[0];
    atls_wipe(q, sizeof q);
    return x;
}

static unsigned keysched(uint64_t *sk, const uint8_t *key, size_t klen) {
    static const uint8_t rcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36};
    uint32_t w[60], tmp;
    uint64_t comp[30];
    unsigned rounds = klen == 16 ? 10 : 14, u, v;
    int i, j, k, nk = klen == 16 ? 4 : 8, nkf = (int)((rounds + 1) << 2);
    atls_zero(w, sizeof w);
    for (i = 0; i < nk; i++) w[i] = atls_le32(key + 4 * i);
    tmp = w[nk - 1];
    for (i = nk, j = 0, k = 0; i < nkf; i++) {
        if (j == 0) {
            tmp = (tmp << 24) | (tmp >> 8);
            tmp = sub_word(tmp) ^ rcon[k];
        } else if (nk > 6 && j == 4) {
            tmp = sub_word(tmp);
        }
        tmp ^= w[i - nk];
        w[i] = tmp;
        if (++j == nk) j = 0, k++;
    }
    for (i = 0, j = 0; i < nkf; i += 4, j += 2) {
        uint64_t q[8];
        interleave_in(&q[0], &q[4], w + i);
        q[1] = q[2] = q[3] = q[0];
        q[5] = q[6] = q[7] = q[4];
        ortho(q);
        comp[j] = (q[0] & 0x1111111111111111ull) | (q[1] & 0x2222222222222222ull) | (q[2] & 0x4444444444444444ull) |
                  (q[3] & 0x8888888888888888ull);
        comp[j + 1] = (q[4] & 0x1111111111111111ull) | (q[5] & 0x2222222222222222ull) | (q[6] & 0x4444444444444444ull) |
                      (q[7] & 0x8888888888888888ull);
        atls_wipe(q, sizeof q);
    }
    for (u = 0, v = 0; u < (rounds + 1) << 1; u++, v += 4) { /* expand: each bit to four */
        uint64_t x0 = comp[u] & 0x1111111111111111ull, x1 = (comp[u] & 0x2222222222222222ull) >> 1,
                 x2 = (comp[u] & 0x4444444444444444ull) >> 2, x3 = (comp[u] & 0x8888888888888888ull) >> 3;
        sk[v] = (x0 << 4) - x0, sk[v + 1] = (x1 << 4) - x1, sk[v + 2] = (x2 << 4) - x2, sk[v + 3] = (x3 << 4) - x3;
    }
    atls_wipe(w, sizeof w);
    atls_wipe(comp, sizeof comp);
    return rounds;
}

static void shift_rows(uint64_t *q) {
    int i;
    for (i = 0; i < 8; i++) {
        uint64_t x = q[i];
        q[i] = (x & 0x000000000000FFFFull) | ((x & 0x00000000FFF00000ull) >> 4) | ((x & 0x00000000000F0000ull) << 12) |
               ((x & 0x0000FF0000000000ull) >> 8) | ((x & 0x000000FF00000000ull) << 8) | ((x & 0xF000000000000000ull) >> 12) |
               ((x & 0x0FFF000000000000ull) << 4);
    }
}

#define ROT32(x) (((x) << 32) | ((x) >> 32))

static void mix_columns(uint64_t *q) {
    uint64_t r[8], c[8];
    int i;
    for (i = 0; i < 8; i++) c[i] = q[i], r[i] = (q[i] >> 16) | (q[i] << 48);
    q[0] = c[7] ^ r[7] ^ r[0] ^ ROT32(c[0] ^ r[0]);
    q[1] = c[0] ^ r[0] ^ c[7] ^ r[7] ^ r[1] ^ ROT32(c[1] ^ r[1]);
    q[2] = c[1] ^ r[1] ^ r[2] ^ ROT32(c[2] ^ r[2]);
    q[3] = c[2] ^ r[2] ^ c[7] ^ r[7] ^ r[3] ^ ROT32(c[3] ^ r[3]);
    q[4] = c[3] ^ r[3] ^ c[7] ^ r[7] ^ r[4] ^ ROT32(c[4] ^ r[4]);
    q[5] = c[4] ^ r[4] ^ r[5] ^ ROT32(c[5] ^ r[5]);
    q[6] = c[5] ^ r[5] ^ r[6] ^ ROT32(c[6] ^ r[6]);
    q[7] = c[6] ^ r[6] ^ r[7] ^ ROT32(c[7] ^ r[7]);
}

static void add_round_key(uint64_t *q, const uint64_t *sk) {
    int i;
    for (i = 0; i < 8; i++) q[i] ^= sk[i];
}

/* four blocks (64 bytes) at once */
static void aes4(const uint64_t *sk, unsigned rounds, const uint8_t *in, uint8_t *out) {
    uint64_t q[8];
    uint32_t w[16];
    unsigned u;
    int i;
    for (i = 0; i < 16; i++) w[i] = atls_le32(in + 4 * i);
    for (i = 0; i < 4; i++) interleave_in(&q[i], &q[i + 4], w + 4 * i);
    ortho(q);
    add_round_key(q, sk);
    for (u = 1; u < rounds; u++) {
        sbox(q);
        shift_rows(q);
        mix_columns(q);
        add_round_key(q, sk + (u << 3));
    }
    sbox(q);
    shift_rows(q);
    add_round_key(q, sk + (rounds << 3));
    ortho(q);
    for (i = 0; i < 4; i++) interleave_out(w + 4 * i, q[i], q[i + 4]);
    for (i = 0; i < 16; i++) atls_put_le32(out + 4 * i, w[i]);
    atls_wipe(q, sizeof q);
    atls_wipe(w, sizeof w);
}

/* ------------------------------------------------------------------ GHASH */

static uint64_t bmul64(uint64_t x, uint64_t y) { /* carry-less multiplication, low 64 bits */
    uint64_t x0 = x & 0x1111111111111111ull, x1 = x & 0x2222222222222222ull, x2 = x & 0x4444444444444444ull,
             x3 = x & 0x8888888888888888ull, y0 = y & 0x1111111111111111ull, y1 = y & 0x2222222222222222ull,
             y2 = y & 0x4444444444444444ull, y3 = y & 0x8888888888888888ull, z0, z1, z2, z3;
    z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & 0x1111111111111111ull) | (z1 & 0x2222222222222222ull) | (z2 & 0x4444444444444444ull) | (z3 & 0x8888888888888888ull);
}

static uint64_t rev64(uint64_t x) {
    x = ((x & 0x5555555555555555ull) << 1) | ((x >> 1) & 0x5555555555555555ull);
    x = ((x & 0x3333333333333333ull) << 2) | ((x >> 2) & 0x3333333333333333ull);
    x = ((x & 0x0F0F0F0F0F0F0F0Full) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0Full);
    x = ((x & 0x00FF00FF00FF00FFull) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFull);
    x = ((x & 0x0000FFFF0000FFFFull) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFull);
    return (x << 32) | (x >> 32);
}

static void ghash(uint8_t y[16], const uint8_t h[16], const uint8_t *data, size_t len) {
    uint64_t y0, y1, h0, h1, h2, h0r, h1r, h2r;
    y1 = atls_be64(y), y0 = atls_be64(y + 8);
    h1 = atls_be64(h), h0 = atls_be64(h + 8);
    h0r = rev64(h0), h1r = rev64(h1), h2 = h0 ^ h1, h2r = h0r ^ h1r;
    while (len > 0) {
        uint8_t tmp[16];
        const uint8_t *src;
        uint64_t y0r, y1r, y2, y2r, z0, z1, z2, z0h, z1h, z2h, v0, v1, v2, v3;
        if (len >= 16) {
            src = data, data += 16, len -= 16;
        } else {
            atls_zero(tmp, 16);
            atls_cpy(tmp, data, len);
            src = tmp, len = 0;
        }
        y1 ^= atls_be64(src);
        y0 ^= atls_be64(src + 8);
        y0r = rev64(y0), y1r = rev64(y1), y2 = y0 ^ y1, y2r = y0r ^ y1r;
        z0 = bmul64(y0, h0), z1 = bmul64(y1, h1), z2 = bmul64(y2, h2);
        z0h = bmul64(y0r, h0r), z1h = bmul64(y1r, h1r), z2h = bmul64(y2r, h2r);
        z2 ^= z0 ^ z1;
        z2h ^= z0h ^ z1h;
        z0h = rev64(z0h) >> 1, z1h = rev64(z1h) >> 1, z2h = rev64(z2h) >> 1;
        v0 = z0, v1 = z0h ^ z2, v2 = z1 ^ z2h, v3 = z1h;
        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 = v0 << 1;
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        y0 = v2, y1 = v3;
    }
    atls_put_be64(y, y1);
    atls_put_be64(y + 8, y0);
}

/* ------------------------------------------------------------------ GCM */

static void gcm_ctr(const atls_aead *a, const uint8_t nonce[12], uint32_t ctr, const uint8_t *in, uint8_t *out, size_t n) {
    uint8_t blk[64], ks[64];
    while (n) {
        size_t k = n < 64 ? n : 64, j;
        int i;
        for (i = 0; i < 4; i++) {
            atls_cpy(blk + 16 * i, nonce, 12);
            atls_put_be32(blk + 16 * i + 12, ctr + (uint32_t)i);
        }
        aes4(a->sk, a->rounds, blk, ks);
        for (j = 0; j < k; j++) out[j] = (uint8_t)(in[j] ^ ks[j]);
        in += k, out += k, n -= k, ctr += 4;
    }
    atls_wipe(ks, sizeof ks);
}

static void gcm_tag(const atls_aead *a, const uint8_t nonce[12], const uint8_t *aad, size_t alen, const uint8_t *ct, size_t n,
                    uint8_t tag[16]) {
    uint8_t y[16], lens[16], mask[16];
    int i;
    atls_zero(y, 16);
    ghash(y, a->h, aad, alen);
    ghash(y, a->h, ct, n);
    atls_put_be64(lens, (uint64_t)alen << 3);
    atls_put_be64(lens + 8, (uint64_t)n << 3);
    ghash(y, a->h, lens, 16);
    atls_zero(mask, 16);
    gcm_ctr(a, nonce, 1, mask, mask, 16);
    for (i = 0; i < 16; i++) tag[i] = (uint8_t)(y[i] ^ mask[i]);
    atls_wipe(mask, sizeof mask);
}

/* ------------------------------------------------------------------ ChaCha20, Poly1305 */

#define ROL32(x, n) ((x) << (n) | (x) >> (32 - (n)))
#define QR(a, b, c, d)                                                                                                                     \
    x[a] += x[b], x[d] ^= x[a], x[d] = ROL32(x[d], 16), x[c] += x[d], x[b] ^= x[c], x[b] = ROL32(x[b], 12), x[a] += x[b],                  \
           x[d] ^= x[a], x[d] = ROL32(x[d], 8), x[c] += x[d], x[b] ^= x[c], x[b] = ROL32(x[b], 7)

static void chacha_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x[16];
    int i;
    for (i = 0; i < 16; i++) x[i] = in[i];
    for (i = 0; i < 10; i++) {
        QR(0, 4, 8, 12), QR(1, 5, 9, 13), QR(2, 6, 10, 14), QR(3, 7, 11, 15);
        QR(0, 5, 10, 15), QR(1, 6, 11, 12), QR(2, 7, 8, 13), QR(3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++) atls_put_le32(out + 4 * i, x[i] + in[i]);
    atls_wipe(x, sizeof x);
}

int atls_chacha20(const uint8_t key[32], const uint8_t nonce[12], uint32_t counter, const uint8_t *in, uint8_t *out, size_t n) {
    uint32_t st[16];
    uint8_t ks[64];
    int i;
    if (!key || !nonce || (n && (!in || !out))) return ATLS_ERR_ARG;
    if (atls_above(n, (0x100000000ull - counter) * 64u)) return ATLS_ERR_LIMIT; /* the block counter never wraps */
    st[0] = 0x61707865u, st[1] = 0x3320646eu, st[2] = 0x79622d32u, st[3] = 0x6b206574u;
    for (i = 0; i < 8; i++) st[4 + i] = atls_le32(key + 4 * i);
    st[12] = counter;
    for (i = 0; i < 3; i++) st[13 + i] = atls_le32(nonce + 4 * i);
    while (n) {
        size_t k = n < 64 ? n : 64, j;
        chacha_block(st, ks);
        for (j = 0; j < k; j++) out[j] = (uint8_t)(in[j] ^ ks[j]);
        in += k, out += k, n -= k;
        st[12]++;
    }
    atls_wipe(st, sizeof st);
    atls_wipe(ks, sizeof ks);
    return ATLS_OK;
}

typedef struct poly1305 {
    uint32_t r[5], h[5], pad[4];
} poly1305;

static void poly_init(poly1305 *p, const uint8_t key[32]) {
    p->r[0] = atls_le32(key) & 0x3ffffff;
    p->r[1] = (atls_le32(key + 3) >> 2) & 0x3ffff03;
    p->r[2] = (atls_le32(key + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (atls_le32(key + 9) >> 6) & 0x3f03fff;
    p->r[4] = (atls_le32(key + 12) >> 8) & 0x00fffff;
    p->h[0] = p->h[1] = p->h[2] = p->h[3] = p->h[4] = 0;
    p->pad[0] = atls_le32(key + 16), p->pad[1] = atls_le32(key + 20), p->pad[2] = atls_le32(key + 24), p->pad[3] = atls_le32(key + 28);
}

static void poly_block(poly1305 *p, const uint8_t *m, uint32_t hib) {
    const uint32_t r0 = p->r[0], r1 = p->r[1], r2 = p->r[2], r3 = p->r[3], r4 = p->r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c;
    uint64_t d0, d1, d2, d3, d4;
    h0 += atls_le32(m) & 0x3ffffff;
    h1 += (atls_le32(m + 3) >> 2) & 0x3ffffff;
    h2 += (atls_le32(m + 6) >> 4) & 0x3ffffff;
    h3 += (atls_le32(m + 9) >> 6) & 0x3ffffff;
    h4 += (atls_le32(m + 12) >> 8) | hib;
    d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
    d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
    d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
    d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
    d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;
    c = (uint32_t)(d0 >> 26), h0 = (uint32_t)d0 & 0x3ffffff;
    d1 += c, c = (uint32_t)(d1 >> 26), h1 = (uint32_t)d1 & 0x3ffffff;
    d2 += c, c = (uint32_t)(d2 >> 26), h2 = (uint32_t)d2 & 0x3ffffff;
    d3 += c, c = (uint32_t)(d3 >> 26), h3 = (uint32_t)d3 & 0x3ffffff;
    d4 += c, c = (uint32_t)(d4 >> 26), h4 = (uint32_t)d4 & 0x3ffffff;
    h0 += c * 5, c = h0 >> 26, h0 &= 0x3ffffff, h1 += c;
    p->h[0] = h0, p->h[1] = h1, p->h[2] = h2, p->h[3] = h3, p->h[4] = h4;
}

/* pad16: a short last block is padded with zeros and counts as whole (RFC 8439 AEAD); else it
 * gets 0x01 then zeros */
static void poly_blocks(poly1305 *p, const uint8_t *m, size_t n, int pad16) {
    uint8_t blk[16];
    for (; n >= 16; m += 16, n -= 16) poly_block(p, m, 1u << 24);
    if (!n) return;
    atls_zero(blk, 16);
    atls_cpy(blk, m, n);
    if (pad16) {
        poly_block(p, blk, 1u << 24);
    } else {
        blk[n] = 1;
        poly_block(p, blk, 0);
    }
    atls_wipe(blk, sizeof blk);
}

static void poly_finish(poly1305 *p, uint8_t tag[16]) {
    uint32_t h0 = p->h[0], h1 = p->h[1], h2 = p->h[2], h3 = p->h[3], h4 = p->h[4], c, g0, g1, g2, g3, g4, mask;
    uint64_t f;
    c = h1 >> 26, h1 &= 0x3ffffff, h2 += c;
    c = h2 >> 26, h2 &= 0x3ffffff, h3 += c;
    c = h3 >> 26, h3 &= 0x3ffffff, h4 += c;
    c = h4 >> 26, h4 &= 0x3ffffff, h0 += c * 5;
    c = h0 >> 26, h0 &= 0x3ffffff, h1 += c;
    g0 = h0 + 5, c = g0 >> 26, g0 &= 0x3ffffff;
    g1 = h1 + c, c = g1 >> 26, g1 &= 0x3ffffff;
    g2 = h2 + c, c = g2 >> 26, g2 &= 0x3ffffff;
    g3 = h3 + c, c = g3 >> 26, g3 &= 0x3ffffff;
    g4 = h4 + c - (1u << 26);
    mask = (g4 >> 31) - 1; /* all ones when h + 5 - 2^130 did not borrow: take g */
    g0 &= mask, g1 &= mask, g2 &= mask, g3 &= mask, g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0, h1 = (h1 & mask) | g1, h2 = (h2 & mask) | g2, h3 = (h3 & mask) | g3, h4 = (h4 & mask) | g4;
    h0 = h0 | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);
    f = (uint64_t)h0 + p->pad[0], atls_put_le32(tag, (uint32_t)f);
    f = (uint64_t)h1 + p->pad[1] + (f >> 32), atls_put_le32(tag + 4, (uint32_t)f);
    f = (uint64_t)h2 + p->pad[2] + (f >> 32), atls_put_le32(tag + 8, (uint32_t)f);
    f = (uint64_t)h3 + p->pad[3] + (f >> 32), atls_put_le32(tag + 12, (uint32_t)f);
    atls_wipe(p, sizeof *p);
}

void atls_poly1305(const uint8_t key[32], const void *msg, size_t n, uint8_t tag[16]) {
    poly1305 p;
    poly_init(&p, key);
    poly_blocks(&p, (const uint8_t *)msg, n, 0);
    poly_finish(&p, tag);
}

static void chapoly_tag(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t alen, const uint8_t *ct, size_t n,
                        uint8_t tag[16]) {
    uint8_t pk[32], lens[16];
    poly1305 p;
    atls_zero(pk, 32);
    atls_chacha20(key, nonce, 0, pk, pk, 32);
    poly_init(&p, pk);
    poly_blocks(&p, aad, alen, 1); /* zero padding: whole blocks of the padded data */
    poly_blocks(&p, ct, n, 1);
    atls_put_le64(lens, (uint64_t)alen);
    atls_put_le64(lens + 8, (uint64_t)n);
    poly_blocks(&p, lens, 16, 0);
    poly_finish(&p, tag);
    atls_wipe(pk, sizeof pk);
}

/* ------------------------------------------------------------------ AEAD */

int atls_aead_init(atls_aead *a, int alg, const uint8_t *key, size_t klen) {
    atls_zero(a, sizeof *a);
    if (alg == ATLS_CHACHA20_POLY1305) {
        if (klen != 32) return ATLS_ERR_ARG;
        atls_cpy(a->key, key, 32);
    } else if ((alg == ATLS_AES128_GCM && klen == 16) || (alg == ATLS_AES256_GCM && klen == 32)) {
        uint8_t z[64];
        a->rounds = keysched(a->sk, key, klen);
        atls_zero(z, sizeof z);
        aes4(a->sk, a->rounds, z, z);
        atls_cpy(a->h, z, 16);
        atls_wipe(z, sizeof z);
    } else {
        return ATLS_ERR_ARG;
    }
    a->alg = alg;
    return ATLS_OK;
}

/* the bounds of each algorithm, checked before any buffer is read or written */
static int aead_bounds(const atls_aead *a, size_t alen, size_t n) {
    if (a->alg == ATLS_CHACHA20_POLY1305) return atls_above(n, 274877906880ull) ? ATLS_ERR_LIMIT : ATLS_OK; /* RFC 8439 2.8 */
    if (a->alg != ATLS_AES128_GCM && a->alg != ATLS_AES256_GCM) return ATLS_ERR_ARG;
    return atls_above(n, (1ull << 36) - 32u) || atls_above(alen, (1ull << 61) - 1u) ? ATLS_ERR_LIMIT : ATLS_OK; /* SP 800-38D */
}

int atls_aead_seal(const atls_aead *a, const uint8_t nonce[12], const void *aad, size_t alen, const uint8_t *in, size_t n, uint8_t *out,
                   uint8_t tag[16]) {
    int rc = aead_bounds(a, alen, n);
    if (rc) return rc;
    if (a->alg == ATLS_CHACHA20_POLY1305) {
        atls_chacha20(a->key, nonce, 1, in, out, n);
        chapoly_tag(a->key, nonce, (const uint8_t *)aad, alen, out, n, tag);
    } else {
        gcm_ctr(a, nonce, 2, in, out, n);
        gcm_tag(a, nonce, (const uint8_t *)aad, alen, out, n, tag);
    }
    return ATLS_OK;
}

int atls_aead_open(const atls_aead *a, const uint8_t nonce[12], const void *aad, size_t alen, const uint8_t *in, size_t n,
                   const uint8_t tag[16], uint8_t *out) {
    uint8_t t[16];
    int ok = aead_bounds(a, alen, n);
    if (ok) return ok;
    if (a->alg == ATLS_CHACHA20_POLY1305)
        chapoly_tag(a->key, nonce, (const uint8_t *)aad, alen, in, n, t);
    else
        gcm_tag(a, nonce, (const uint8_t *)aad, alen, in, n, t);
    ok = atls_ct_eq(t, tag, 16);
    atls_wipe(t, sizeof t);
    if (!ok) return ATLS_ERR_VERIFY;
    if (a->alg == ATLS_CHACHA20_POLY1305)
        atls_chacha20(a->key, nonce, 1, in, out, n);
    else
        gcm_ctr(a, nonce, 2, in, out, n);
    return ATLS_OK;
}
