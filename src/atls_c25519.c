/*
 * atls_c25519.c - X25519 (RFC 7748) and Ed25519 (RFC 8032) over GF(2^255 - 19) in sixteen
 * 16-bit limbs held in 64-bit integers. The ladder and the scalar multiplications swap with
 * masks: no branch and no memory index depends on a secret. Verification is strict: S < L,
 * canonical point encodings, the cofactorless equation [S]B = R + [k]A.
 */
#include "atls_internal.h"

typedef int64_t gf[16];

static const gf gf0 = {0}, gf1 = {1}, c121665 = {0xDB41, 1},
                D = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070, 0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203},
                D2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406},
                BX = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169},
                BY = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666},
                SQRTM1 = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43, 0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};

static void set(gf r, const gf a) {
    int i;
    for (i = 0; i < 16; i++) r[i] = a[i];
}

static void car(gf o) {
    int i;
    for (i = 0; i < 16; i++) {
        int64_t c;
        o[i] += (int64_t)1 << 16;
        c = o[i] >> 16;
        if (i < 15)
            o[i + 1] += c - 1;
        else
            o[0] += 38 * (c - 1);
        o[i] -= c * 65536;
    }
}

static void sel(gf p, gf q, int b) { /* swap p and q when b is 1 */
    int64_t c = ~((int64_t)b - 1);
    int i;
    for (i = 0; i < 16; i++) {
        int64_t t = c & (p[i] ^ q[i]);
        p[i] ^= t, q[i] ^= t;
    }
}

static void pack(uint8_t *o, const gf n) {
    gf m, t;
    int i, j;
    set(t, n);
    car(t), car(t), car(t);
    for (j = 0; j < 2; j++) {
        int64_t b;
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel(t, m, 1 - (int)b);
    }
    for (i = 0; i < 16; i++) o[2 * i] = (uint8_t)(t[i] & 0xff), o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
}

static void unpack(gf o, const uint8_t *n) {
    int i;
    for (i = 0; i < 16; i++) o[i] = n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    o[15] &= 0x7fff;
}

static int neq(const gf a, const gf b) {
    uint8_t c[32], d[32];
    pack(c, a), pack(d, b);
    return !atls_ct_eq(c, d, 32);
}

static int par(const gf a) {
    uint8_t d[32];
    pack(d, a);
    return d[0] & 1;
}

static void add(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void sub(gf o, const gf a, const gf b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void mul(gf o, const gf a, const gf b) {
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 16; j++) t[i + j] += a[i] * b[j];
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    car(o), car(o);
}

static void sqr(gf o, const gf a) { mul(o, a, a); }

static void inv(gf o, const gf in) { /* in^(p-2) */
    gf c;
    int a;
    set(c, in);
    for (a = 253; a >= 0; a--) {
        sqr(c, c);
        if (a != 2 && a != 4) mul(c, c, in);
    }
    set(o, c);
}

static void pow2523(gf o, const gf in) { /* in^((p-5)/8) */
    gf c;
    int a;
    set(c, in);
    for (a = 250; a >= 0; a--) {
        sqr(c, c);
        if (a != 1) mul(c, c, in);
    }
    set(o, c);
}

/* ------------------------------------------------------------------ X25519 */

static void x25519(uint8_t q[32], const uint8_t n[32], const uint8_t p[32]) {
    uint8_t z[32];
    gf a, b, c, d, e, f, x;
    int i;
    for (i = 0; i < 31; i++) z[i] = n[i];
    z[31] = (uint8_t)((n[31] & 127) | 64);
    z[0] &= 248;
    unpack(x, p);
    for (i = 0; i < 16; i++) b[i] = x[i], d[i] = a[i] = c[i] = 0;
    a[0] = d[0] = 1;
    for (i = 254; i >= 0; i--) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel(a, b, r), sel(c, d, r);
        add(e, a, c), sub(a, a, c), add(c, b, d), sub(b, b, d);
        sqr(d, e), sqr(f, a), mul(a, c, a), mul(c, b, e);
        add(e, a, c), sub(a, a, c), sqr(b, a), sub(c, d, f);
        mul(a, c, c121665), add(a, a, d), mul(c, c, a), mul(a, d, f);
        mul(d, b, x), sqr(b, e);
        sel(a, b, r), sel(c, d, r);
    }
    inv(c, c);
    mul(a, a, c);
    pack(q, a);
    atls_wipe(z, sizeof z);
    atls_wipe(a, sizeof a), atls_wipe(b, sizeof b), atls_wipe(c, sizeof c), atls_wipe(d, sizeof d), atls_wipe(e, sizeof e);
    atls_wipe(f, sizeof f);
}

int atls_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    static const uint8_t zero[32] = {0};
    x25519(out, scalar, point);
    return atls_ct_eq(out, zero, 32) ? ATLS_ERR_VERIFY : ATLS_OK; /* a low-order point */
}

void atls_x25519_base(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t nine[32] = {9};
    x25519(pub, priv, nine);
}

int atls_x25519_keygen(uint8_t priv[32], uint8_t pub[32]) {
    int rc = atls_random(priv, 32);
    if (rc) return rc;
    atls_x25519_base(pub, priv);
    return ATLS_OK;
}

/* ------------------------------------------------------------------ Ed25519 */

static void padd(gf p[4], gf q[4]) { /* p += q, extended coordinates, complete */
    gf a, b, c, d, t, e, f, g, h;
    sub(a, p[1], p[0]), sub(t, q[1], q[0]), mul(a, a, t);
    add(b, p[0], p[1]), add(t, q[0], q[1]), mul(b, b, t);
    mul(c, p[3], q[3]), mul(c, c, D2);
    mul(d, p[2], q[2]), add(d, d, d);
    sub(e, b, a), sub(f, d, c), add(g, d, c), add(h, b, a);
    mul(p[0], e, f), mul(p[1], h, g), mul(p[2], g, f), mul(p[3], e, h);
}

static void cswap(gf p[4], gf q[4], int b) {
    int i;
    for (i = 0; i < 4; i++) sel(p[i], q[i], b);
}

static void ppack(uint8_t r[32], gf p[4]) {
    gf tx, ty, zi;
    inv(zi, p[2]);
    mul(tx, p[0], zi), mul(ty, p[1], zi);
    pack(r, ty);
    r[31] ^= (uint8_t)(par(tx) << 7);
}

static void smul(gf p[4], gf q[4], const uint8_t *s) { /* p = [s]q; q is clobbered */
    int i;
    set(p[0], gf0), set(p[1], gf1), set(p[2], gf1), set(p[3], gf0);
    for (i = 255; i >= 0; i--) {
        int b = (s[i / 8] >> (i & 7)) & 1;
        cswap(p, q, b);
        padd(q, p);
        padd(p, p);
        cswap(p, q, b);
    }
}

static void sbase(gf p[4], const uint8_t *s) {
    gf q[4];
    set(q[0], BX), set(q[1], BY), set(q[2], gf1), mul(q[3], BX, BY);
    smul(p, q, s);
}

static const int64_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                              0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0,    0x10};

static void mod_l(uint8_t *r, int64_t x[64]) {
    int64_t carry;
    int i, j;
    for (i = 63; i >= 32; i--) {
        carry = 0;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * L[j - (i - 32)];
            carry = (x[j] + 128) >> 8;
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += x[i] >> 8;
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static void reduce(uint8_t r[64]) {
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) x[i] = r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    mod_l(r, x);
}

static void expand(const uint8_t seed[32], uint8_t h[64]) {
    atls_sha512(seed, 32, h);
    h[0] &= 248;
    h[31] &= 127;
    h[31] |= 64;
}

void atls_ed25519_public(uint8_t pub[32], const uint8_t seed[32]) {
    uint8_t h[64];
    gf p[4];
    expand(seed, h);
    sbase(p, h);
    ppack(pub, p);
    atls_wipe(h, sizeof h);
    atls_wipe(p, sizeof p);
}

int atls_ed25519_keygen(uint8_t pub[32], uint8_t seed[32]) {
    int rc = atls_random(seed, 32);
    if (rc) return rc;
    atls_ed25519_public(pub, seed);
    return ATLS_OK;
}

void atls_ed25519_sign(uint8_t sig[64], const void *msg, size_t n, const uint8_t seed[32], const uint8_t pub[32]) {
    uint8_t h[64], r[64], k[64], a[32];
    int64_t x[64];
    atls_sha512_ctx c;
    gf p[4];
    int i, j;
    (void)pub; /* recomputed from the seed: a mismatched public key would leak the private one */
    expand(seed, h);
    sbase(p, h);
    ppack(a, p);
    atls_sha512_init(&c);
    atls_sha512_update(&c, h + 32, 32);
    atls_sha512_update(&c, msg, n);
    atls_sha512_final(&c, r);
    reduce(r);
    sbase(p, r);
    ppack(sig, p);
    atls_sha512_init(&c);
    atls_sha512_update(&c, sig, 32);
    atls_sha512_update(&c, a, 32);
    atls_sha512_update(&c, msg, n);
    atls_sha512_final(&c, k);
    reduce(k);
    for (i = 0; i < 64; i++) x[i] = 0;
    for (i = 0; i < 32; i++) x[i] = r[i];
    for (i = 0; i < 32; i++)
        for (j = 0; j < 32; j++) x[i + j] += (int64_t)k[i] * h[j];
    mod_l(sig + 32, x);
    atls_wipe(h, sizeof h), atls_wipe(r, sizeof r), atls_wipe(x, sizeof x), atls_wipe(p, sizeof p);
}

static int canonical_y(const uint8_t *s) { /* the 255-bit y is below p = 2^255 - 19 */
    int i;
    if ((s[31] & 0x7f) != 0x7f) return 1;
    for (i = 30; i > 0; i--)
        if (s[i] != 0xff) return 1;
    return s[0] < 0xed;
}

static int unpackneg(gf r[4], const uint8_t p[32]) { /* r = -P */
    gf t, chk, num, den, den2, den4, den6;
    uint8_t xb[32];
    if (!canonical_y(p)) return -1;
    set(r[2], gf1);
    unpack(r[1], p);
    sqr(num, r[1]);
    mul(den, num, D);
    sub(num, num, r[2]);
    add(den, r[2], den);
    sqr(den2, den), sqr(den4, den2), mul(den6, den4, den2);
    mul(t, den6, num), mul(t, t, den);
    pow2523(t, t);
    mul(t, t, num), mul(t, t, den), mul(t, t, den), mul(r[0], t, den);
    sqr(chk, r[0]), mul(chk, chk, den);
    if (neq(chk, num)) mul(r[0], r[0], SQRTM1);
    sqr(chk, r[0]), mul(chk, chk, den);
    if (neq(chk, num)) return -1;
    pack(xb, r[0]);
    if (p[31] >> 7) { /* x = 0 with the sign bit set */
        int i, z = 0;
        for (i = 0; i < 32; i++) z |= xb[i];
        if (!z) return -1;
    }
    if (par(r[0]) == (p[31] >> 7)) sub(r[0], gf0, r[0]);
    mul(r[3], r[0], r[1]);
    return 0;
}

int atls_ed25519_verify(const uint8_t sig[64], const void *msg, size_t n, const uint8_t pub[32]) {
    uint8_t h[64], t[32];
    atls_sha512_ctx c;
    gf p[4], q[4];
    int i;
    for (i = 31; i >= 0; i--) { /* S < L */
        if (sig[32 + i] < L[i]) break;
        if (sig[32 + i] > L[i] || i == 0) return ATLS_ERR_VERIFY;
    }
    if (unpackneg(q, pub)) return ATLS_ERR_VERIFY;
    atls_sha512_init(&c);
    atls_sha512_update(&c, sig, 32);
    atls_sha512_update(&c, pub, 32);
    atls_sha512_update(&c, msg, n);
    atls_sha512_final(&c, h);
    reduce(h);
    smul(p, q, h);
    sbase(q, sig + 32);
    padd(p, q);
    ppack(t, p);
    return atls_cmp(t, sig, 32) ? ATLS_ERR_VERIFY : ATLS_OK;
}
