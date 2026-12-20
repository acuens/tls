/*
 * atls_ec.c - P-256 and P-384 (FIPS 186-5): ECDH, ECDSA signing (RFC 6979 nonces) and
 * verification. Coordinates are projective in the Montgomery domain; points are added with the
 * complete formulas of Renes, Costello and Batina (a = -3), doubling included, so there is no
 * exceptional case and no branch. Scalars go through a 4-bit fixed window whose table entry is
 * picked by masks over all 16 entries.
 */
#include "atls_internal.h"

#define EC_MAXL 12

static const uint8_t P256[5][32] = {
    {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
     0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
    {0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd, 0x55, 0x76, 0x98, 0x86, 0xbc,
     0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53, 0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b},
    {0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96},
    {0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5},
    {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51}};

static const uint8_t P384[5][48] = {
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
     0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff},
    {0xb3, 0x31, 0x2f, 0xa7, 0xe2, 0x3e, 0xe7, 0xe4, 0x98, 0x8e, 0x05, 0x6b, 0xe3, 0xf8, 0x2d, 0x19,
     0x18, 0x1d, 0x9c, 0x6e, 0xfe, 0x81, 0x41, 0x12, 0x03, 0x14, 0x08, 0x8f, 0x50, 0x13, 0x87, 0x5a,
     0xc6, 0x56, 0x39, 0x8d, 0x8a, 0x2e, 0xd1, 0x9d, 0x2a, 0x85, 0xc8, 0xed, 0xd3, 0xec, 0x2a, 0xef},
    {0xaa, 0x87, 0xca, 0x22, 0xbe, 0x8b, 0x05, 0x37, 0x8e, 0xb1, 0xc7, 0x1e, 0xf3, 0x20, 0xad, 0x74,
     0x6e, 0x1d, 0x3b, 0x62, 0x8b, 0xa7, 0x9b, 0x98, 0x59, 0xf7, 0x41, 0xe0, 0x82, 0x54, 0x2a, 0x38,
     0x55, 0x02, 0xf2, 0x5d, 0xbf, 0x55, 0x29, 0x6c, 0x3a, 0x54, 0x5e, 0x38, 0x72, 0x76, 0x0a, 0xb7},
    {0x36, 0x17, 0xde, 0x4a, 0x96, 0x26, 0x2c, 0x6f, 0x5d, 0x9e, 0x98, 0xbf, 0x92, 0x92, 0xdc, 0x29,
     0xf8, 0xf4, 0x1d, 0xbd, 0x28, 0x9a, 0x14, 0x7c, 0xe9, 0xda, 0x31, 0x13, 0xb5, 0xf0, 0xb8, 0xc0,
     0x0a, 0x60, 0xb1, 0xce, 0x1d, 0x7e, 0x81, 0x9d, 0x7a, 0x43, 0x1d, 0x7c, 0x90, 0xea, 0x0e, 0x5f},
    {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
     0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73}};

typedef struct ec {
    size_t n, sz;
    uint32_t p[EC_MAXL], q[EC_MAXL], p0, q0, rrp[EC_MAXL], rrq[EC_MAXL], b[EC_MAXL], one[EC_MAXL], gx[EC_MAXL], gy[EC_MAXL];
} ec;

typedef struct pt {
    uint32_t x[EC_MAXL], y[EC_MAXL], z[EC_MAXL];
} pt;

int atls_ec_size(int curve) { return curve == ATLS_P256 ? 32 : curve == ATLS_P384 ? 48 : 0; }

static void fmul(const ec *c, uint32_t *r, const uint32_t *a, const uint32_t *b) { atls_bn_mont_mul(r, a, b, c->p, c->p0, c->n); }

static void fadd(const ec *c, uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uint32_t t[EC_MAXL], carry = atls_bn_add(r, a, b, c->n), borrow = atls_bn_sub(t, r, c->p, c->n);
    atls_bn_select(r, t, r, 0u - (carry | (borrow ^ 1)), c->n);
}

static void fsub(const ec *c, uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uint32_t t[EC_MAXL], borrow = atls_bn_sub(r, a, b, c->n);
    atls_bn_add(t, r, c->p, c->n);
    atls_bn_select(r, t, r, 0u - borrow, c->n);
}

/* r = a^e in the Montgomery domain of m; e public (p - 2, q - 2) */
static void mexp(uint32_t *r, const uint32_t *a, const uint32_t *e, const uint32_t *m, uint32_t m0i, const uint32_t *one, size_t n) {
    uint32_t acc[EC_MAXL];
    size_t i = 32 * n;
    atls_cpy(acc, one, n * 4);
    while (i--) {
        atls_bn_mont_mul(acc, acc, acc, m, m0i, n);
        if ((e[i >> 5] >> (i & 31)) & 1) atls_bn_mont_mul(acc, acc, a, m, m0i, n);
    }
    atls_cpy(r, acc, n * 4);
}

static int ec_load(ec *c, int curve) {
    const uint8_t *t = curve == ATLS_P256 ? P256[0] : curve == ATLS_P384 ? P384[0] : 0;
    uint32_t x[EC_MAXL];
    size_t sz = (size_t)atls_ec_size(curve);
    if (!t) return ATLS_ERR_UNSUPPORTED;
    c->sz = sz, c->n = sz / 4;
    atls_bn_decode(c->p, c->n, t, sz);
    atls_bn_decode(c->q, c->n, t + 4 * sz, sz);
    c->p0 = atls_bn_m0(c->p[0]), c->q0 = atls_bn_m0(c->q[0]);
    atls_bn_rr(c->rrp, c->p, c->n);
    atls_bn_rr(c->rrq, c->q, c->n);
    atls_bn_decode(x, c->n, t + sz, sz);
    fmul(c, c->b, x, c->rrp);
    atls_bn_decode(x, c->n, t + 2 * sz, sz);
    fmul(c, c->gx, x, c->rrp);
    atls_bn_decode(x, c->n, t + 3 * sz, sz);
    fmul(c, c->gy, x, c->rrp);
    atls_bn_decode(x, c->n, (const uint8_t *)"\1", 1);
    fmul(c, c->one, x, c->rrp);
    return ATLS_OK;
}

static void padd(const ec *c, pt *r, const pt *p, const pt *q) {
    uint32_t t0[EC_MAXL], t1[EC_MAXL], t2[EC_MAXL], t3[EC_MAXL], t4[EC_MAXL], X3[EC_MAXL], Y3[EC_MAXL], Z3[EC_MAXL];
    const uint32_t *X1 = p->x, *Y1 = p->y, *Z1 = p->z, *X2 = q->x, *Y2 = q->y, *Z2 = q->z;
    fmul(c, t0, X1, X2), fmul(c, t1, Y1, Y2), fmul(c, t2, Z1, Z2);
    fadd(c, t3, X1, Y1), fadd(c, t4, X2, Y2), fmul(c, t3, t3, t4);
    fadd(c, t4, t0, t1), fsub(c, t3, t3, t4), fadd(c, t4, Y1, Z1);
    fadd(c, X3, Y2, Z2), fmul(c, t4, t4, X3), fadd(c, X3, t1, t2);
    fsub(c, t4, t4, X3), fadd(c, X3, X1, Z1), fadd(c, Y3, X2, Z2);
    fmul(c, X3, X3, Y3), fadd(c, Y3, t0, t2), fsub(c, Y3, X3, Y3);
    fmul(c, Z3, c->b, t2), fsub(c, X3, Y3, Z3), fadd(c, Z3, X3, X3);
    fadd(c, X3, X3, Z3), fsub(c, Z3, t1, X3), fadd(c, X3, t1, X3);
    fmul(c, Y3, c->b, Y3), fadd(c, t1, t2, t2), fadd(c, t2, t1, t2);
    fsub(c, Y3, Y3, t2), fsub(c, Y3, Y3, t0), fadd(c, t1, Y3, Y3);
    fadd(c, Y3, t1, Y3), fadd(c, t1, t0, t0), fadd(c, t0, t1, t0);
    fsub(c, t0, t0, t2), fmul(c, t1, t4, Y3), fmul(c, t2, t0, Y3);
    fmul(c, Y3, X3, Z3), fadd(c, Y3, Y3, t2), fmul(c, X3, t3, X3);
    fsub(c, X3, X3, t1), fmul(c, Z3, t4, Z3), fmul(c, t1, t3, t0);
    fadd(c, Z3, Z3, t1);
    atls_cpy(r->x, X3, c->n * 4), atls_cpy(r->y, Y3, c->n * 4), atls_cpy(r->z, Z3, c->n * 4);
}

static void pinf(const ec *c, pt *r) {
    atls_zero(r, sizeof *r);
    atls_cpy(r->y, c->one, c->n * 4);
}

/* r = [k]p, k: sz big-endian bytes; constant time in k */
static void smul(const ec *c, pt *r, const uint8_t *k, const pt *p) {
    pt tab[16], acc, s;
    size_t i, j, w;
    pinf(c, &tab[0]);
    tab[1] = *p;
    for (i = 2; i < 16; i++) padd(c, &tab[i], &tab[i - 1], p);
    pinf(c, &acc);
    for (i = 0; i < 2 * c->sz; i++) {
        unsigned nib = (k[i >> 1] >> ((i & 1) ? 0 : 4)) & 15;
        if (i)
            for (j = 0; j < 4; j++) padd(c, &acc, &acc, &acc);
        atls_zero(&s, sizeof s);
        for (w = 0; w < 16; w++) {
            uint32_t m = 0u - (((uint32_t)(w ^ nib) - 1u) >> 31);
            size_t l;
            for (l = 0; l < c->n; l++) s.x[l] |= tab[w].x[l] & m, s.y[l] |= tab[w].y[l] & m, s.z[l] |= tab[w].z[l] & m;
        }
        padd(c, &acc, &acc, &s);
    }
    *r = acc;
    atls_wipe(tab, sizeof tab), atls_wipe(&acc, sizeof acc), atls_wipe(&s, sizeof s);
}

/* affine x, y (normal form, big-endian); ATLS_ERR_VERIFY for the point at infinity */
static int to_affine(const ec *c, const pt *p, uint8_t *x, uint8_t *y) {
    uint32_t e[EC_MAXL], zi[EC_MAXL], t[EC_MAXL], o[EC_MAXL];
    if (atls_bn_is_zero(p->z, c->n)) return ATLS_ERR_VERIFY;
    atls_cpy(e, c->p, c->n * 4);
    e[0] -= 2;
    mexp(zi, p->z, e, c->p, c->p0, c->one, c->n);
    atls_zero(o, sizeof o);
    o[0] = 1;
    fmul(c, t, p->x, zi), fmul(c, t, t, o);
    if (x) atls_bn_encode(x, c->sz, t, c->n);
    fmul(c, t, p->y, zi), fmul(c, t, t, o);
    if (y) atls_bn_encode(y, c->sz, t, c->n);
    atls_wipe(t, sizeof t), atls_wipe(zi, sizeof zi); /* t held the x of an ECDH secret */
    return ATLS_OK;
}

/* 0x04 || X || Y on the curve, coordinates below p; the result in the Montgomery domain */
static int load_point(const ec *c, pt *r, const uint8_t *pub, size_t len) {
    uint32_t x[EC_MAXL], y[EC_MAXL], l[EC_MAXL], rr[EC_MAXL];
    if (len != 1 + 2 * c->sz || pub[0] != 4) return ATLS_ERR_DECODE;
    atls_bn_decode(x, c->n, pub + 1, c->sz);
    atls_bn_decode(y, c->n, pub + 1 + c->sz, c->sz);
    if (atls_bn_cmp(x, c->p, c->n) >= 0 || atls_bn_cmp(y, c->p, c->n) >= 0) return ATLS_ERR_DECODE;
    fmul(c, r->x, x, c->rrp), fmul(c, r->y, y, c->rrp);
    atls_cpy(r->z, c->one, c->n * 4);
    fmul(c, l, r->y, r->y);             /* y^2 */
    fmul(c, rr, r->x, r->x);            /* x^3 - 3x + b */
    fmul(c, rr, rr, r->x);
    fsub(c, rr, rr, r->x), fsub(c, rr, rr, r->x), fsub(c, rr, rr, r->x);
    fadd(c, rr, rr, c->b);
    return atls_bn_cmp(l, rr, c->n) ? ATLS_ERR_DECODE : ATLS_OK;
}

static void gen(const ec *c, pt *g) {
    atls_cpy(g->x, c->gx, c->n * 4), atls_cpy(g->y, c->gy, c->n * 4), atls_cpy(g->z, c->one, c->n * 4);
}

static int scalar_ok(const ec *c, const uint8_t *k) { /* 1 <= k < q */
    uint32_t x[EC_MAXL];
    int ok;
    atls_bn_decode(x, c->n, k, c->sz);
    ok = (int)((atls_bn_is_zero(x, c->n) ^ 1) & atls_bn_lt(x, c->q, c->n));
    atls_wipe(x, sizeof x);
    return ok;
}

int atls_ec_check_point(int curve, const uint8_t *pub, size_t len) {
    ec c;
    pt p;
    int rc = ec_load(&c, curve);
    return rc ? rc : load_point(&c, &p, pub, len);
}

int atls_ec_mul(int curve, uint8_t *out_x, uint8_t *out_pub, const uint8_t *scalar, const uint8_t *pub) {
    ec c;
    pt p, r;
    int rc = ec_load(&c, curve);
    if (rc) return rc;
    if (!scalar_ok(&c, scalar)) return ATLS_ERR_ARG;
    if (pub) {
        if ((rc = load_point(&c, &p, pub, 1 + 2 * c.sz)) != 0) return rc;
    } else {
        gen(&c, &p);
    }
    smul(&c, &r, scalar, &p);
    if (out_pub) out_pub[0] = 4;
    rc = to_affine(&c, &r, out_pub ? out_pub + 1 : out_x, out_pub ? out_pub + 1 + c.sz : 0);
    if (!rc && out_pub && out_x) atls_cpy(out_x, out_pub + 1, c.sz);
    atls_wipe(&r, sizeof r);
    return rc;
}

int atls_p256_public(uint8_t pub[65], const uint8_t priv[32]) { return atls_ec_mul(ATLS_P256, 0, pub, priv, 0); }

int atls_p256_keygen(uint8_t priv[32], uint8_t pub[65]) {
    ec c;
    int i, rc = ec_load(&c, ATLS_P256);
    for (i = 0; i < 64 && !rc; i++) { /* rejection sampling (FIPS 186-5 A.2.2): a value outside [1, q) is thrown away */
        if ((rc = atls_random(priv, 32)) == 0 && scalar_ok(&c, priv)) {
            if ((rc = atls_p256_public(pub, priv)) == 0) return ATLS_OK;
            break;
        }
    }
    atls_wipe(priv, 32); /* every failure: no candidate, nor part of one, left behind */
    return rc ? rc : ATLS_ERR_RNG;
}

int atls_p256_ecdh(uint8_t shared[32], const uint8_t priv[32], const uint8_t peer[65]) {
    return atls_ec_mul(ATLS_P256, shared, 0, priv, peer);
}

/* ------------------------------------------------------------------ ECDSA */

/* the hash as an integer mod q (leftmost bits of the curve's size) */
static void hash_int(const ec *c, uint32_t *e, const uint8_t *hash, size_t hlen) {
    uint32_t t[EC_MAXL];
    if (hlen > c->sz) hlen = c->sz;
    atls_bn_decode(e, c->n, hash, hlen);
    atls_bn_select(e, t, e, 0u - (atls_bn_sub(t, e, c->q, c->n) ^ 1), c->n);
}

static void qadd(const ec *c, uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uint32_t t[EC_MAXL], carry = atls_bn_add(r, a, b, c->n), borrow = atls_bn_sub(t, r, c->q, c->n);
    atls_bn_select(r, t, r, 0u - (carry | (borrow ^ 1)), c->n);
}

static void qinv(const ec *c, uint32_t *r, const uint32_t *a_m) { /* both in the Montgomery domain of q */
    uint32_t e[EC_MAXL], one[EC_MAXL], x[EC_MAXL];
    atls_cpy(e, c->q, c->n * 4);
    e[0] -= 2;
    atls_zero(x, sizeof x);
    x[0] = 1;
    atls_bn_mont_mul(one, x, c->rrq, c->q, c->q0, c->n);
    mexp(r, a_m, e, c->q, c->q0, one, c->n);
}

static int hmac_alg(size_t hlen) { return hlen == 48 ? ATLS_SHA384 : hlen == 64 ? ATLS_SHA512 : ATLS_SHA256; }

int atls_ecdsa_sign(int curve, uint8_t *sig, const uint8_t *hash, size_t hlen, const uint8_t *priv) {
    ec c;
    pt R, G;
    uint32_t e[EC_MAXL], d[EC_MAXL], k[EC_MAXL], r[EC_MAXL], s[EC_MAXL], t[EC_MAXL], one[EC_MAXL];
    uint8_t V[64], K[64], eb[48], kb[128], x[48];
    int halg = hmac_alg(hlen), tries, rc = ec_load(&c, curve);
    size_t hl = atls_hash_len(halg), i;
    if (rc) return rc;
    if (hlen != 32 && hlen != 48 && hlen != 64) return ATLS_ERR_ARG;
    if (!scalar_ok(&c, priv)) return ATLS_ERR_ARG;
    hash_int(&c, e, hash, hlen);
    atls_bn_encode(eb, c.sz, e, c.n);
    atls_bn_decode(d, c.n, priv, c.sz);
    for (i = 0; i < hl; i++) V[i] = 1, K[i] = 0;
    for (i = 0; i < 2; i++) { /* RFC 6979 3.2 d. to g. */
        atls_hmac_ctx h;
        uint8_t b = (uint8_t)i;
        atls_hmac_init(&h, halg, K, hl);
        atls_hmac_update(&h, V, hl);
        atls_hmac_update(&h, &b, 1);
        atls_hmac_update(&h, priv, c.sz);
        atls_hmac_update(&h, eb, c.sz);
        atls_hmac_final(&h, K);
        atls_hmac(halg, K, hl, V, hl, V);
    }
    atls_zero(one, sizeof one);
    one[0] = 1;
    gen(&c, &G);
    rc = ATLS_ERR;
    for (tries = 0; tries < 32 && rc; tries++) {
        size_t got = 0;
        while (got < c.sz) {
            atls_hmac(halg, K, hl, V, hl, V);
            atls_cpy(kb + got, V, hl);
            got += hl;
        }
        if (scalar_ok(&c, kb)) {
            smul(&c, &R, kb, &G);
            if (to_affine(&c, &R, x, 0) == ATLS_OK) {
                atls_bn_decode(r, c.n, x, c.sz); /* r = x mod q: x < p < 2q */
                atls_bn_select(r, t, r, 0u - (atls_bn_sub(t, r, c.q, c.n) ^ 1), c.n);
                if (!atls_bn_is_zero(r, c.n)) {
                    atls_bn_decode(k, c.n, kb, c.sz);
                    atls_bn_mont_mul(k, k, c.rrq, c.q, c.q0, c.n);
                    qinv(&c, k, k);                                   /* k^-1 R */
                    atls_bn_mont_mul(t, r, c.rrq, c.q, c.q0, c.n);    /* r R */
                    atls_bn_mont_mul(s, d, c.rrq, c.q, c.q0, c.n);    /* d R */
                    atls_bn_mont_mul(t, t, s, c.q, c.q0, c.n);        /* r d R */
                    atls_bn_mont_mul(s, e, c.rrq, c.q, c.q0, c.n);    /* e R */
                    qadd(&c, t, t, s);                                /* (e + r d) R */
                    atls_bn_mont_mul(s, t, k, c.q, c.q0, c.n);        /* (e + r d) k^-1 R */
                    atls_bn_mont_mul(s, s, one, c.q, c.q0, c.n);
                    if (!atls_bn_is_zero(s, c.n)) {
                        atls_bn_encode(sig, c.sz, r, c.n);
                        atls_bn_encode(sig + c.sz, c.sz, s, c.n);
                        rc = ATLS_OK;
                    }
                }
            }
        }
        if (rc) { /* RFC 6979 3.2 h.3 */
            atls_hmac_ctx h;
            uint8_t z = 0;
            atls_hmac_init(&h, halg, K, hl);
            atls_hmac_update(&h, V, hl);
            atls_hmac_update(&h, &z, 1);
            atls_hmac_final(&h, K);
            atls_hmac(halg, K, hl, V, hl, V);
        }
    }
    atls_wipe(V, sizeof V), atls_wipe(K, sizeof K), atls_wipe(kb, sizeof kb), atls_wipe(k, sizeof k), atls_wipe(d, sizeof d);
    atls_wipe(t, sizeof t), atls_wipe(s, sizeof s), atls_wipe(&R, sizeof R);
    return rc;
}

int atls_ecdsa_verify(int curve, const uint8_t *pub, size_t publen, const uint8_t *hash, size_t hlen, const uint8_t *sig, size_t siglen) {
    ec c;
    pt Q, G, A, B;
    uint32_t e[EC_MAXL], r[EC_MAXL], s[EC_MAXL], w[EC_MAXL], u[EC_MAXL], one[EC_MAXL], t[EC_MAXL];
    uint8_t u1[48], u2[48], x[48];
    int rc = ec_load(&c, curve);
    if (rc) return rc;
    if (siglen != 2 * c.sz || !hlen) return ATLS_ERR_VERIFY;
    if ((rc = load_point(&c, &Q, pub, publen)) != 0) return rc;
    if (!scalar_ok(&c, sig) || !scalar_ok(&c, sig + c.sz)) return ATLS_ERR_VERIFY;
    atls_bn_decode(r, c.n, sig, c.sz);
    atls_bn_decode(s, c.n, sig + c.sz, c.sz);
    hash_int(&c, e, hash, hlen);
    atls_zero(one, sizeof one);
    one[0] = 1;
    atls_bn_mont_mul(w, s, c.rrq, c.q, c.q0, c.n);
    qinv(&c, w, w);                                /* s^-1 R */
    atls_bn_mont_mul(u, e, w, c.q, c.q0, c.n);     /* e s^-1 */
    atls_bn_encode(u1, c.sz, u, c.n);
    atls_bn_mont_mul(u, r, w, c.q, c.q0, c.n);     /* r s^-1 */
    atls_bn_encode(u2, c.sz, u, c.n);
    gen(&c, &G);
    atls_zero(&A, sizeof A), atls_zero(&B, sizeof B);
    if (!atls_bn_is_zero(e, c.n)) smul(&c, &A, u1, &G);
    else pinf(&c, &A);
    smul(&c, &B, u2, &Q);
    padd(&c, &A, &A, &B);
    if (to_affine(&c, &A, x, 0)) return ATLS_ERR_VERIFY;
    atls_bn_decode(u, c.n, x, c.sz);
    atls_bn_select(u, t, u, 0u - (atls_bn_sub(t, u, c.q, c.n) ^ 1), c.n);
    return atls_bn_cmp(u, r, c.n) ? ATLS_ERR_VERIFY : ATLS_OK;
}

/* ------------------------------------------------------------------ DER signatures */

static int der_int(const uint8_t **p, const uint8_t *end, uint8_t *out, size_t sz) {
    const uint8_t *q = *p;
    size_t len;
    if (end - q < 2 || q[0] != 2) return -1;
    len = q[1];
    q += 2;
    if (len == 0 || len > 0x7f || (size_t)(end - q) < len) return -1;
    if (q[0] & 0x80) return -1;                          /* negative */
    if (len > 1 && q[0] == 0 && !(q[1] & 0x80)) return -1; /* not minimal */
    if (q[0] == 0 && len > 1) q++, len--;
    if (len > sz) return -1;
    atls_zero(out, sz - len);
    atls_cpy(out + sz - len, q, len);
    *p = q + len;
    return 0;
}

int atls_ecdsa_sig_from_der(int curve, const uint8_t *der, size_t len, uint8_t *rs) {
    size_t sz = (size_t)atls_ec_size(curve);
    const uint8_t *p = der, *end = der + len;
    if (!sz || len < 8 || der[0] != 0x30 || der[1] > 0x7f || (size_t)der[1] + 2 != len) return ATLS_ERR_DECODE;
    p += 2;
    if (der_int(&p, end, rs, sz) || der_int(&p, end, rs + sz, sz) || p != end) return ATLS_ERR_DECODE;
    return ATLS_OK;
}

size_t atls_ecdsa_sig_to_der(const uint8_t *rs, size_t half, uint8_t *der) {
    size_t n = 2, k;
    for (k = 0; k < 2; k++) {
        const uint8_t *v = rs + k * half;
        size_t l = half;
        while (l > 1 && !*v) v++, l--;
        der[n++] = 2;
        der[n++] = (uint8_t)(l + (*v >> 7));
        if (*v & 0x80) der[n++] = 0;
        atls_cpy(der + n, v, l);
        n += l;
    }
    der[0] = 0x30;
    der[1] = (uint8_t)(n - 2);
    return n;
}
