/*
 * atls_rsa.c - big numbers in 32-bit limbs (Montgomery multiplication, CIOS) shared with the
 * elliptic curves, and RSA signature verification (RFC 8017): RSASSA-PKCS1-v1_5 compares the
 * whole expected encoding (no parsing of the padding), RSASSA-PSS with MGF1. Public keys only.
 */
#include "atls_internal.h"

uint32_t atls_bn_m0(uint32_t m0) {
    uint32_t x = m0;
    int i;
    for (i = 0; i < 5; i++) x *= 2u - m0 * x;
    return 0u - x;
}

void atls_bn_decode(uint32_t *x, size_t n, const uint8_t *b, size_t blen) {
    size_t i;
    for (i = 0; i < n; i++) x[i] = 0;
    for (i = 0; i < blen; i++) x[i >> 2] |= (uint32_t)b[blen - 1 - i] << (8 * (i & 3));
}

void atls_bn_encode(uint8_t *b, size_t blen, const uint32_t *x, size_t n) {
    size_t i;
    for (i = 0; i < blen; i++) b[blen - 1 - i] = (i >> 2) < n ? (uint8_t)(x[i >> 2] >> (8 * (i & 3))) : 0;
}

uint32_t atls_bn_add(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n) {
    uint64_t c = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        c += (uint64_t)a[i] + b[i];
        r[i] = (uint32_t)c;
        c >>= 32;
    }
    return (uint32_t)c;
}

uint32_t atls_bn_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, size_t n) {
    uint32_t borrow = 0;
    size_t i;
    for (i = 0; i < n; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - borrow;
        r[i] = (uint32_t)d;
        borrow = (uint32_t)(d >> 63);
    }
    return borrow;
}

void atls_bn_select(uint32_t *r, const uint32_t *a, const uint32_t *b, uint32_t mask, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) r[i] = (a[i] & mask) | (b[i] & ~mask);
}

int atls_bn_cmp(const uint32_t *a, const uint32_t *b, size_t n) {
    while (n--)
        if (a[n] != b[n]) return a[n] < b[n] ? -1 : 1;
    return 0;
}

uint32_t atls_bn_is_zero(const uint32_t *a, size_t n) {
    uint32_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= a[i];
    return (1 & ((d | (0u - d)) >> 31)) ^ 1;
}

uint32_t atls_bn_lt(const uint32_t *a, const uint32_t *b, size_t n) {
    uint32_t borrow = 0;
    size_t i;
    for (i = 0; i < n; i++) borrow = (uint32_t)(((uint64_t)a[i] - b[i] - borrow) >> 63);
    return borrow;
}

size_t atls_bn_bits(const uint32_t *a, size_t n) {
    while (n && !a[n - 1]) n--;
    if (!n) return 0;
    {
        uint32_t t = a[n - 1];
        size_t b = 0;
        while (t) b++, t >>= 1;
        return (n - 1) * 32 + b;
    }
}

/* r = a * b / R mod m for a, b < m (odd); r may alias a or b */
void atls_bn_mont_mul(uint32_t *r, const uint32_t *a, const uint32_t *b, const uint32_t *m, uint32_t m0i, size_t n) {
    uint32_t t[ATLS_BN_MAX + 2], s[ATLS_BN_MAX];
    size_t i, j;
    for (i = 0; i < n + 2; i++) t[i] = 0;
    for (i = 0; i < n; i++) {
        uint64_t c = 0;
        uint32_t u;
        for (j = 0; j < n; j++) {
            c += (uint64_t)a[j] * b[i] + t[j];
            t[j] = (uint32_t)c;
            c >>= 32;
        }
        c += t[n];
        t[n] = (uint32_t)c;
        t[n + 1] = (uint32_t)(c >> 32);
        u = t[0] * m0i;
        c = ((uint64_t)u * m[0] + t[0]) >> 32;
        for (j = 1; j < n; j++) {
            c += (uint64_t)u * m[j] + t[j];
            t[j - 1] = (uint32_t)c;
            c >>= 32;
        }
        c += t[n];
        t[n - 1] = (uint32_t)c;
        t[n] = t[n + 1] + (uint32_t)(c >> 32);
    }
    {
        uint32_t borrow = atls_bn_sub(s, t, m, n);
        uint32_t use = t[n] | (borrow ^ 1); /* t >= m */
        atls_bn_select(r, s, t, 0u - use, n);
    }
}

void atls_bn_rr(uint32_t *rr, const uint32_t *m, size_t n) {
    uint32_t s[ATLS_BN_MAX];
    size_t i;
    for (i = 0; i < n; i++) rr[i] = 0;
    rr[0] = 1;
    for (i = 0; i < 64 * n; i++) {
        uint32_t carry = atls_bn_add(rr, rr, rr, n), borrow = atls_bn_sub(s, rr, m, n);
        atls_bn_select(rr, s, rr, 0u - (carry | (borrow ^ 1)), n);
    }
}

/* ------------------------------------------------------------------ RSA */

static const uint8_t DI256[] = {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20};
static const uint8_t DI384[] = {0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30};
static const uint8_t DI512[] = {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40};

static void mgf1_xor(int hash, const uint8_t *seed, size_t slen, uint8_t *out, size_t n) {
    uint8_t ctr[4], t[64];
    uint32_t i = 0;
    size_t done = 0, hl = atls_hash_len(hash), k;
    while (done < n) {
        atls_hash_ctx c;
        atls_put_be32(ctr, i++);
        atls_hash_init(&c, hash);
        atls_hash_update(&c, seed, slen);
        atls_hash_update(&c, ctr, 4);
        atls_hash_final(&c, t);
        for (k = 0; k < hl && done < n; k++) out[done++] ^= t[k];
    }
}

int atls_rsa_verify_raw(int pss, int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest,
                        const uint8_t *sig, size_t siglen, int salt) {
    uint32_t m[ATLS_BN_MAX], rr[ATLS_BN_MAX], s[ATLS_BN_MAX], acc[ATLS_BN_MAX], one[ATLS_BN_MAX], m0i;
    uint8_t em[512], *p;
    size_t L, bits, k, hl = atls_hash_len(hash), i, emlen;
    int started = 0;
    if (hash != ATLS_SHA256 && hash != ATLS_SHA384 && hash != ATLS_SHA512) return ATLS_ERR_UNSUPPORTED;
    while (nlen && !*n) n++, nlen--;
    while (elen && !*e) e++, elen--;
    if (nlen < 64 || nlen > 512 || !(n[nlen - 1] & 1)) return ATLS_ERR_UNSUPPORTED;
    if (!elen || elen > nlen || !(e[elen - 1] & 1) || (elen == 1 && e[0] < 3)) return ATLS_ERR_UNSUPPORTED;
    if (siglen != nlen) return ATLS_ERR_VERIFY;
    k = nlen;
    L = (k + 3) / 4;
    atls_bn_decode(m, L, n, k);
    atls_bn_decode(s, L, sig, k);
    if (atls_bn_cmp(s, m, L) >= 0) return ATLS_ERR_VERIFY;
    bits = atls_bn_bits(m, L);
    m0i = atls_bn_m0(m[0]);
    atls_bn_rr(rr, m, L);
    atls_bn_mont_mul(s, s, rr, m, m0i, L); /* s * R */
    for (i = 0; i < elen * 8; i++) {      /* s^e, public exponent: variable time is fine */
        int bit = (e[i >> 3] >> (7 - (i & 7))) & 1;
        if (started) atls_bn_mont_mul(acc, acc, acc, m, m0i, L);
        if (bit) {
            if (started)
                atls_bn_mont_mul(acc, acc, s, m, m0i, L);
            else
                atls_cpy(acc, s, L * 4), started = 1;
        }
    }
    for (i = 0; i < L; i++) one[i] = 0;
    one[0] = 1;
    atls_bn_mont_mul(acc, acc, one, m, m0i, L);
    atls_bn_encode(em, k, acc, L);
    if (!pss) {
        const uint8_t *di = hash == ATLS_SHA256 ? DI256 : hash == ATLS_SHA384 ? DI384 : DI512;
        uint8_t want[512];
        size_t dl = sizeof DI256, ps = k - 3 - dl - hl;
        if (k < dl + hl + 11) return ATLS_ERR_VERIFY;
        want[0] = 0, want[1] = 1;
        for (i = 0; i < ps; i++) want[2 + i] = 0xff;
        want[2 + ps] = 0;
        atls_cpy(want + 3 + ps, di, dl);
        atls_cpy(want + 3 + ps + dl, digest, hl);
        return atls_ct_eq(want, em, k) ? ATLS_OK : ATLS_ERR_VERIFY;
    }
    /* EMSA-PSS-VERIFY with emBits = bits - 1 */
    emlen = (bits - 1 + 7) / 8;
    p = em + (k - emlen);
    if (k != emlen && em[0]) return ATLS_ERR_VERIFY;
    if (emlen < hl + 2 || p[emlen - 1] != 0xbc) return ATLS_ERR_VERIFY;
    {
        size_t dblen = emlen - hl - 1, zbits = 8 * emlen - (bits - 1), j;
        uint8_t *db = p, *h = p + dblen, mh[64];
        atls_hash_ctx c;
        static const uint8_t z8[8] = {0};
        if (db[0] & (0xff00u >> zbits & 0xff)) return ATLS_ERR_VERIFY;
        mgf1_xor(hash, h, hl, db, dblen);
        db[0] &= (uint8_t)(0xffu >> zbits);
        for (j = 0; j < dblen && !db[j]; j++) {}
        if (j == dblen || db[j] != 1) return ATLS_ERR_VERIFY;
        j++;
        if (salt >= 0 && dblen - j != (size_t)salt) return ATLS_ERR_VERIFY;
        atls_hash_init(&c, hash);
        atls_hash_update(&c, z8, 8);
        atls_hash_update(&c, digest, hl);
        atls_hash_update(&c, db + j, dblen - j);
        atls_hash_final(&c, mh);
        return atls_ct_eq(mh, h, hl) ? ATLS_OK : ATLS_ERR_VERIFY;
    }
}

static int rsa_size_ok(const uint8_t *n, size_t nlen) {
    uint32_t x[ATLS_BN_MAX];
    size_t bits;
    while (nlen && !*n) n++, nlen--;
    if (nlen > 512) return ATLS_ERR_UNSUPPORTED;
    atls_bn_decode(x, (nlen + 3) / 4, n, nlen);
    bits = atls_bn_bits(x, (nlen + 3) / 4);
    if (bits < 2048) return ATLS_ERR_CERT_WEAK;
    return bits > 4096 ? ATLS_ERR_UNSUPPORTED : ATLS_OK;
}

int atls_rsa_verify_pkcs1(int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest, const uint8_t *sig,
                          size_t siglen) {
    int rc = rsa_size_ok(n, nlen);
    if (rc) return rc;
    while (nlen && !*n) n++, nlen--;
    return atls_rsa_verify_raw(0, hash, n, nlen, e, elen, digest, sig, siglen, -1);
}

int atls_rsa_verify_pss(int hash, const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen, const uint8_t *digest, const uint8_t *sig,
                        size_t siglen) {
    int rc = rsa_size_ok(n, nlen);
    if (rc) return rc;
    while (nlen && !*n) n++, nlen--;
    return atls_rsa_verify_raw(1, hash, n, nlen, e, elen, digest, sig, siglen, (int)atls_hash_len(hash));
}
