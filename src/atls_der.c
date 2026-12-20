/*
 * atls_der.c - strict DER (X.690): definite minimal lengths only, low tag numbers only, values
 * inside their parent, minimal non-negative INTEGERs, bounded nesting; a small DER writer for the
 * certificates the self-test makes; PEM blocks (RFC 7468) through table-free base64.
 */
#include "atls_internal.h"

int atls_der_next(atls_slice *in, unsigned *tag, atls_slice *val) {
    const uint8_t *p = in->p;
    size_t n = in->n, len, hl = 2;
    if (n < 2 || (p[0] & 0x1f) == 0x1f) return ATLS_ERR_DECODE;
    len = p[1];
    if (len & 0x80) {
        size_t k = len & 0x7f, i;
        if (k == 0 || k > 4 || n < 2 + k || p[2] == 0) return ATLS_ERR_DECODE; /* indefinite, too long, leading zero */
        for (len = 0, i = 0; i < k; i++) len = len << 8 | p[2 + i];
        if (len < 128) return ATLS_ERR_DECODE; /* the short form was required */
        hl = 2 + k;
    }
    if (len > n - hl) return ATLS_ERR_DECODE;
    *tag = p[0];
    val->p = p + hl, val->n = len;
    in->p += hl + len, in->n -= hl + len;
    return ATLS_OK;
}

int atls_der_get(atls_slice *in, unsigned tag, atls_slice *val) {
    atls_slice save = *in;
    unsigned t;
    if (atls_der_next(in, &t, val) || t != tag) {
        *in = save;
        return ATLS_ERR_DECODE;
    }
    return ATLS_OK;
}

int atls_der_opt(atls_slice *in, unsigned tag, atls_slice *val) {
    if (!in->n || in->p[0] != tag) return 0;
    return atls_der_get(in, tag, val) ? ATLS_ERR_DECODE : 1;
}

int atls_der_uint(atls_slice v, atls_slice *mag) {
    if (!v.n || (v.p[0] & 0x80)) return ATLS_ERR_DECODE;
    if (v.n > 1 && !v.p[0] && !(v.p[1] & 0x80)) return ATLS_ERR_DECODE;
    if (v.n > 1 && !v.p[0]) v.p++, v.n--;
    *mag = v;
    return ATLS_OK;
}

int atls_der_small(atls_slice v, long max, long *out) {
    atls_slice m;
    unsigned long x = 0;
    size_t i;
    if (atls_der_uint(v, &m) || m.n > 3) return ATLS_ERR_DECODE; /* below 2^24: no overflow in a 32-bit long */
    for (i = 0; i < m.n; i++) x = x << 8 | m.p[i];
    if (x > (unsigned long)max) return ATLS_ERR_DECODE;
    *out = (long)x;
    return ATLS_OK;
}

int atls_der_check(const uint8_t *p, size_t n, int depth) {
    atls_slice in, v;
    unsigned tag;
    in.p = p, in.n = n;
    if (depth <= 0) return ATLS_ERR_DECODE;
    while (in.n) {
        if (atls_der_next(&in, &tag, &v)) return ATLS_ERR_DECODE;
        if ((tag & 0x20) && atls_der_check(v.p, v.n, depth - 1)) return ATLS_ERR_DECODE;
        if (tag == 0x01 && (v.n != 1 || (v.p[0] != 0 && v.p[0] != 0xff))) return ATLS_ERR_DECODE; /* BOOLEAN */
        if (tag == 0x02 && (!v.n || (v.n > 1 && ((!v.p[0] && !(v.p[1] & 0x80)) || (v.p[0] == 0xff && (v.p[1] & 0x80))))))
            return ATLS_ERR_DECODE; /* INTEGER: minimal two's complement */
        if (tag == 0x03 && (!v.n || v.p[0] > 7 || (v.n == 1 && v.p[0]))) return ATLS_ERR_DECODE; /* BIT STRING */
        if (tag == 0x05 && v.n) return ATLS_ERR_DECODE;                                       /* NULL */
        if (tag == 0x06 && (!v.n || (v.p[v.n - 1] & 0x80))) return ATLS_ERR_DECODE;            /* OID */
    }
    return ATLS_OK;
}

int atls_oid_is(atls_slice oid, const char *der_oid) {
    size_t n = (size_t)(uint8_t)der_oid[1];
    return oid.n == n && !atls_cmp(oid.p, der_oid + 2, n);
}

/* ------------------------------------------------------------------ writer */

size_t atls_derw_begin(atls_buf *b, unsigned tag) {
    uint8_t h[6] = {0, 0x84, 0, 0, 0, 0};
    h[0] = (uint8_t)tag;
    atls_buf_put(b, h, 6);
    return b->n;
}

void atls_derw_end(atls_buf *b, size_t pos) {
    size_t len, hl;
    uint8_t *h;
    if (b->oom) return;
    len = b->n - pos;
    h = b->p + pos - 5;
    if (len < 128) {
        h[0] = (uint8_t)len, hl = 1;
    } else if (len < 256) {
        h[0] = 0x81, h[1] = (uint8_t)len, hl = 2;
    } else if (len < 65536) {
        h[0] = 0x82, h[1] = (uint8_t)(len >> 8), h[2] = (uint8_t)len, hl = 3;
    } else {
        h[0] = 0x83, h[1] = (uint8_t)(len >> 16), h[2] = (uint8_t)(len >> 8), h[3] = (uint8_t)len, hl = 4;
    }
    atls_mov(h + hl, b->p + pos, len);
    b->n -= 5 - hl;
}

void atls_derw_put(atls_buf *b, unsigned tag, const void *d, size_t n) {
    size_t pos = atls_derw_begin(b, tag);
    atls_buf_put(b, d, n);
    atls_derw_end(b, pos);
}

/* ------------------------------------------------------------------ PEM */

static const char *find(const char *s, size_t n, const char *pat) {
    size_t k = atls_strlen(pat), i;
    for (i = 0; i + k <= n; i++)
        if (!atls_cmp(s + i, pat, k)) return s + i;
    return 0;
}

int atls_pem_next(const char *pem, size_t len, size_t *pos, char *label, size_t labelcap, uint8_t **der, size_t *derlen) {
    const char *s, *b, *l, *e, *end = pem + len;
    char endline[96];
    size_t ll, at, bl;
    uint8_t *out;
    int rc;
    *der = 0, *derlen = 0;
    if (*pos >= len) return ATLS_CLOSED;
    if (!(s = find(pem + *pos, len - *pos, "-----BEGIN "))) {
        *pos = len;
        return ATLS_CLOSED;
    }
    l = s + 11;
    if (!(e = find(l, (size_t)(end - l), "-----"))) return ATLS_ERR_DECODE;
    ll = (size_t)(e - l);
    if (!ll || ll > 64 || ll + 1 > labelcap) return ATLS_ERR_DECODE;
    for (at = 0; at < ll; at++)
        if (!((l[at] >= 'A' && l[at] <= 'Z') || (l[at] >= '0' && l[at] <= '9') || l[at] == ' ' || l[at] == '-')) return ATLS_ERR_DECODE;
    atls_cpy(label, l, ll);
    label[ll] = 0;
    b = e + 5;
    if (b < end && *b == '\r') b++;
    if (b >= end || *b != '\n') return ATLS_ERR_DECODE;
    at = atls_put_str(endline, sizeof endline, 0, "-----END ");
    at = atls_put_str(endline, sizeof endline, at, label);
    atls_put_str(endline, sizeof endline, at, "-----");
    if (!(e = find(b, (size_t)(end - b), endline))) return ATLS_ERR_DECODE;
    bl = (size_t)(e - b);
    out = (uint8_t *)atls_alloc(bl / 4 * 3 + 3);
    if (!out) return ATLS_ERR_NOMEM;
    if ((rc = atls_b64_decode(b, bl, out, derlen)) != ATLS_OK || !*derlen) {
        atls_free_wipe(out, bl / 4 * 3 + 3);
        *derlen = 0;
        return ATLS_ERR_DECODE;
    }
    *der = out;
    *pos = (size_t)(e - pem) + atls_strlen(endline);
    return ATLS_OK;
}
