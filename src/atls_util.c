/*
 * atls_util.c - allocation, entropy, constant-time helpers, buffers, error strings, hex and
 * base64 (no table indexed by secret bytes).
 */
#include "atls_internal.h"

void *atls_os_malloc(size_t n);
void atls_os_free(void *p);

static void *(*g_alloc)(void *, size_t);
static void (*g_free)(void *, void *);
static void *g_actx;
static int (*g_rng)(void *, void *, size_t);
static void *g_rctx;
static uint8_t g_drbg_key[32];
static int g_drbg_ready;

void atls_set_allocator(void *(*alloc_fn)(void *ctx, size_t n), void (*free_fn)(void *ctx, void *p), void *ctx) {
    if (alloc_fn && free_fn) {
        g_alloc = alloc_fn, g_free = free_fn, g_actx = ctx;
    } else {
        g_alloc = 0, g_free = 0, g_actx = 0;
    }
}

void *atls_alloc(size_t n) {
    if (!n) return 0;
    return g_alloc ? g_alloc(g_actx, n) : atls_os_malloc(n);
}

void *atls_zalloc(size_t n) {
    void *p = atls_alloc(n);
    if (p) atls_zero(p, n);
    return p;
}

void atls_free(void *p) {
    if (!p) return;
    if (g_free)
        g_free(g_actx, p);
    else
        atls_os_free(p);
}

void atls_free_wipe(void *p, size_t n) {
    if (!p) return;
    atls_wipe(p, n);
    atls_free(p);
}

void atls_set_rng(int (*fn)(void *ctx, void *dst, size_t n), void *ctx) {
    g_rng = fn;
    g_rctx = fn ? ctx : 0;
}

/* fast-key-erasure DRBG over SHAKE256: every request first replaces the key, so the bytes handed
 * out can never be recomputed from a later state */
int atls_rng_seed(const void *seed, size_t n) {
    atls_sha3_ctx c;
    if (!seed && !n) {
        atls_wipe(g_drbg_key, sizeof g_drbg_key);
        g_drbg_ready = 0;
        return ATLS_OK;
    }
    if (!seed || !n || (!g_drbg_ready && n < 32)) return ATLS_ERR_ARG;
    atls_sha3_init(&c, ATLS_SHAKE256);
    atls_sha3_update(&c, "atls-seed", 9);
    atls_sha3_update(&c, g_drbg_key, 32);
    atls_sha3_update(&c, seed, n);
    atls_shake_squeeze(&c, g_drbg_key, 32);
    atls_wipe(&c, sizeof c);
    g_drbg_ready = 1;
    return ATLS_OK;
}

int atls_above(uint64_t v, uint64_t max) { return v > max; }

int atls_drbg_bytes(void *dst, size_t n) {
    atls_sha3_ctx c;
    if (!g_drbg_ready) return ATLS_ERR_RNG;
    atls_sha3_init(&c, ATLS_SHAKE256);
    atls_sha3_update(&c, "atls-drbg", 9);
    atls_sha3_update(&c, g_drbg_key, 32);
    atls_shake_squeeze(&c, g_drbg_key, 32); /* the next key first: backtracking resistance */
    atls_shake_squeeze(&c, (uint8_t *)dst, n);
    atls_wipe(&c, sizeof c);
    return ATLS_OK;
}

int atls_random(void *dst, size_t n) {
    int rc;
    if (!n) return ATLS_OK;
    if (!dst) return ATLS_ERR_ARG;
    if (g_rng) return g_rng(g_rctx, dst, n) == 0 ? ATLS_OK : ATLS_ERR_RNG;
    rc = atls_os_random(dst, n);
    if (rc == ATLS_ERR_RNG && g_drbg_ready) return atls_drbg_bytes(dst, n);
    return rc;
}

int atls_ct_eq(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = (const volatile uint8_t *)a, *y = (const volatile uint8_t *)b;
    uint32_t d = 0;
    size_t i;
    for (i = 0; i < n; i++) d |= (uint32_t)(x[i] ^ y[i]);
    return (int)(1 & ((d - 1) >> 8));
}

void atls_wipe(void *p, size_t n) {
    volatile uint8_t *v = (volatile uint8_t *)p;
    if (!p) return;
    while (n--) *v++ = 0;
}

/* ------------------------------------------------------------------ buffers */

int atls_buf_reserve(atls_buf *b, size_t extra) {
    size_t want, cap;
    uint8_t *p;
    if (b->oom) return ATLS_ERR_NOMEM;
    if (extra > (size_t)-1 - b->n) return b->oom = 1, ATLS_ERR_LIMIT;
    want = b->n + extra;
    if (b->max && want > b->max) return b->oom = 1, ATLS_ERR_LIMIT;
    if (want <= b->cap) return ATLS_OK;
    cap = b->cap ? b->cap : 256;
    while (cap < want) cap = cap > (size_t)-1 / 2 ? want : cap * 2;
    if (b->max && cap > b->max) cap = b->max;
    p = (uint8_t *)atls_alloc(cap);
    if (!p) return b->oom = 1, ATLS_ERR_NOMEM;
    atls_cpy(p, b->p, b->n);
    atls_free_wipe(b->p, b->cap);
    b->p = p, b->cap = cap;
    return ATLS_OK;
}

void atls_buf_put(atls_buf *b, const void *d, size_t n) {
    if (atls_buf_reserve(b, n)) return;
    atls_cpy(b->p + b->n, d, n);
    b->n += n;
}

void atls_buf_u8(atls_buf *b, unsigned v) {
    uint8_t x = (uint8_t)v;
    atls_buf_put(b, &x, 1);
}

void atls_buf_u16(atls_buf *b, unsigned v) {
    uint8_t x[2];
    x[0] = (uint8_t)(v >> 8), x[1] = (uint8_t)v;
    atls_buf_put(b, x, 2);
}

void atls_buf_u24(atls_buf *b, uint32_t v) {
    uint8_t x[3];
    x[0] = (uint8_t)(v >> 16), x[1] = (uint8_t)(v >> 8), x[2] = (uint8_t)v;
    atls_buf_put(b, x, 3);
}

void atls_buf_free(atls_buf *b) {
    atls_free_wipe(b->p, b->cap);
    b->p = 0, b->n = b->cap = 0, b->oom = 0;
}

/* ------------------------------------------------------------------ errors */

const char *atls_strerror(int code) {
    switch (code) {
    case ATLS_OK: return "ok";
    case ATLS_WANT_READ: return "want read: feed more ciphertext";
    case ATLS_WANT_WRITE: return "want write: drain the pending ciphertext";
    case ATLS_CLOSED: return "closed by the peer (close_notify)";
    case ATLS_ERR_ARG: return "bad argument";
    case ATLS_ERR_NOMEM: return "out of memory";
    case ATLS_ERR_RNG: return "no entropy source";
    case ATLS_ERR_UNSUPPORTED: return "unsupported algorithm, group or key";
    case ATLS_ERR_DECODE: return "malformed encoding";
    case ATLS_ERR_VERIFY: return "verification failed";
    case ATLS_ERR_LIMIT: return "size or count over the limit";
    case ATLS_ERR_STATE: return "call not allowed in this state";
    case ATLS_ERR_PROTOCOL: return "TLS protocol violation";
    case ATLS_ERR_VERSION: return "peer does not speak TLS 1.3";
    case ATLS_ERR_HANDSHAKE: return "no common cipher suite, group, signature or protocol";
    case ATLS_ERR_ALERT: return "fatal alert from the peer";
    case ATLS_ERR_CERT_UNTRUSTED: return "certificate not trusted (no path to a trust anchor)";
    case ATLS_ERR_CERT_EXPIRED: return "certificate expired or not yet valid";
    case ATLS_ERR_CERT_SIGNATURE: return "certificate signature does not verify";
    case ATLS_ERR_CERT_NAME: return "certificate does not match the host name or address";
    case ATLS_ERR_CERT_USAGE: return "certificate not allowed for this use (constraints, key usage, extended key usage)";
    case ATLS_ERR_CERT_WEAK: return "certificate uses a weak algorithm (SHA-1, MD5, RSA under 2048 bits)";
    case ATLS_ERR_CERT_CRITICAL: return "certificate has an unknown critical extension";
    default: return "error";
    }
}

/* ------------------------------------------------------------------ text */

size_t atls_put_str(char *buf, size_t cap, size_t at, const char *s) {
    while (*s) {
        if (at + 1 < cap) buf[at] = *s;
        at++, s++;
    }
    if (cap) buf[at < cap ? at : cap - 1] = 0;
    return at;
}

size_t atls_put_uint(char *buf, size_t cap, size_t at, uint64_t v) {
    char t[24];
    int i = 23;
    t[i] = 0;
    do t[--i] = (char)('0' + v % 10), v /= 10;
    while (v);
    return atls_put_str(buf, cap, at, t + i);
}

size_t atls_put_hex(char *buf, size_t cap, size_t at, const uint8_t *p, size_t n) {
    static const char hx[] = "0123456789abcdef";
    char t[3];
    size_t i;
    t[2] = 0;
    for (i = 0; i < n; i++) {
        t[0] = hx[p[i] >> 4], t[1] = hx[p[i] & 15];
        at = atls_put_str(buf, cap, at, t);
    }
    if (!n && cap) buf[at < cap ? at : cap - 1] = 0;
    return at;
}

static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int atls_hex_decode(const char *s, uint8_t *out, size_t outlen) {
    size_t i;
    for (i = 0; i < outlen; i++) {
        int a = hexval((unsigned char)s[2 * i]), b;
        if (a < 0) return ATLS_ERR_DECODE;
        b = hexval((unsigned char)s[2 * i + 1]);
        if (b < 0) return ATLS_ERR_DECODE;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return s[2 * outlen] ? ATLS_ERR_DECODE : ATLS_OK;
}

/* ------------------------------------------------------------------ base64 */

#define B64_EQ(x, y) ((((0U - ((unsigned)(x) ^ (unsigned)(y))) >> 8) & 0xFF) ^ 0xFF)
#define B64_GT(x, y) ((((unsigned)(y) - (unsigned)(x)) >> 8) & 0xFF)
#define B64_GE(x, y) (B64_GT(y, x) ^ 0xFF)

static unsigned b64_val(unsigned c) { /* 0..63, 0xFF when c is no base64 digit; no branch, no table */
    unsigned x = (B64_GE(c, 'A') & B64_GE('Z', c) & (c - 'A')) | (B64_GE(c, 'a') & B64_GE('z', c) & (c - ('a' - 26))) |
                 (B64_GE(c, '0') & B64_GE('9', c) & (c - ('0' - 52))) | (B64_EQ(c, '+') & 62) | (B64_EQ(c, '/') & 63);
    return x | (B64_EQ(x, 0) & (B64_EQ(c, 'A') ^ 0xFF));
}

/* strict: whitespace anywhere, padding only at the end, unused bits zero */
int atls_b64_decode(const char *s, size_t n, uint8_t *out, size_t *outlen) {
    uint32_t acc = 0;
    unsigned bad = 0, k = 0, pad = 0;
    size_t i, o = 0;
    for (i = 0; i < n; i++) {
        unsigned c = (unsigned char)s[i], v;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') {
            pad++;
            k++;
            acc <<= 6;
            continue;
        }
        if (pad) return ATLS_ERR_DECODE;
        v = b64_val(c);
        bad |= B64_EQ(v, 0xFF);
        acc = acc << 6 | (v & 63);
        if (++k == 4) {
            out[o] = (uint8_t)(acc >> 16), out[o + 1] = (uint8_t)(acc >> 8), out[o + 2] = (uint8_t)acc;
            o += 3, k = 0, acc = 0;
        }
    }
    if (bad || pad > 2 || (k != 0 && !pad) || (pad && k != 4)) return ATLS_ERR_DECODE;
    if (pad) {
        uint32_t used = pad == 1 ? 0xFFFF00u : 0xFF0000u;
        if (acc & ~used & 0xFFFFFFu) return ATLS_ERR_DECODE;
        out[o] = (uint8_t)(acc >> 16);
        if (pad == 1) out[o + 1] = (uint8_t)(acc >> 8);
        o += 3 - pad;
    }
    *outlen = o;
    return ATLS_OK;
}
