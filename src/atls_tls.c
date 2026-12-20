/*
 * atls_tls.c - TLS 1.3 (RFC 8446) client and server without I/O. The caller feeds ciphertext
 * in (atls_feed_cipher or atls_cipher_in_buf) and drains it out (atls_drain_cipher or
 * atls_cipher_out_buf); handshake messages, alerts and application data are handled between.
 *
 * Only TLS 1.3: a ServerHello or ClientHello without supported_versions 0x0304 ends with a
 * protocol_version alert. Suites 0x1301, 0x1302, 0x1303; groups X25519MLKEM768 (0x11EC),
 * X25519, secp256r1 with HelloRetryRequest; certificates checked against a trust store, the
 * host name and the time; KeyUpdate both ways; NewSessionTicket kept, never used (no PSK).
 * Records: plaintext at most 16,384 bytes, ciphertext at most 16,640; input is two records,
 * one handshake message at most max_handshake bytes; sequence numbers never wrap.
 */
#include "atls_internal.h"

#define REC_PLAIN 16384u
#define REC_CIPHER (16384u + 256u)
#define IN_CAP (2u * (5u + REC_CIPHER))
#define OUT_SOFT (64u * 1024u)
#define OUT_HARD (4u << 20)

enum { ST_START, C_WAIT_SH, C_WAIT_EE, C_WAIT_CERT_CR, C_WAIT_CERT, C_WAIT_CV, C_WAIT_FIN, S_WAIT_CH, S_WAIT_CERT, S_WAIT_CV, S_WAIT_FIN, ST_DONE };

enum { /* alerts */
       A_CLOSE = 0, A_UNEXPECTED = 10, A_BAD_MAC = 20, A_OVERFLOW = 22, A_HANDSHAKE = 40, A_BAD_CERT = 42, A_UNSUP_CERT = 43,
       A_EXPIRED = 45, A_CERT_UNKNOWN = 46, A_ILLEGAL = 47, A_UNKNOWN_CA = 48, A_DECODE = 50, A_DECRYPT = 51, A_VERSION = 70,
       A_INTERNAL = 80, A_USER_CANCELED = 90, A_MISSING_EXT = 109, A_UNSUP_EXT = 110, A_CERT_REQUIRED = 116, A_NO_ALPN = 120 };

static const uint8_t HRR_RANDOM[32] = {0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
                                       0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c};
static const uint16_t DEF_SUITES[3] = {ATLS_TLS_AES_128_GCM_SHA256, ATLS_TLS_AES_256_GCM_SHA384, ATLS_TLS_CHACHA20_POLY1305_SHA256};
static const uint16_t DEF_GROUPS[3] = {ATLS_GROUP_X25519MLKEM768, ATLS_GROUP_X25519, ATLS_GROUP_SECP256R1};
/* CertificateVerify schemes this library checks, then certificate-only ones (RFC 8446 4.2.3) */
static const uint16_t SIGALGS[9] = {0x0807, 0x0403, 0x0503, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601};
#define N_CV_SIGALGS 6

typedef struct dir {
    atls_aead aead;
    uint8_t iv[12], secret[48];
    uint64_t seq;
    int on;
    unsigned epoch;
} dir;

struct atls_conn {
    atls_config cfg;
    int server, state, err, hrr, ccs_sent, min_rsa, replay, sent_sni, ccs_rcvd, empty_app, ku_streak, uc_rcvd, cr_mask, peer_verified, cr_seen, closed_read, closed_write, hash, alert_sent, alert_rcvd;
    char why[160], host[256], sni[256], alpn[256];
    uint16_t suite, group, peer_scheme, share_groups[2], hrr_group;
    size_t n_share, hl, keylen;
    int aead_alg;
    atls_hash_ctx th256, th384;
    uint8_t master[48], c_hs[48], s_hs[48], c_ap[48];
    dir rd, wr;
    uint8_t x_priv[32], p_priv[32], *kem; /* client key shares: X25519, P-256, X25519MLKEM768 (2432 bytes) */
    uint8_t random[32], sid[32], *cookie;
    size_t sid_len, cookie_len;
    uint8_t *in;
    size_t in_len, rec_len, app_off, app_end;
    atls_buf hs, out;
    atls_cert *peer[ATLS_MAX_CHAIN];
    size_t npeer;
    uint8_t *ticket;
    size_t ticket_len;
    uint32_t ku_sent, ku_rcvd, tickets, tseed;
    unsigned test;
    uint64_t app_in, app_out, rec_in, rec_out;
};

/* ------------------------------------------------------------------ helpers */

typedef struct rdr {
    const uint8_t *p;
    size_t n;
    int bad;
} rdr;

static rdr rdr_of(const uint8_t *p, size_t n) {
    rdr r;
    r.p = p, r.n = n, r.bad = 0;
    return r;
}

static const uint8_t *take(rdr *r, size_t n) {
    const uint8_t *p = r->p;
    if (r->bad || r->n < n) {
        r->bad = 1;
        return 0;
    }
    r->p += n, r->n -= n;
    return p;
}

static unsigned u8r(rdr *r) {
    const uint8_t *p = take(r, 1);
    return p ? p[0] : 0;
}
static unsigned u16r(rdr *r) {
    const uint8_t *p = take(r, 2);
    return p ? (unsigned)p[0] << 8 | p[1] : 0;
}
static size_t u24r(rdr *r) {
    const uint8_t *p = take(r, 3);
    return p ? (size_t)p[0] << 16 | (size_t)p[1] << 8 | p[2] : 0;
}
static rdr vec(rdr *r, int lenbytes) {
    size_t n = lenbytes == 1 ? u8r(r) : lenbytes == 2 ? u16r(r) : u24r(r);
    const uint8_t *p = take(r, n);
    rdr s = rdr_of(p, p ? n : 0);
    s.bad = r->bad;
    return s;
}

static size_t len_begin(atls_buf *b, int bytes) {
    static const uint8_t z[3] = {0, 0, 0};
    atls_buf_put(b, z, (size_t)bytes);
    return b->n;
}

static void len_end(atls_buf *b, size_t pos, int bytes) {
    size_t n = b->n - pos;
    int i;
    if (b->oom) return;
    for (i = 1; i <= bytes; i++) b->p[pos - (size_t)i] = (uint8_t)(n >> (8 * (i - 1)));
}

static int rec_out(atls_conn *c, unsigned type, const uint8_t *data, size_t n);

/* RFC 8446 7.1: the handshake secrets and the key shares are done with once the handshake is */
static void wipe_hs_secrets(atls_conn *c) {
    atls_wipe(c->master, sizeof c->master), atls_wipe(c->c_hs, sizeof c->c_hs), atls_wipe(c->s_hs, sizeof c->s_hs);
    atls_wipe(c->c_ap, sizeof c->c_ap), atls_wipe(c->x_priv, sizeof c->x_priv), atls_wipe(c->p_priv, sizeof c->p_priv);
    if (c->kem) atls_free_wipe(c->kem, ATLS_X25519MLKEM768_SECRET), c->kem = 0;
}

/* RFC 8446 6: a fatal error ends the connection; the alert is queued (encrypted when the keys
   are on), then every secret goes, record keys included */
static int fail(atls_conn *c, int err, int alert, const char *why) {
    if (c->err) return c->err;
    c->err = err;
    atls_put_str(c->why, sizeof c->why, 0, why);
    if (alert >= 0 && !c->closed_write) {
        uint8_t a[2];
        a[0] = 2, a[1] = (uint8_t)alert;
        c->closed_write = 1;
        c->alert_sent = alert;
        rec_out(c, 21, a, 2);
    }
    wipe_hs_secrets(c);
    atls_wipe(&c->rd, sizeof c->rd), atls_wipe(&c->wr, sizeof c->wr);
    return err;
}

typedef struct seen {
    uint16_t t[128];
    size_t n;
} seen;

static int dup_ext(seen *s, unsigned type) { /* extensions are unique within a message; more than 128 fail too */
    size_t i;
    for (i = 0; i < s->n; i++)
        if (s->t[i] == type) return 1;
    if (s->n == sizeof s->t / sizeof *s->t) return 1;
    s->t[s->n++] = (uint16_t)type;
    return 0;
}

static int cert_alert(int err) {
    switch (err) {
    case ATLS_ERR_CERT_EXPIRED: return A_EXPIRED;
    case ATLS_ERR_CERT_UNTRUSTED: return A_UNKNOWN_CA;
    case ATLS_ERR_CERT_WEAK: return A_UNSUP_CERT;
    case ATLS_ERR_NOMEM: return A_INTERNAL;
    default: return A_BAD_CERT;
    }
}

/* ------------------------------------------------------------------ transcript and keys */

static void th_add(atls_conn *c, const uint8_t *m, size_t n) {
    atls_hash_update(&c->th256, m, n);
    atls_hash_update(&c->th384, m, n);
}

static void th_get(const atls_conn *c, uint8_t *out) {
    atls_hash_ctx t;
    atls_hash_copy(&t, c->hash == ATLS_SHA384 ? &c->th384 : &c->th256);
    atls_hash_final(&t, out);
}

static void th_restart(atls_conn *c) { /* HelloRetryRequest: ClientHello1 becomes message_hash */
    int k;
    for (k = 0; k < 2; k++) {
        atls_hash_ctx *h = k ? &c->th384 : &c->th256, t;
        uint8_t d[48], mh[4];
        size_t l = k ? 48 : 32;
        atls_hash_copy(&t, h);
        atls_hash_final(&t, d);
        atls_hash_init(h, k ? ATLS_SHA384 : ATLS_SHA256);
        mh[0] = 254, mh[1] = 0, mh[2] = 0, mh[3] = (uint8_t)l;
        atls_hash_update(h, mh, 4);
        atls_hash_update(h, d, l);
    }
}

static int suite_params(atls_conn *c, unsigned suite) {
    c->suite = (uint16_t)suite;
    switch (suite) {
    case ATLS_TLS_AES_128_GCM_SHA256: c->hash = ATLS_SHA256, c->aead_alg = ATLS_AES128_GCM, c->keylen = 16; break;
    case ATLS_TLS_AES_256_GCM_SHA384: c->hash = ATLS_SHA384, c->aead_alg = ATLS_AES256_GCM, c->keylen = 32; break;
    case ATLS_TLS_CHACHA20_POLY1305_SHA256: c->hash = ATLS_SHA256, c->aead_alg = ATLS_CHACHA20_POLY1305, c->keylen = 32; break;
    default: return 0;
    }
    c->hl = atls_hash_len(c->hash);
    return 1;
}

static void set_keys(atls_conn *c, dir *d, const uint8_t *secret) {
    uint8_t key[32];
    if (d->secret != secret) atls_cpy(d->secret, secret, c->hl);
    atls_hkdf_expand_label(c->hash, secret, "key", "", 0, key, c->keylen);
    atls_hkdf_expand_label(c->hash, secret, "iv", "", 0, d->iv, 12);
    atls_aead_init(&d->aead, c->aead_alg, key, c->keylen);
    d->seq = 0, d->on = 1, d->epoch++;
    atls_wipe(key, sizeof key);
}

static void derive(atls_conn *c, const uint8_t *secret, const char *label, uint8_t *out) {
    uint8_t h[48];
    th_get(c, h);
    atls_hkdf_expand_label(c->hash, secret, label, h, c->hl, out, c->hl);
}

/* the handshake secrets from the (EC)DHE / KEM shared secret, with the transcript up to ServerHello */
static void hs_keys(atls_conn *c, const uint8_t *ss, size_t sl) {
    uint8_t zero[48], early[48], d[48], e[48], hs[48];
    atls_zero(zero, sizeof zero);
    atls_hkdf_extract(c->hash, zero, c->hl, zero, c->hl, early);
    atls_hash(c->hash, "", 0, e);
    atls_hkdf_expand_label(c->hash, early, "derived", e, c->hl, d, c->hl);
    atls_hkdf_extract(c->hash, d, c->hl, ss, sl, hs);
    derive(c, hs, "c hs traffic", c->c_hs);
    derive(c, hs, "s hs traffic", c->s_hs);
    atls_hkdf_expand_label(c->hash, hs, "derived", e, c->hl, d, c->hl);
    atls_hkdf_extract(c->hash, d, c->hl, zero, c->hl, c->master);
    set_keys(c, c->server ? &c->rd : &c->wr, c->c_hs);
    set_keys(c, c->server ? &c->wr : &c->rd, c->s_hs);
    atls_wipe(early, sizeof early), atls_wipe(d, sizeof d), atls_wipe(hs, sizeof hs);
}

static void finished_mac(atls_conn *c, const uint8_t *base, uint8_t *out) {
    uint8_t fk[48], h[48];
    atls_hkdf_expand_label(c->hash, base, "finished", "", 0, fk, c->hl);
    th_get(c, h);
    atls_hmac(c->hash, fk, c->hl, h, c->hl, out);
    atls_wipe(fk, sizeof fk);
}

/* ------------------------------------------------------------------ records out */

static int rec_out(atls_conn *c, unsigned type, const uint8_t *data, size_t n) { /* never calls fail() */
    size_t maxf = c->cfg.max_fragment && c->cfg.max_fragment < REC_PLAIN ? c->cfg.max_fragment : REC_PLAIN;
    do {
        size_t k = n < maxf ? n : maxf, at, pad = c->wr.on && (c->test & 128) ? c->tseed : 0; /* tests: tseed bytes of padding */
        uint8_t *h;
        if (c->out.n + k + 5 + 17 + pad > OUT_HARD) return ATLS_ERR_LIMIT;
        c->out.oom = 0;
        if (atls_buf_reserve(&c->out, k + 5 + 17 + pad)) return ATLS_ERR_NOMEM;
        at = c->out.n;
        h = c->out.p + at;
        h[1] = 3, h[2] = type == 22 && c->state == C_WAIT_SH && !c->hrr && !c->wr.on ? 1 : 3;
        if (!c->wr.on || type == 20) {
            h[0] = (uint8_t)type, h[3] = (uint8_t)(k >> 8), h[4] = (uint8_t)k;
            atls_cpy(h + 5, data, k);
            c->out.n += 5 + k;
        } else {
            uint8_t nonce[12];
            size_t len = k + 1 + pad + 16;
            int i;
            if (c->wr.seq == UINT64_MAX) return ATLS_ERR_LIMIT;
            h[0] = 23, h[3] = (uint8_t)(len >> 8), h[4] = (uint8_t)len;
            atls_cpy(h + 5, data, k);
            h[5 + k] = (uint8_t)type;
            atls_zero(h + 6 + k, pad);
            atls_cpy(nonce, c->wr.iv, 12);
            for (i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(c->wr.seq >> (56 - 8 * i));
            if (atls_aead_seal(&c->wr.aead, nonce, h, 5, h + 5, k + 1 + pad, h + 5, h + 6 + k + pad)) return ATLS_ERR_LIMIT;
            c->wr.seq++;
            c->out.n += 5 + len;
        }
        c->rec_out++;
        data += k, n -= k;
    } while (n);
    return ATLS_OK;
}

static int send_record(atls_conn *c, unsigned type, const uint8_t *data, size_t n) {
    int rc;
    if (c->err) return c->err;
    rc = rec_out(c, type, data, n);
    if (rc == ATLS_ERR_NOMEM) return fail(c, rc, -1, "out of memory");
    if (rc) return fail(c, rc, -1, "output limit or sequence number exhausted (drain the ciphertext)");
    return ATLS_OK;
}

static uint32_t xrand(atls_conn *c) {
    c->tseed ^= c->tseed << 13, c->tseed ^= c->tseed >> 17, c->tseed ^= c->tseed << 5;
    return c->tseed;
}

static int send_hs(atls_conn *c, atls_buf *m) { /* m: a whole handshake message (type, length, body) */
    int rc;
    if (m->oom) {
        atls_buf_free(m);
        return fail(c, ATLS_ERR_NOMEM, A_INTERNAL, "out of memory");
    }
    if ((c->test & 8) && m->n > 4 && xrand(c) % 3 == 0) { /* tests: mutate what the peer parses */
        uint32_t k = 1 + xrand(c) % 3, op = xrand(c) % 4;
        while (k--) {
            size_t at = xrand(c) % m->n;
            if (op == 0) m->p[at] ^= (uint8_t)(1u << (xrand(c) & 7));
            else if (op == 1) m->p[at] = (uint8_t)xrand(c);
            else if (op == 2 && at >= 4) m->n = at; /* truncated: the length field now lies */
            else m->p[at] = (uint8_t)(m->p[at] + 1);
        }
    }
    th_add(c, m->p, m->n);
    rc = send_record(c, 22, m->p, m->n);
    atls_buf_free(m);
    return rc;
}

static size_t hs_begin(atls_buf *m, unsigned type) {
    atls_zero(m, sizeof *m);
    atls_buf_u8(m, type);
    return len_begin(m, 3);
}

static void send_ccs(atls_conn *c) { /* middlebox compatibility mode: a legacy session id was sent or echoed */
    static const uint8_t one = 1;
    if (c->ccs_sent || !c->sid_len) return;
    c->ccs_sent = 1;
    send_record(c, 20, &one, 1);
}

/* ------------------------------------------------------------------ key exchange */

static int has_u16(const uint16_t *list, size_t n, unsigned v) {
    size_t i;
    for (i = 0; i < n; i++)
        if (list[i] == v) return 1;
    return 0;
}

static int make_share(atls_conn *c, unsigned group, atls_buf *b, int reuse) { /* reuse: the same keys again (a cookie-only retry) */
    uint8_t pub[1216];
    size_t n;
    int rc = ATLS_OK;
    if (group == ATLS_GROUP_X25519) {
        if (reuse) atls_x25519_base(pub, c->x_priv);
        else rc = atls_x25519_keygen(c->x_priv, pub);
        n = 32;
    } else if (group == ATLS_GROUP_SECP256R1) {
        rc = reuse ? atls_p256_public(pub, c->p_priv) : atls_p256_keygen(c->p_priv, pub);
        n = 65;
    } else {
        if (!c->kem && !(c->kem = (uint8_t *)atls_alloc(ATLS_X25519MLKEM768_SECRET))) return ATLS_ERR_NOMEM;
        if (reuse && c->kem) {
            atls_cpy(pub, c->kem + 1152, 1184);
            atls_x25519_base(pub + 1184, c->kem + 2400);
        } else {
            rc = atls_x25519mlkem768_keygen(pub, c->kem);
        }
        n = 1216;
    }
    if (rc) return rc;
    atls_buf_u16(b, group);
    atls_buf_u16(b, (unsigned)n);
    atls_buf_put(b, pub, n);
    return ATLS_OK;
}

/* client: the shared secret from the server's share */
static int client_shared(atls_conn *c, unsigned group, const uint8_t *ke, size_t n, uint8_t *ss, size_t *sl) {
    int rc;
    if (group == ATLS_GROUP_X25519) {
        if (n != 32) return ATLS_ERR_DECODE;
        *sl = 32;
        return atls_x25519(ss, c->x_priv, ke);
    }
    if (group == ATLS_GROUP_SECP256R1) {
        if (n != 65) return ATLS_ERR_DECODE;
        *sl = 32;
        return atls_p256_ecdh(ss, c->p_priv, ke) ? ATLS_ERR_DECODE : ATLS_OK;
    }
    if (n != ATLS_X25519MLKEM768_SERVER) return ATLS_ERR_DECODE; /* the server's fault: illegal_parameter */
    *sl = 64;
    if (!c->kem) return ATLS_ERR;
    if (c->test & 1024) c->kem[2336] ^= 1; /* tests: our decapsulation key fails its hash check */
    rc = atls_x25519mlkem768_decaps(ss, ke, c->kem);
    return rc == ATLS_ERR_DECODE ? ATLS_ERR : rc; /* the length is right: DECODE is our key's check (internal_error) */
}

/* server: our share and the shared secret from the client's share */
static int server_shared(unsigned group, const uint8_t *ke, size_t n, uint8_t *share, size_t *shl, uint8_t *ss, size_t *sl) {
    uint8_t priv[32];
    int rc;
    if (group == ATLS_GROUP_X25519) {
        if (n != 32) return ATLS_ERR_DECODE;
        if ((rc = atls_x25519_keygen(priv, share)) == 0) rc = atls_x25519(ss, priv, ke);
        *shl = 32, *sl = 32;
    } else if (group == ATLS_GROUP_SECP256R1) {
        if (n != 65) return ATLS_ERR_DECODE;
        if ((rc = atls_p256_keygen(priv, share)) == 0) rc = atls_p256_ecdh(ss, priv, ke) ? ATLS_ERR_DECODE : ATLS_OK;
        *shl = 65, *sl = 32;
    } else {
        if (n != ATLS_X25519MLKEM768_CLIENT) return ATLS_ERR_DECODE;
        rc = atls_x25519mlkem768_encaps(share, ss, ke);
        *shl = ATLS_X25519MLKEM768_SERVER, *sl = 64;
    }
    atls_wipe(priv, sizeof priv);
    return rc;
}

/* ------------------------------------------------------------------ certificates */

static int64_t now_of(const atls_conn *c) { return c->cfg.now ? c->cfg.now : atls_os_time(); }

static void put_sigalgs(atls_buf *b, size_t n) {
    size_t i, l = len_begin(b, 2);
    for (i = 0; i < n; i++) atls_buf_u16(b, SIGALGS[i]);
    len_end(b, l, 2);
}

static int send_certificate(atls_conn *c, const atls_identity *id, const uint8_t *ctx, size_t cl) {
    atls_buf m;
    size_t h = hs_begin(&m, 11), l, i;
    atls_buf_u8(&m, (unsigned)cl);
    atls_buf_put(&m, ctx, cl);
    l = len_begin(&m, 3);
    for (i = 0; id && i < id->n; i++) {
        atls_buf_u24(&m, (uint32_t)id->chain[i]->len);
        atls_buf_put(&m, id->chain[i]->der, id->chain[i]->len);
        atls_buf_u16(&m, 0);
    }
    len_end(&m, l, 3);
    len_end(&m, h, 3);
    return send_hs(c, &m);
}

static unsigned own_scheme(const atls_identity *id) { return id->key_type == ATLS_KEY_ED25519 ? 0x0807u : 0x0403u; }

static void cv_content(atls_conn *c, int server, uint8_t *buf, size_t *n) {
    static const char *ctx[2] = {"TLS 1.3, client CertificateVerify", "TLS 1.3, server CertificateVerify"};
    {
        size_t i;
        for (i = 0; i < 64; i++) buf[i] = 0x20;
    }
    atls_cpy(buf + 64, ctx[server], 33);
    buf[97] = 0;
    th_get(c, buf + 98);
    *n = 98 + c->hl;
}

static int send_cert_verify(atls_conn *c, const atls_identity *id) {
    uint8_t content[160], sig[80];
    size_t n, sl, h;
    unsigned scheme = own_scheme(id);
    atls_buf m;
    cv_content(c, c->server, content, &n);
    if (id->key_type == ATLS_KEY_ED25519) {
        atls_ed25519_sign(sig, content, n, id->priv, id->pub);
        sl = 64;
    } else {
        uint8_t hash[32], rs[64];
        atls_sha256(content, n, hash);
        if (atls_ecdsa_sign(ATLS_P256, rs, hash, 32, id->priv)) return fail(c, ATLS_ERR, A_INTERNAL, "signing failed");
        sl = atls_ecdsa_sig_to_der(rs, 32, sig);
    }
    if (c->test & 2) sig[sl / 2] ^= 1;
    h = hs_begin(&m, 15);
    atls_buf_u16(&m, scheme);
    atls_buf_u16(&m, (unsigned)sl);
    atls_buf_put(&m, sig, sl);
    len_end(&m, h, 3);
    return send_hs(c, &m);
}

static int send_finished(atls_conn *c, const uint8_t *base) {
    uint8_t mac[48];
    atls_buf m;
    size_t h = hs_begin(&m, 20);
    finished_mac(c, base, mac);
    if (c->test & 1) mac[0] ^= 1;
    atls_buf_put(&m, mac, c->hl);
    len_end(&m, h, 3);
    return send_hs(c, &m);
}

static void free_peer(atls_conn *c) {
    size_t i;
    for (i = 0; i < c->npeer; i++) atls_x509_free(c->peer[i]);
    c->npeer = 0;
}

static int recv_certificate(atls_conn *c, rdr r) {
    rdr ctx = vec(&r, 1), list = vec(&r, 3);
    int rc;
    if (r.bad || r.n || ctx.bad || list.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed Certificate");
    if (ctx.n) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "Certificate with a request context");
    free_peer(c);
    while (list.n) {
        rdr der = vec(&list, 3), ext = vec(&list, 2);
        if (list.bad || der.bad || ext.bad || !der.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed certificate entry");
        if (ext.n) return fail(c, ATLS_ERR_PROTOCOL, A_UNSUP_EXT, "certificate entry extension that was not requested");
        if (c->npeer == ATLS_MAX_CHAIN) return fail(c, ATLS_ERR_LIMIT, A_BAD_CERT, "certificate chain longer than 10");
        if ((rc = atls_x509_parse(&c->peer[c->npeer], der.p, der.n)) != 0)
            return fail(c, rc, rc == ATLS_ERR_NOMEM ? A_INTERNAL : rc == ATLS_ERR_UNSUPPORTED ? A_UNSUP_CERT : A_BAD_CERT,
                        "peer certificate cannot be parsed");
        c->npeer++;
    }
    return ATLS_OK;
}

static int check_peer_chain(atls_conn *c) {
    int64_t now = now_of(c);
    int rc;
    if (c->cfg.verify == ATLS_VERIFY_NONE && !c->server) return ATLS_OK;
    if (!c->cfg.trust) return fail(c, ATLS_ERR_CERT_UNTRUSTED, A_UNKNOWN_CA, "no trust store configured");
    if (now < 0) return fail(c, ATLS_ERR_CERT_EXPIRED, A_CERT_UNKNOWN, "no clock: set atls_config.now");
    rc = atls_x509_verify_chain(c->cfg.trust, c->peer, c->npeer, c->server || !c->host[0] ? 0 : c->host, now,
                                c->server ? ATLS_PURPOSE_CLIENT : ATLS_PURPOSE_SERVER, 0);
    if (rc) return fail(c, rc, cert_alert(rc), atls_strerror(rc));
    c->peer_verified = 1;
    return ATLS_OK;
}

static int recv_cert_verify(atls_conn *c, rdr r, const uint16_t *allowed, size_t na) {
    unsigned scheme = u16r(&r);
    rdr sig = vec(&r, 2);
    uint8_t content[160];
    size_t n;
    if (r.bad || r.n || sig.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed CertificateVerify");
    if (!has_u16(allowed, na, scheme) || !c->npeer) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "CertificateVerify with a scheme not offered");
    cv_content(c, !c->server, content, &n);
    if (atls_x509_verify_scheme(c->peer[0], scheme, content, n, sig.p, sig.n, c->min_rsa))
        return fail(c, ATLS_ERR_VERIFY, A_DECRYPT, "CertificateVerify signature does not verify");
    c->peer_scheme = (uint16_t)scheme;
    return ATLS_OK;
}

static int recv_finished(atls_conn *c, rdr r, const uint8_t *base) {
    uint8_t mac[48];
    finished_mac(c, base, mac);
    if (r.n != c->hl || !atls_ct_eq(mac, r.p, c->hl)) return fail(c, ATLS_ERR_VERIFY, A_DECRYPT, "Finished does not verify");
    return ATLS_OK;
}

/* ------------------------------------------------------------------ client */

static int send_client_hello(atls_conn *c) {
    atls_buf m;
    size_t h = hs_begin(&m, 1), l, e, x, i;
    int rc;
    const uint16_t *suites = c->cfg.ciphers ? c->cfg.ciphers : DEF_SUITES, *groups = c->cfg.groups ? c->cfg.groups : DEF_GROUPS;
    size_t ns = c->cfg.ciphers ? c->cfg.n_ciphers : 3, ng = c->cfg.groups ? c->cfg.n_groups : 3;
    uint8_t ip[16];
    size_t iplen;
    atls_buf_u16(&m, 0x0303);
    atls_buf_put(&m, c->random, 32);
    atls_buf_u8(&m, (unsigned)c->sid_len);
    atls_buf_put(&m, c->sid, c->sid_len);
    l = len_begin(&m, 2);
    for (i = 0; i < ns; i++) atls_buf_u16(&m, suites[i]);
    len_end(&m, l, 2);
    atls_buf_u16(&m, 0x0100);
    e = len_begin(&m, 2);
    if (c->host[0] && !atls_x509_parse_ip(c->host, ip, &iplen)) { /* server_name: DNS names only */
        size_t hn = atls_strlen(c->host);
        if (c->host[hn - 1] == '.') hn--;
        if (!hn) { /* "." (refused at creation): never a 0-byte host_name */
            atls_buf_free(&m);
            return fail(c, ATLS_ERR_ARG, -1, "empty server name");
        }
        atls_buf_u16(&m, 0);
        x = len_begin(&m, 2);
        l = len_begin(&m, 2);
        atls_buf_u8(&m, 0);
        atls_buf_u16(&m, (unsigned)hn);
        atls_buf_put(&m, c->host, hn);
        len_end(&m, l, 2);
        len_end(&m, x, 2);
        c->sent_sni = 1;
    }
    atls_buf_u16(&m, 10); /* supported_groups */
    x = len_begin(&m, 2);
    l = len_begin(&m, 2);
    for (i = 0; i < ng; i++) atls_buf_u16(&m, groups[i]);
    len_end(&m, l, 2);
    len_end(&m, x, 2);
    atls_buf_u16(&m, 13); /* signature_algorithms */
    x = len_begin(&m, 2);
    put_sigalgs(&m, 9);
    len_end(&m, x, 2);
    if (!(c->test & 4)) atls_buf_put(&m, "\x00\x2b\x00\x03\x02\x03\x04", 7); /* supported_versions: TLS 1.3 only */
    atls_buf_put(&m, "\x00\x2d\x00\x02\x01\x01", 6);     /* psk_key_exchange_modes: psk_dhe_ke */
    atls_buf_u16(&m, 51);                                /* key_share */
    x = len_begin(&m, 2);
    l = len_begin(&m, 2);
    for (i = 0; i < c->n_share; i++)
        if ((rc = make_share(c, c->share_groups[i], &m, c->hrr && !c->hrr_group)) != 0) {
            atls_buf_free(&m);
            return fail(c, rc, -1, rc == ATLS_ERR_RNG ? "no entropy for the key share" : "key share failed");
        }
    len_end(&m, l, 2);
    len_end(&m, x, 2);
    if (c->cfg.n_alpn) {
        atls_buf_u16(&m, 16);
        x = len_begin(&m, 2);
        l = len_begin(&m, 2);
        for (i = 0; i < c->cfg.n_alpn; i++) {
            size_t an = atls_strlen(c->cfg.alpn[i]);
            atls_buf_u8(&m, (unsigned)an);
            atls_buf_put(&m, c->cfg.alpn[i], an);
        }
        len_end(&m, l, 2);
        len_end(&m, x, 2);
    }
    if (c->cookie_len) {
        atls_buf_u16(&m, 44);
        atls_buf_u16(&m, (unsigned)c->cookie_len + 2);
        atls_buf_u16(&m, (unsigned)c->cookie_len);
        atls_buf_put(&m, c->cookie, c->cookie_len);
    }
    if (!m.oom && m.n - e > 0xffff) { /* a huge HelloRetryRequest cookie */
        atls_buf_free(&m);
        return fail(c, ATLS_ERR_LIMIT, A_INTERNAL, "ClientHello extensions over 65535 bytes (HelloRetryRequest cookie)");
    }
    len_end(&m, e, 2);
    len_end(&m, h, 3);
    return send_hs(c, &m);
}

static int recv_server_hello(atls_conn *c, rdr r, const uint8_t *raw, size_t rawlen) {
    unsigned ver = u16r(&r), suite, comp, versions = 0, group = 0, sel = 0;
    const uint8_t *random = take(&r, 32);
    rdr sid = vec(&r, 1), exts, ke, cookie;
    int is_hrr, have_ke = 0, have_cookie = 0, rc;
    seen sn;
    sn.n = 0;
    suite = u16r(&r), comp = u8r(&r);
    exts = vec(&r, 2);
    if (r.bad || r.n || exts.bad || sid.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ServerHello");
    is_hrr = !atls_cmp(random, HRR_RANDOM, 32);
    ke.n = 0, ke.p = 0, ke.bad = 0, cookie = ke;
    while (exts.n) {
        unsigned t = u16r(&exts);
        rdr d = vec(&exts, 2);
        if (exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ServerHello extensions");
        if (dup_ext(&sn, t)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "duplicate extension");
        if (t == 43) {
            versions = u16r(&d);
            if (d.bad || d.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed supported_versions");
        } else if (t == 51) {
            if (is_hrr) {
                sel = u16r(&d);
                if (d.bad || d.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed key_share");
            } else {
                group = u16r(&d);
                ke = vec(&d, 2);
                if (d.bad || d.n || ke.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed key_share");
            }
            have_ke = 1;
        } else if (t == 44 && is_hrr) {
            cookie = vec(&d, 2);
            if (d.bad || d.n || cookie.bad || !cookie.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed cookie");
            have_cookie = 1;
        } else {
            return fail(c, ATLS_ERR_PROTOCOL, A_UNSUP_EXT, "ServerHello extension that was not offered");
        }
    }
    if (!versions) return fail(c, ATLS_ERR_VERSION, A_VERSION, "server does not speak TLS 1.3 (downgrade refused)");
    if (versions != 0x0304 || ver != 0x0303) return fail(c, ATLS_ERR_VERSION, A_ILLEGAL, "server selected a version other than TLS 1.3");
    if (sid.n != c->sid_len || atls_cmp(sid.p, c->sid, sid.n)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "session id not echoed");
    if (comp) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "compression selected");
    {
        const uint16_t *suites = c->cfg.ciphers ? c->cfg.ciphers : DEF_SUITES;
        size_t ns = c->cfg.ciphers ? c->cfg.n_ciphers : 3;
        if (!has_u16(suites, ns, suite) || (c->hrr && suite != c->suite)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "cipher suite not offered");
    }
    suite_params(c, suite);
    if (is_hrr) {
        const uint16_t *groups = c->cfg.groups ? c->cfg.groups : DEF_GROUPS;
        size_t ng = c->cfg.groups ? c->cfg.n_groups : 3;
        if (c->hrr) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "second HelloRetryRequest");
        if (!have_ke && !have_cookie) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "HelloRetryRequest changes nothing");
        if (have_ke && (!has_u16(groups, ng, sel) || has_u16(c->share_groups, c->n_share, sel)))
            return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "HelloRetryRequest group not offered or already shared");
        c->hrr = 1;
        th_restart(c);
        th_add(c, raw, rawlen);
        if (have_ke) c->share_groups[0] = (uint16_t)sel, c->n_share = 1, c->hrr_group = (uint16_t)sel;
        if (have_cookie) {
            if (!(c->cookie = (uint8_t *)atls_alloc(cookie.n))) return fail(c, ATLS_ERR_NOMEM, A_INTERNAL, "out of memory");
            atls_cpy(c->cookie, cookie.p, cookie.n);
            c->cookie_len = cookie.n;
        }
        send_ccs(c);
        return send_client_hello(c);
    }
    if (!have_ke || !has_u16(c->share_groups, c->n_share, group)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "key share for a group not offered");
    {
        uint8_t ss[64];
        size_t sl = 0;
        if ((rc = client_shared(c, group, ke.p, ke.n, ss, &sl)) == 0) {
            c->group = (uint16_t)group;
            th_add(c, raw, rawlen);
            hs_keys(c, ss, sl);
        }
        atls_wipe(ss, sizeof ss);
        /* RFC 10024 4.2: a bad share from the server is illegal_parameter, a failure of our own key internal_error */
        if (rc == ATLS_ERR) return fail(c, ATLS_ERR, A_INTERNAL, "our X25519MLKEM768 key failed its check");
        if (rc) return fail(c, rc == ATLS_ERR_VERIFY ? ATLS_ERR_PROTOCOL : rc, A_ILLEGAL, "bad server key share");
    }
    atls_wipe(c->x_priv, 32), atls_wipe(c->p_priv, 32);
    if (c->kem) atls_free_wipe(c->kem, ATLS_X25519MLKEM768_SECRET), c->kem = 0;
    c->state = C_WAIT_EE;
    return ATLS_OK;
}

static int recv_encrypted_extensions(atls_conn *c, rdr r) {
    rdr exts = vec(&r, 2);
    seen sn;
    sn.n = 0;
    if (r.bad || r.n || exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed EncryptedExtensions");
    while (exts.n) {
        unsigned t = u16r(&exts);
        rdr d = vec(&exts, 2);
        if (exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed EncryptedExtensions");
        if (dup_ext(&sn, t)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "duplicate extension");
        if (t == 16) {
            rdr list = vec(&d, 2), p = vec(&list, 1);
            size_t i;
            int ok = 0;
            if (d.bad || d.n || list.bad || list.n || p.bad || !p.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ALPN");
            for (i = 0; i < c->cfg.n_alpn; i++)
                if (atls_strlen(c->cfg.alpn[i]) == p.n && !atls_cmp(c->cfg.alpn[i], p.p, p.n)) ok = 1;
            if (!ok) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "server selected a protocol not offered");
            atls_cpy(c->alpn, p.p, p.n);
            c->alpn[p.n] = 0;
        } else if (t == 0 || t == 10 || (t == 28 && c->replay)) { /* record_size_limit: only in RFC 8448 replays */
            if (t == 10) {
                rdr g = vec(&d, 2);
                if (g.bad || d.n || !g.n || (g.n & 1)) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed supported_groups");
            }
            if (t == 0 && d.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "non-empty server_name acknowledgement");
            if (t == 0 && !c->sent_sni) return fail(c, ATLS_ERR_PROTOCOL, A_UNSUP_EXT, "server_name acknowledged but never sent");
        } else {
            return fail(c, ATLS_ERR_PROTOCOL, A_UNSUP_EXT, "EncryptedExtensions extension that was not offered");
        }
    }
    c->state = C_WAIT_CERT_CR;
    return ATLS_OK;
}

static int recv_cert_request(atls_conn *c, rdr r) {
    rdr ctx = vec(&r, 1), exts = vec(&r, 2);
    int have_algs = 0;
    seen sn;
    sn.n = 0;
    if (r.bad || r.n || ctx.bad || exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed CertificateRequest");
    if (ctx.n) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "CertificateRequest context in the handshake");
    while (exts.n) {
        unsigned t = u16r(&exts);
        rdr d = vec(&exts, 2);
        if (exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed CertificateRequest");
        if (dup_ext(&sn, t)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "duplicate extension");
        if (t == 13) {
            rdr l = vec(&d, 2);
            if (l.bad || d.n || !l.n || (l.n & 1)) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed signature_algorithms");
            c->cr_mask = 0;
            while (l.n) { /* every entry: only the schemes this library signs with are kept */
                unsigned a = u16r(&l);
                c->cr_mask |= a == 0x0807 ? 1 : a == 0x0403 ? 2 : 0;
            }
            have_algs = 1;
        }
    }
    if (!have_algs) return fail(c, ATLS_ERR_PROTOCOL, A_MISSING_EXT, "CertificateRequest without signature_algorithms");
    c->cr_seen = 1;
    c->state = C_WAIT_CERT;
    return ATLS_OK;
}

static int client_second_flight(atls_conn *c) {
    uint8_t s_ap[48];
    int rc;
    derive(c, c->master, "c ap traffic", c->c_ap);
    derive(c, c->master, "s ap traffic", s_ap);
    set_keys(c, &c->rd, s_ap);
    atls_wipe(s_ap, sizeof s_ap);
    send_ccs(c);
    if (c->cr_seen) {
        const atls_identity *id = c->cfg.identity;
        int ok = id && (c->cr_mask & (own_scheme(id) == 0x0807u ? 1 : 2));
        if ((rc = send_certificate(c, ok ? id : 0, 0, 0)) != 0) return rc;
        if (ok && (rc = send_cert_verify(c, id)) != 0) return rc;
    }
    if ((rc = send_finished(c, c->c_hs)) != 0) return rc;
    set_keys(c, &c->wr, c->c_ap);
    c->state = ST_DONE;
    wipe_hs_secrets(c);
    return ATLS_OK;
}

/* ------------------------------------------------------------------ server */

static int server_hello_msg(atls_conn *c, int hrr, unsigned group, const uint8_t *share, size_t shl) {
    atls_buf m;
    size_t h = hs_begin(&m, 2), e;
    uint8_t rnd[32];
    if (!hrr && atls_random(rnd, 32)) {
        atls_buf_free(&m);
        return fail(c, ATLS_ERR_RNG, A_INTERNAL, "no entropy");
    }
    atls_buf_u16(&m, 0x0303);
    atls_buf_put(&m, hrr ? HRR_RANDOM : rnd, 32);
    atls_buf_u8(&m, (unsigned)c->sid_len);
    atls_buf_put(&m, c->sid, c->sid_len);
    atls_buf_u16(&m, c->suite);
    atls_buf_u8(&m, 0);
    e = len_begin(&m, 2);
    if (!(c->test & 4)) atls_buf_put(&m, "\x00\x2b\x00\x02\x03\x04", 6);
    atls_buf_u16(&m, 51);
    if (hrr) {
        atls_buf_u16(&m, 2);
        atls_buf_u16(&m, group);
    } else {
        atls_buf_u16(&m, (unsigned)shl + 4);
        atls_buf_u16(&m, group);
        atls_buf_u16(&m, (unsigned)shl);
        atls_buf_put(&m, share, shl);
    }
    len_end(&m, e, 2);
    len_end(&m, h, 3);
    return send_hs(c, &m);
}

static int recv_client_hello(atls_conn *c, rdr r, const uint8_t *raw, size_t rawlen) {
    const uint16_t *suites = c->cfg.ciphers ? c->cfg.ciphers : DEF_SUITES, *groups = c->cfg.groups ? c->cfg.groups : DEF_GROUPS;
    size_t ns = c->cfg.ciphers ? c->cfg.n_ciphers : 3, ng = c->cfg.groups ? c->cfg.n_groups : 3, i, j;
    rdr sid, cs, comp, exts, cgroups, calgs, shares, alpn;
    int tls13 = 0, rc, have_groups = 0, have_algs = 0, have_shares = 0, have_alpn = 0;
    unsigned suite = 0, group = 0, scheme;
    const uint8_t *share = 0;
    size_t share_len = 0;
    seen sn;
    sn.n = 0;
    const atls_identity *id = c->cfg.identity;
    u16r(&r); /* legacy_version: supported_versions decides */
    take(&r, 32);
    sid = vec(&r, 1), cs = vec(&r, 2), comp = vec(&r, 1), exts = vec(&r, 2);
    cgroups.n = calgs.n = shares.n = alpn.n = 0;
    cgroups.p = calgs.p = shares.p = alpn.p = 0;
    cgroups.bad = calgs.bad = shares.bad = alpn.bad = 0;
    if (r.bad || r.n || sid.bad || cs.bad || comp.bad || exts.bad || sid.n > 32 || !cs.n || (cs.n & 1))
        return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ClientHello");
    if (comp.n != 1 || comp.p[0]) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "ClientHello offers compression");
    while (exts.n) {
        unsigned t = u16r(&exts);
        rdr d = vec(&exts, 2);
        if (exts.bad) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ClientHello extensions");
        if (dup_ext(&sn, t)) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "duplicate extension");
        if (t == 41 && exts.n) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "pre_shared_key not last");
        if (t == 43) {
            rdr v = vec(&d, 1);
            if (v.bad || d.n || !v.n || (v.n & 1)) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed supported_versions");
            while (v.n) tls13 |= u16r(&v) == 0x0304;
        } else if (t == 10) {
            cgroups = vec(&d, 2), have_groups = 1;
            if (cgroups.bad || d.n || (cgroups.n & 1)) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed supported_groups");
        } else if (t == 13) {
            calgs = vec(&d, 2), have_algs = 1;
            if (calgs.bad || d.n || !calgs.n || (calgs.n & 1)) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed signature_algorithms");
        } else if (t == 51) {
            shares = vec(&d, 2), have_shares = 1;
            if (shares.bad || d.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed key_share");
        } else if (t == 16) {
            alpn = vec(&d, 2), have_alpn = 1;
            if (alpn.bad || d.n || !alpn.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ALPN");
        } else if (t == 0) {
            rdr list = vec(&d, 2);
            unsigned type = u8r(&list);
            rdr name = vec(&list, 2);
            if (d.n || list.bad || list.n || name.bad || type != 0 || !name.n || name.n > 255)
                return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed server_name");
            for (i = 0; i < name.n; i++)
                if (name.p[i] < 0x21 || name.p[i] > 0x7e) return fail(c, ATLS_ERR_DECODE, A_ILLEGAL, "server_name is not a host name");
            atls_cpy(c->sni, name.p, name.n);
            c->sni[name.n] = 0;
        }
    }
    if (!tls13) return fail(c, ATLS_ERR_VERSION, A_VERSION, "client does not offer TLS 1.3 (downgrade refused)");
    if (c->hrr && (sid.n != c->sid_len || atls_cmp(sid.p, c->sid, sid.n))) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "session id changed after HelloRetryRequest");
    c->sid_len = sid.n;
    atls_cpy(c->sid, sid.p, sid.n);
    for (i = 0; i < ns && !suite; i++) { /* the server's preference */
        rdr s = cs;
        while (s.n)
            if (u16r(&s) == suites[i]) suite = suites[i];
    }
    if (!suite || (c->hrr && suite != c->suite)) return fail(c, ATLS_ERR_HANDSHAKE, A_HANDSHAKE, "no common cipher suite");
    if (!have_algs || !have_groups || !have_shares) return fail(c, ATLS_ERR_PROTOCOL, A_MISSING_EXT, "ClientHello without signature_algorithms, supported_groups or key_share");
    scheme = own_scheme(id);
    {
        rdr a = calgs;
        int ok = 0;
        while (a.n) ok |= u16r(&a) == scheme;
        if (!ok) return fail(c, ATLS_ERR_HANDSHAKE, A_HANDSHAKE, "no common signature scheme");
    }
    { /* every share well-formed, its group offered in supported_groups, no group twice (RFC 8446 4.2.8) */
        rdr s = shares;
        while (s.n) {
            unsigned g = u16r(&s);
            rdr ke = vec(&s, 2), t = rdr_of(shares.p, (size_t)(s.p - shares.p) - 4 - ke.n), cg = cgroups;
            int listed = 0;
            if (s.bad || ke.bad || !ke.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed key share");
            while (cg.n) listed |= u16r(&cg) == g;
            if (!listed) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "key_share for a group not in supported_groups");
            while (t.n) {
                unsigned g2 = u16r(&t);
                vec(&t, 2);
                if (g2 == g) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "duplicate key_share group");
            }
        }
    }
    for (i = 0; i < ng && !group; i++) { /* a share for the server's preferred group */
        rdr s = shares;
        while (s.n) {
            unsigned g = u16r(&s);
            rdr ke = vec(&s, 2);
            if (g == groups[i] && !group) group = g, share = ke.p, share_len = ke.n;
        }
    }
    if (c->hrr) {
        rdr s = shares;
        size_t n = 0;
        while (s.n) u16r(&s), vec(&s, 2), n++;
        if (group != c->hrr_group || n != 1) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "second ClientHello without the requested key share");
    }
    suite_params(c, suite);
    if (!group) { /* no share fits: ask for one (HelloRetryRequest) */
        for (i = 0; i < ng && !group; i++) {
            rdr g = cgroups;
            while (g.n)
                if (u16r(&g) == groups[i]) group = groups[i];
        }
        if (!group || c->hrr) return fail(c, ATLS_ERR_HANDSHAKE, A_HANDSHAKE, "no common key exchange group");
        th_add(c, raw, rawlen);
        th_restart(c);
        c->hrr = 1, c->hrr_group = (uint16_t)group;
        if ((rc = server_hello_msg(c, 1, group, 0, 0)) != 0) return rc;
        if (c->sid_len) send_ccs(c);
        return ATLS_OK;
    }
    if (have_alpn && c->cfg.n_alpn) {
        for (i = 0; i < c->cfg.n_alpn && !c->alpn[0]; i++) {
            rdr l = alpn;
            size_t an = atls_strlen(c->cfg.alpn[i]);
            while (l.n) {
                rdr p = vec(&l, 1);
                if (l.bad || p.bad || !p.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed ALPN");
                if (p.n == an && !atls_cmp(p.p, c->cfg.alpn[i], an)) atls_cpy(c->alpn, c->cfg.alpn[i], an + 1);
            }
        }
        if (!c->alpn[0]) return fail(c, ATLS_ERR_HANDSHAKE, A_NO_ALPN, "no common application protocol");
    }
    th_add(c, raw, rawlen);
    {
        uint8_t ours[ATLS_X25519MLKEM768_SERVER], ss[64];
        size_t ol = 0, sl = 0;
        int bad = (rc = server_shared(group, share, share_len, ours, &ol, ss, &sl)) != 0;
        if (!bad) {
            c->group = (uint16_t)group;
            if (c->test & 256) ol--; /* tests: a key share one byte short */
            if ((rc = server_hello_msg(c, 0, group, ours, ol)) == 0) hs_keys(c, ss, sl);
        }
        atls_wipe(ss, sizeof ss);
        if (bad) return fail(c, rc == ATLS_ERR_RNG ? rc : ATLS_ERR_PROTOCOL, rc == ATLS_ERR_RNG ? A_INTERNAL : A_ILLEGAL, "bad client key share");
        if (rc) return rc;
    }
    if (c->sid_len) send_ccs(c);
    { /* EncryptedExtensions */
        atls_buf m;
        size_t h = hs_begin(&m, 8), e = len_begin(&m, 2);
        if (c->alpn[0]) {
            size_t an = atls_strlen(c->alpn);
            atls_buf_u16(&m, 16);
            atls_buf_u16(&m, (unsigned)an + 3);
            atls_buf_u16(&m, (unsigned)an + 1);
            atls_buf_u8(&m, (unsigned)an);
            atls_buf_put(&m, c->alpn, an);
        }
        if (c->sni[0]) atls_buf_put(&m, "\x00\x00\x00\x00", 4);
        len_end(&m, e, 2);
        len_end(&m, h, 3);
        if ((rc = send_hs(c, &m)) != 0) return rc;
    }
    if (c->cfg.verify == ATLS_VERIFY_CLIENT || c->cfg.verify == ATLS_VERIFY_CLIENT_OPTIONAL) {
        atls_buf m;
        size_t h = hs_begin(&m, 13), e;
        atls_buf_u8(&m, 0);
        e = len_begin(&m, 2);
        atls_buf_u16(&m, 13);
        j = len_begin(&m, 2);
        if (c->test & 32) { /* tests: 39 schemes this library never signs with, then Ed25519 last */
            size_t l = len_begin(&m, 2);
            unsigned k;
            for (k = 0; k < 39; k++) atls_buf_u16(&m, 0x0901 + k);
            atls_buf_u16(&m, 0x0807);
            len_end(&m, l, 2);
        } else {
            put_sigalgs(&m, N_CV_SIGALGS);
        }
        len_end(&m, j, 2);
        len_end(&m, e, 2);
        len_end(&m, h, 3);
        if ((rc = send_hs(c, &m)) != 0) return rc;
        c->cr_seen = 1;
    }
    if ((rc = send_certificate(c, id, 0, 0)) != 0 || (rc = send_cert_verify(c, id)) != 0 || (rc = send_finished(c, c->s_hs)) != 0) return rc;
    {
        uint8_t s_ap[48];
        derive(c, c->master, "c ap traffic", c->c_ap);
        derive(c, c->master, "s ap traffic", s_ap);
        set_keys(c, &c->wr, s_ap);
        atls_wipe(s_ap, sizeof s_ap);
        atls_wipe(c->master, sizeof c->master), atls_wipe(c->s_hs, sizeof c->s_hs); /* only c_hs and c_ap still to come */
    }
    c->state = c->cr_seen ? S_WAIT_CERT : S_WAIT_FIN;
    return ATLS_OK;
}

/* ------------------------------------------------------------------ post-handshake */

static int key_update_dir(atls_conn *c, dir *d) {
    uint8_t s[48];
    atls_hkdf_expand_label(c->hash, d->secret, "traffic upd", "", 0, s, c->hl);
    set_keys(c, d, s);
    atls_wipe(s, sizeof s);
    return ATLS_OK;
}

static int send_key_update(atls_conn *c, int request) {
    uint8_t m[5] = {24, 0, 0, 1, 0};
    int rc;
    m[4] = (uint8_t)(c->test & 16 ? 2 : request ? 1 : 0);
    if ((rc = send_record(c, 22, m, 5)) != 0) return rc;
    c->ku_sent++;
    return key_update_dir(c, &c->wr);
}

static int recv_ticket(atls_conn *c, rdr r) {
    rdr nonce, ticket, exts;
    u16r(&r), u16r(&r), u16r(&r), u16r(&r); /* lifetime, age_add */
    nonce = vec(&r, 1), ticket = vec(&r, 2), exts = vec(&r, 2);
    if (r.bad || r.n || nonce.bad || ticket.bad || exts.bad || !ticket.n) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed NewSessionTicket");
    c->tickets++;
    if (ticket.n <= 4096) { /* kept for the caller; never used for resumption */
        uint8_t *t = (uint8_t *)atls_alloc(ticket.n);
        if (t) {
            atls_free(c->ticket);
            atls_cpy(t, ticket.p, ticket.n);
            c->ticket = t, c->ticket_len = ticket.n;
        }
    }
    return ATLS_OK;
}

/* ------------------------------------------------------------------ handshake messages */

static int handle(atls_conn *c, unsigned type, const uint8_t *raw, size_t len) {
    rdr r = rdr_of(raw + 4, len - 4);
    int rc;
    switch (c->state) {
    case C_WAIT_SH:
        if (type != 2) break;
        return recv_server_hello(c, r, raw, len);
    case C_WAIT_EE:
        if (type != 8) break;
        th_add(c, raw, len);
        return recv_encrypted_extensions(c, r);
    case C_WAIT_CERT_CR:
        if (type == 13) {
            th_add(c, raw, len);
            return recv_cert_request(c, r);
        }
        /* fall through */
    case C_WAIT_CERT:
        if (type != 11) break;
        th_add(c, raw, len);
        if ((rc = recv_certificate(c, r)) != 0) return rc;
        if (!c->npeer) return fail(c, ATLS_ERR_PROTOCOL, A_DECODE, "server sent no certificate");
        if ((rc = check_peer_chain(c)) != 0) return rc;
        c->state = C_WAIT_CV;
        return ATLS_OK;
    case C_WAIT_CV:
        if (type != 15) break;
        if ((rc = recv_cert_verify(c, r, SIGALGS, N_CV_SIGALGS)) != 0) return rc;
        th_add(c, raw, len);
        c->state = C_WAIT_FIN;
        return ATLS_OK;
    case C_WAIT_FIN:
        if (type != 20) break;
        if ((rc = recv_finished(c, r, c->s_hs)) != 0) return rc;
        th_add(c, raw, len);
        return client_second_flight(c);
    case S_WAIT_CH:
        if (type != 1) break;
        return recv_client_hello(c, r, raw, len);
    case S_WAIT_CERT:
        if (type != 11) break;
        th_add(c, raw, len);
        if ((rc = recv_certificate(c, r)) != 0) return rc;
        if (!c->npeer) {
            if (c->cfg.verify == ATLS_VERIFY_CLIENT) return fail(c, ATLS_ERR_CERT_UNTRUSTED, A_CERT_REQUIRED, "client sent no certificate");
            c->state = S_WAIT_FIN;
            return ATLS_OK;
        }
        if ((rc = check_peer_chain(c)) != 0) return rc;
        c->state = S_WAIT_CV;
        return ATLS_OK;
    case S_WAIT_CV:
        if (type != 15) break;
        if ((rc = recv_cert_verify(c, r, SIGALGS, N_CV_SIGALGS)) != 0) return rc;
        th_add(c, raw, len);
        c->state = S_WAIT_FIN;
        return ATLS_OK;
    case S_WAIT_FIN:
        if (type != 20) break;
        if ((rc = recv_finished(c, r, c->c_hs)) != 0) return rc;
        th_add(c, raw, len);
        set_keys(c, &c->rd, c->c_ap);
        c->state = ST_DONE;
        wipe_hs_secrets(c);
        return ATLS_OK;
    case ST_DONE:
        if (type == 24) {
            unsigned req = u8r(&r);
            if (r.bad || r.n || req > 1) return fail(c, ATLS_ERR_DECODE, r.bad || r.n ? A_DECODE : A_ILLEGAL, "malformed KeyUpdate");
            if (++c->ku_streak > 32) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "too many consecutive KeyUpdate messages");
            key_update_dir(c, &c->rd);
            c->ku_rcvd++;
            if (req && !c->closed_write) return send_key_update(c, 0);
            return ATLS_OK;
        }
        if (type == 4 && !c->server) return recv_ticket(c, r);
        break;
    default: break;
    }
    return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "unexpected handshake message");
}

/* every whole message in the reassembly buffer; a key change must fall on a record boundary */
static int handshake_messages(atls_conn *c) {
    size_t off = 0;
    int rc = ATLS_OK;
    while (c->hs.n - off >= 4 && !c->err) {
        const uint8_t *m = c->hs.p + off;
        size_t len = (size_t)m[1] << 16 | (size_t)m[2] << 8 | m[3];
        unsigned epoch = c->rd.epoch;
        if (len > c->cfg.max_handshake) return fail(c, ATLS_ERR_LIMIT, A_OVERFLOW, "handshake message over the limit");
        if (c->hs.n - off - 4 < len) break;
        rc = handle(c, m[0], m, 4 + len);
        off += 4 + len;
        if (rc) break;
        if (c->rd.epoch != epoch && off != c->hs.n) {
            rc = fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "handshake data across a key change");
            break;
        }
    }
    if (c->err) return c->err;
    atls_mov(c->hs.p, c->hs.p + off, c->hs.n - off);
    c->hs.n -= off;
    return rc;
}

/* ------------------------------------------------------------------ records in */

static void drop_record(atls_conn *c, size_t n) {
    atls_mov(c->in, c->in + n, c->in_len - n);
    c->in_len -= n;
}

/* one record from the input: 1 processed, 0 incomplete (or application data waiting), < 0 error */
static int one_record(atls_conn *c) {
    uint8_t *h = c->in, *body = c->in + 5;
    size_t len, n;
    unsigned type;
    if (c->err) return c->err;
    if (c->rec_len || c->in_len < 5) return 0;
    type = h[0], len = (size_t)h[3] << 8 | h[4];
    if (len > REC_CIPHER || (!c->rd.on && len > REC_PLAIN)) return fail(c, ATLS_ERR_LIMIT, A_OVERFLOW, "record too long");
    /* h[1..2], legacy_record_version: ignored for all purposes (RFC 8446 5.1); encrypted, the header is authenticated */
    if (type < 20 || type > 23) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "unknown record type"); /* RFC 8446 5, at the header */
    if (c->in_len < 5 + len) return 0;
    c->rec_in++;
    if (type == 20) { /* middlebox compatibility: dropped during the handshake */
        if (c->state == ST_DONE || (c->state == S_WAIT_CH && !c->hrr) || len != 1 || body[0] != 1 || c->hs.n)
            return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "unexpected change_cipher_spec");
        if (++c->ccs_rcvd > 2) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "too many change_cipher_spec");
        drop_record(c, 5 + len);
        return 1;
    }
    if (c->rd.on) {
        uint8_t nonce[12];
        int i;
        if (type != 23) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "plaintext record after the keys changed");
        if (len < 17) return fail(c, ATLS_ERR_VERIFY, A_BAD_MAC, "record too short");
        if (c->rd.seq == UINT64_MAX) return fail(c, ATLS_ERR_LIMIT, A_INTERNAL, "sequence number exhausted");
        atls_cpy(nonce, c->rd.iv, 12);
        for (i = 0; i < 8; i++) nonce[4 + i] ^= (uint8_t)(c->rd.seq >> (56 - 8 * i));
        if (atls_aead_open(&c->rd.aead, nonce, h, 5, body, len - 16, body + len - 16, body))
            return fail(c, ATLS_ERR_VERIFY, A_BAD_MAC, "record does not authenticate (bad_record_mac)");
        c->rd.seq++;
        n = len - 16;
        if (n > REC_PLAIN + 1) return fail(c, ATLS_ERR_LIMIT, A_OVERFLOW, "record inner plaintext too long"); /* RFC 8446 5.4 */
        while (n && !body[n - 1]) n--; /* padding */
        if (!n) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "record without a content type");
        type = body[--n];
        if (n > REC_PLAIN) return fail(c, ATLS_ERR_LIMIT, A_OVERFLOW, "record plaintext too long");
    } else {
        n = len;
        if (type == 23) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "application data before the keys");
    }
    if (c->hs.n && type != 22) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "record inside a fragmented handshake message");
    if (type == 22) {
        size_t cap = c->cfg.max_handshake + REC_PLAIN + 4;
        int rc;
        if (!n) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "empty handshake record");
        if (c->hs.n > cap || n > cap - c->hs.n) return fail(c, ATLS_ERR_LIMIT, A_OVERFLOW, "handshake message over the limit");
        atls_buf_put(&c->hs, body, n);
        if (c->hs.oom) return fail(c, ATLS_ERR_NOMEM, A_INTERNAL, "out of memory");
        drop_record(c, 5 + len);
        rc = handshake_messages(c);
        return rc < 0 ? rc : 1;
    }
    if (type == 21) {
        if (n != 2) return fail(c, ATLS_ERR_DECODE, A_DECODE, "malformed alert");
        if (body[0] != 1 && body[0] != 2) return fail(c, ATLS_ERR_PROTOCOL, A_ILLEGAL, "invalid alert level");
        if (body[1] == A_CLOSE) { /* warning or fatal: either ends the stream */
            c->closed_read = 1;
            c->alert_rcvd = 0;
        } else if (body[1] == A_USER_CANCELED && body[0] == 1) { /* a warning, ignored twice at most */
            if (++c->uc_rcvd > 2) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "too many user_canceled alerts");
        } else { /* RFC 8446 6: every other alert is fatal, whatever its level */
            c->alert_rcvd = body[1];
            c->closed_read = 1;
            drop_record(c, 5 + len);
            return fail(c, ATLS_ERR_ALERT, -1, "fatal alert from the peer");
        }
        drop_record(c, 5 + len);
        return 1;
    }
    if (type == 23) {
        if (c->state != ST_DONE) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "application data during the handshake");
        if (c->closed_read) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "application data after close_notify");
        c->app_off = 5, c->app_end = 5 + n, c->rec_len = 5 + len;
        c->app_in += n;
        if (n) {
            c->empty_app = 0, c->ku_streak = 0;
        } else {
            if (++c->empty_app > 32) return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "too many empty records");
            c->rec_len = 0, drop_record(c, 5 + len);
        }
        return 1;
    }
    return fail(c, ATLS_ERR_PROTOCOL, A_UNEXPECTED, "unknown record type");
}

static int pump(atls_conn *c) {
    int rc;
    while ((rc = one_record(c)) == 1)
        if (c->rec_len || c->closed_read) break;
    return rc < 0 ? rc : ATLS_OK;
}

/* ------------------------------------------------------------------ public */

void atls_config_init(atls_config *cfg) {
    atls_zero(cfg, sizeof *cfg);
    cfg->verify = ATLS_VERIFY_PEER;
}

static int conn_new(atls_conn **out, const atls_config *cfg, int server) {
    atls_conn *c;
    *out = 0;
    if (!cfg || (cfg->ciphers && !cfg->n_ciphers) || (cfg->groups && !cfg->n_groups) || cfg->n_ciphers > 3 || cfg->n_groups > 3 ||
        (cfg->n_alpn && !cfg->alpn) || (cfg->max_fragment && cfg->max_fragment < 64))
        return ATLS_ERR_ARG; /* records under 64 bytes would split alerts (RFC 8449's floor) */
    if (cfg->max_handshake > 0xffffffu) return ATLS_ERR_LIMIT; /* a handshake length has 24 bits */
    {
        size_t i;
        for (i = 0; cfg->ciphers && i < cfg->n_ciphers; i++)
            if (cfg->ciphers[i] < 0x1301 || cfg->ciphers[i] > 0x1303) return ATLS_ERR_UNSUPPORTED;
        for (i = 0; cfg->groups && i < cfg->n_groups; i++)
            if (cfg->groups[i] != ATLS_GROUP_X25519 && cfg->groups[i] != ATLS_GROUP_SECP256R1 && cfg->groups[i] != ATLS_GROUP_X25519MLKEM768)
                return ATLS_ERR_UNSUPPORTED;
        for (i = 0; i < cfg->n_alpn; i++) {
            size_t n = cfg->alpn[i] ? atls_strlen(cfg->alpn[i]) : 0;
            if (!n || n > 255) return ATLS_ERR_ARG;
        }
        if (cfg->n_alpn > 32) return ATLS_ERR_LIMIT;
    }
    if (!(c = (atls_conn *)atls_zalloc(sizeof *c))) return ATLS_ERR_NOMEM;
    if (!(c->in = (uint8_t *)atls_alloc(IN_CAP))) {
        atls_free(c);
        return ATLS_ERR_NOMEM;
    }
    c->cfg = *cfg;
    c->server = server;
    c->alert_sent = c->alert_rcvd = -1;
    c->min_rsa = 2048;
    if (!c->cfg.max_handshake) c->cfg.max_handshake = 65536;
    c->hs.max = c->cfg.max_handshake + REC_PLAIN + 8; /* at most 16,793,607: no overflow with a 32-bit size_t */
    atls_hash_init(&c->th256, ATLS_SHA256);
    atls_hash_init(&c->th384, ATLS_SHA384);
    c->state = server ? S_WAIT_CH : ST_START;
    *out = c;
    return ATLS_OK;
}

int atls_conn_new_client(atls_conn **out, const atls_config *cfg, const char *server_name) {
    atls_conn *c;
    int rc;
    size_t n = server_name ? atls_strlen(server_name) : 0, i;
    const uint16_t *groups;
    size_t ng;
    if (n > 253 || (server_name && !n) || (n == 1 && server_name[0] == '.')) return ATLS_ERR_ARG; /* "." would be a 0-byte SNI */
    if (!n && cfg && cfg->verify != ATLS_VERIFY_NONE) return ATLS_ERR_ARG; /* verifying a chain without a name proves nothing */
    for (i = 0; i < n; i++)
        if ((unsigned char)server_name[i] < 0x21 || (unsigned char)server_name[i] > 0x7e) return ATLS_ERR_ARG;
    if ((rc = conn_new(&c, cfg, 0)) != 0) return rc;
    if (n) atls_cpy(c->host, server_name, n + 1);
    if ((rc = atls_random(c->random, 32)) != 0 || (rc = atls_random(c->sid, 32)) != 0) {
        atls_conn_free(c);
        return rc;
    }
    c->sid_len = 32;
    groups = cfg->groups ? cfg->groups : DEF_GROUPS;
    ng = cfg->groups ? cfg->n_groups : 3;
    c->share_groups[0] = groups[0], c->n_share = 1;
    if (cfg->key_shares >= 2 && ng >= 2) c->share_groups[1] = groups[1], c->n_share = 2;
    else if (!cfg->key_shares && groups[0] == ATLS_GROUP_X25519MLKEM768 && has_u16(groups, ng, ATLS_GROUP_X25519))
        c->share_groups[1] = ATLS_GROUP_X25519, c->n_share = 2;
    *out = c;
    return ATLS_OK;
}

int atls_conn_new_server(atls_conn **out, const atls_config *cfg) {
    if (!cfg || !cfg->identity) return ATLS_ERR_ARG;
    return conn_new(out, cfg, 1);
}

void atls_conn_free(atls_conn *c) {
    if (!c) return;
    free_peer(c);
    atls_buf_free(&c->hs);
    atls_buf_free(&c->out);
    atls_free_wipe(c->in, IN_CAP);
    if (c->kem) atls_free_wipe(c->kem, ATLS_X25519MLKEM768_SECRET);
    atls_free(c->cookie);
    atls_free(c->ticket);
    atls_free_wipe(c, sizeof *c);
}

int atls_feed_cipher(atls_conn *c, const void *data, size_t n, size_t *taken) {
    size_t k;
    if (taken) *taken = 0;
    if (!c || (!data && n)) return ATLS_ERR_ARG;
    if (c->err) return c->err;
    k = IN_CAP - c->in_len < n ? IN_CAP - c->in_len : n;
    atls_cpy(c->in + c->in_len, data, k);
    c->in_len += k;
    if (taken) *taken = k;
    return ATLS_OK;
}

int atls_cipher_in_buf(atls_conn *c, uint8_t **p, size_t *cap) {
    if (!c || !p || !cap) return ATLS_ERR_ARG;
    *p = c->in + c->in_len, *cap = IN_CAP - c->in_len;
    return c->err ? c->err : ATLS_OK;
}

int atls_cipher_in_commit(atls_conn *c, size_t n) {
    if (!c || n > IN_CAP - c->in_len) return ATLS_ERR_ARG;
    c->in_len += n;
    return ATLS_OK;
}

int atls_cipher_out_buf(atls_conn *c, const uint8_t **p, size_t *n) {
    if (!c || !p || !n) return ATLS_ERR_ARG;
    *p = c->out.p, *n = c->out.n;
    return ATLS_OK;
}

int atls_cipher_out_commit(atls_conn *c, size_t n) {
    if (!c || n > c->out.n) return ATLS_ERR_ARG;
    atls_mov(c->out.p, c->out.p + n, c->out.n - n);
    c->out.n -= n;
    return ATLS_OK;
}

int atls_drain_cipher(atls_conn *c, void *buf, size_t cap, size_t *n) {
    size_t k;
    if (n) *n = 0;
    if (!c || (!buf && cap)) return ATLS_ERR_ARG;
    k = c->out.n < cap ? c->out.n : cap;
    atls_cpy(buf, c->out.p, k);
    atls_cipher_out_commit(c, k);
    if (n) *n = k;
    return ATLS_OK;
}

size_t atls_pending_cipher(const atls_conn *c) { return c ? c->out.n : 0; }

int atls_handshake_step(atls_conn *c) {
    int rc;
    if (!c) return ATLS_ERR_ARG;
    if (c->err) return c->err;
    if (c->state == ST_START) {
        c->state = C_WAIT_SH;
        if ((rc = send_client_hello(c)) != 0) return rc;
    }
    if (c->state != ST_DONE && (rc = pump(c)) != 0) return rc;
    if (c->err) return c->err;
    if (c->out.n) return ATLS_WANT_WRITE;
    if (c->state == ST_DONE) return ATLS_OK;
    if (c->closed_read) return fail(c, ATLS_ERR_PROTOCOL, -1, "peer closed during the handshake");
    return ATLS_WANT_READ;
}

int atls_read_plain(atls_conn *c, void *buf, size_t cap, size_t *n) {
    int rc;
    if (n) *n = 0;
    if (!c || !n || (!buf && cap)) return ATLS_ERR_ARG;
    if (c->state != ST_DONE) {
        rc = atls_handshake_step(c);
        if (rc != ATLS_OK) return rc;
    }
    for (;;) {
        if (c->err) return c->err;
        if (c->rec_len) {
            size_t k = c->app_end - c->app_off < cap ? c->app_end - c->app_off : cap;
            atls_cpy(buf, c->in + c->app_off, k);
            c->app_off += k;
            *n = k;
            if (c->app_off == c->app_end) {
                atls_wipe(c->in, c->rec_len);
                drop_record(c, c->rec_len);
                c->rec_len = 0;
            }
            if (k || !cap) return ATLS_OK;
        }
        if (c->closed_read) return ATLS_CLOSED;
        rc = one_record(c);
        if (rc < 0) return rc;
        if (rc == 0) return ATLS_WANT_READ;
    }
}

int atls_write_plain(atls_conn *c, const void *data, size_t n, size_t *taken) {
    const uint8_t *p = (const uint8_t *)data;
    size_t maxf, done = 0;
    if (taken) *taken = 0;
    if (!c || (!data && n)) return ATLS_ERR_ARG;
    if (c->err) return c->err;
    if (c->state != ST_DONE || c->closed_write) return ATLS_ERR_STATE;
    maxf = c->cfg.max_fragment && c->cfg.max_fragment < REC_PLAIN ? c->cfg.max_fragment : REC_PLAIN;
    c->ku_streak = 0;
    if (!n && (c->test & 64)) return send_record(c, 23, p, 0); /* tests: an empty record */
    while (done < n && c->out.n < OUT_SOFT) {
        size_t k = n - done < maxf ? n - done : maxf;
        int rc = send_record(c, 23, p + done, k);
        if (rc) return rc;
        done += k;
    }
    c->app_out += done;
    if (taken) *taken = done;
    return done || !n ? ATLS_OK : ATLS_WANT_WRITE;
}

int atls_key_update(atls_conn *c, int request_peer) {
    if (!c) return ATLS_ERR_ARG;
    if (c->err) return c->err;
    if (c->state != ST_DONE || c->closed_write) return ATLS_ERR_STATE;
    return send_key_update(c, request_peer);
}

int atls_close_notify(atls_conn *c) {
    static const uint8_t a[2] = {1, 0};
    int rc;
    if (!c) return ATLS_ERR_ARG;
    if (c->closed_write) return ATLS_OK;
    rc = send_record(c, 21, a, 2);
    c->closed_write = 1;
    if (!rc) c->alert_sent = 0;
    return rc;
}

int atls_negotiated_info(const atls_conn *c, atls_info *i) {
    if (!c || !i) return ATLS_ERR_ARG;
    atls_zero(i, sizeof *i);
    i->done = c->state == ST_DONE, i->server = c->server, i->hrr = c->hrr, i->peer_verified = c->peer_verified;
    i->client_auth = c->server ? c->npeer > 0 : c->cr_seen;
    i->closed = c->closed_read;
    i->version = c->state == ST_DONE ? 0x0304 : 0;
    i->cipher = c->suite, i->group = c->group, i->sig_scheme = c->peer_scheme;
    atls_cpy(i->alpn, c->alpn, sizeof i->alpn);
    atls_cpy(i->sni, c->server ? c->sni : c->host, sizeof i->sni);
    i->key_updates_sent = c->ku_sent, i->key_updates_received = c->ku_rcvd, i->tickets = c->tickets;
    i->app_bytes_in = c->app_in, i->app_bytes_out = c->app_out, i->records_in = c->rec_in, i->records_out = c->rec_out;
    i->alert_sent = c->alert_sent, i->alert_received = c->alert_rcvd;
    i->peer_certs = c->npeer;
    return ATLS_OK;
}

const char *atls_conn_error(const atls_conn *c) { return c ? c->why : ""; }
size_t atls_peer_cert_count(const atls_conn *c) { return c ? c->npeer : 0; }
const atls_cert *atls_peer_cert(const atls_conn *c, size_t i) { return c && i < c->npeer ? c->peer[i] : 0; }

/* ------------------------------------------------------------------ blocking callbacks */

static int io_flush(atls_conn *c, const atls_io *io) {
    while (c->out.n) {
        int w = io->write(io->ctx, c->out.p, c->out.n);
        if (w <= 0 || (size_t)w > c->out.n) return ATLS_ERR;
        atls_cipher_out_commit(c, (size_t)w);
    }
    return ATLS_OK;
}

static int io_fill(atls_conn *c, const atls_io *io) {
    int r;
    if (c->in_len == IN_CAP) return ATLS_ERR_LIMIT;
    r = io->read(io->ctx, c->in + c->in_len, IN_CAP - c->in_len);
    if (r < 0 || (size_t)r > IN_CAP - c->in_len) return ATLS_ERR;
    if (r == 0) return ATLS_CLOSED;
    c->in_len += (size_t)r;
    return ATLS_OK;
}

int atls_handshake(atls_conn *c, const atls_io *io) {
    if (!c || !io || !io->read || !io->write) return ATLS_ERR_ARG;
    for (;;) {
        int rc = atls_handshake_step(c);
        if (rc == ATLS_WANT_WRITE) {
            if (io_flush(c, io)) return fail(c, ATLS_ERR, -1, "write failed");
        } else if (rc == ATLS_WANT_READ) {
            int r = io_fill(c, io);
            if (r == ATLS_CLOSED) return fail(c, ATLS_ERR_PROTOCOL, -1, "connection closed during the handshake");
            if (r) return fail(c, r, -1, "read failed");
        } else {
            io_flush(c, io);
            return rc;
        }
    }
}

int atls_io_read(atls_conn *c, const atls_io *io, void *buf, size_t cap, size_t *n) {
    if (!c || !io || !io->read || !io->write) return ATLS_ERR_ARG;
    for (;;) {
        int rc = atls_read_plain(c, buf, cap, n), r;
        if (c->out.n && io_flush(c, io)) return fail(c, ATLS_ERR, -1, "write failed");
        if (rc == ATLS_WANT_WRITE) continue;
        if (rc != ATLS_WANT_READ) return rc;
        r = io_fill(c, io);
        if (r == ATLS_CLOSED) return fail(c, ATLS_ERR_PROTOCOL, -1, "connection closed without close_notify (truncated)");
        if (r) return fail(c, r, -1, "read failed");
    }
}

int atls_io_write(atls_conn *c, const atls_io *io, const void *buf, size_t n) {
    size_t done = 0;
    if (!c || !io || !io->write) return ATLS_ERR_ARG;
    while (done < n) {
        size_t k;
        int rc = atls_write_plain(c, (const uint8_t *)buf + done, n - done, &k);
        if (rc != ATLS_OK && rc != ATLS_WANT_WRITE) return rc;
        done += k;
        if (io_flush(c, io)) return fail(c, ATLS_ERR, -1, "write failed");
    }
    return io_flush(c, io) ? fail(c, ATLS_ERR, -1, "write failed") : ATLS_OK;
}

int atls_io_close(atls_conn *c, const atls_io *io) {
    int rc;
    if (!c || !io || !io->write) return ATLS_ERR_ARG;
    rc = atls_close_notify(c);
    if (io_flush(c, io)) return ATLS_ERR;
    return rc;
}

/* ------------------------------------------------------------------ tests */

int atls_test_client_replay(atls_conn *c, const uint8_t *ch, size_t chlen, const uint8_t x25519_priv[32]) {
    rdr r = rdr_of(ch + 4, chlen - 4), sid;
    if (!c || c->server || c->state != ST_START || chlen < 4 + 35) return ATLS_ERR_STATE;
    u16r(&r);
    atls_cpy(c->random, take(&r, 32), 32);
    sid = vec(&r, 1);
    if (r.bad || sid.bad || sid.n > 32) return ATLS_ERR_DECODE;
    c->sid_len = sid.n;
    atls_cpy(c->sid, sid.p, sid.n);
    atls_cpy(c->x_priv, x25519_priv, 32);
    c->share_groups[0] = ATLS_GROUP_X25519, c->n_share = 1;
    c->min_rsa = 1024, c->replay = 1, c->sent_sni = 1; /* the RFC 8448 ClientHello names "server" */
    th_add(c, ch, chlen);
    c->state = C_WAIT_SH;
    return ATLS_OK;
}

static int all_zero(const void *p, size_t n) {
    const uint8_t *b = (const uint8_t *)p;
    unsigned x = 0;
    while (n--) x |= *b++;
    return !x;
}

int atls_test_wiped(const atls_conn *c) {
    int hs = all_zero(c->master, sizeof c->master) && all_zero(c->c_hs, sizeof c->c_hs) && all_zero(c->s_hs, sizeof c->s_hs) &&
             all_zero(c->c_ap, sizeof c->c_ap) && all_zero(c->x_priv, sizeof c->x_priv) && all_zero(c->p_priv, sizeof c->p_priv) && !c->kem;
    return hs | (all_zero(&c->rd, sizeof c->rd) && all_zero(&c->wr, sizeof c->wr)) << 1;
}

void atls_test_set(atls_conn *c, unsigned flags, uint32_t seed) {
    if (!c) return;
    c->test = flags;
    c->tseed = seed ? seed : 0x9e3779b9u;
}
