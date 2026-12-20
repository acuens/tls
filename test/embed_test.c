/*
 * embed_test.c - acuens/tls as another program uses it: the public header and the static library
 * alone. A self-signed Ed25519 certificate is put together here from its DER template, so no key
 * is stored anywhere; a Sans-I/O server and a client on the blocking callbacks then shake hands
 * and echo a line through in-memory pipes.
 */
#include "acuens_tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define OK(c, what)                                                                                                                        \
    do {                                                                                                                                   \
        if (!(c)) fails++, printf("embed: FAIL %s\n", what);                                                                               \
    } while (0)

/* ------------------------------------------------------------------ a certificate from its template */

static const uint8_t NAME[23] = {0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0a,
                                 'e',  'm',  'b',  'e',  'd',  '.',  't',  'e',  's',  't'};
static const uint8_t ED_ALG[7] = {0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70};

static size_t make_cert(uint8_t *out, const uint8_t seed[32], const uint8_t pub[32]) {
    uint8_t tbs[200], sig[64];
    size_t n = 0, c = 0;
    memcpy(tbs, "\x30\x81\xa4\xa0\x03\x02\x01\x02\x02\x01\x01", 11), n = 11;
    memcpy(tbs + n, ED_ALG, 7), n += 7;
    memcpy(tbs + n, NAME, 23), n += 23;
    memcpy(tbs + n, "\x30\x1e\x17\x0d" "200101000000Z" "\x17\x0d" "491231235959Z", 32), n += 32;
    memcpy(tbs + n, NAME, 23), n += 23;
    memcpy(tbs + n, "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00", 12), n += 12;
    memcpy(tbs + n, pub, 32), n += 32;
    memcpy(tbs + n, "\xa3\x19\x30\x17\x30\x15\x06\x03\x55\x1d\x11\x04\x0e\x30\x0c\x82\x0a" "embed.test", 27), n += 27;
    atls_ed25519_sign(sig, tbs, n, seed, pub);
    memcpy(out, "\x30\x81\xf1", 3), c = 3;
    memcpy(out + c, tbs, n), c += n;
    memcpy(out + c, ED_ALG, 7), c += 7;
    memcpy(out + c, "\x03\x41\x00", 3), c += 3;
    memcpy(out + c, sig, 64), c += 64;
    return c;
}

/* ------------------------------------------------------------------ pipes: the server runs inside the client's read */

typedef struct pipe {
    uint8_t buf[1 << 17];
    size_t n;
} pipe;

static pipe c2s, s2c;
static atls_conn *srv;
static int srv_rc;

static void serve(void) {
    uint8_t tmp[4096];
    size_t t, got;
    if (c2s.n) {
        atls_feed_cipher(srv, c2s.buf, c2s.n, &t);
        memmove(c2s.buf, c2s.buf + t, c2s.n - t), c2s.n -= t;
    }
    srv_rc = atls_handshake_step(srv);
    while (srv_rc >= 0 && atls_read_plain(srv, tmp, sizeof tmp, &got) == ATLS_OK && got) atls_write_plain(srv, tmp, got, &t); /* echo */
    atls_drain_cipher(srv, s2c.buf + s2c.n, sizeof s2c.buf - s2c.n, &got);
    s2c.n += got;
}

static int c_write(void *ctx, const void *b, size_t n) {
    (void)ctx;
    if (n > sizeof c2s.buf - c2s.n) n = sizeof c2s.buf - c2s.n;
    memcpy(c2s.buf + c2s.n, b, n), c2s.n += n;
    return (int)n;
}

static int c_read(void *ctx, void *b, size_t cap) {
    int i;
    (void)ctx;
    for (i = 0; i < 64 && !s2c.n; i++) serve();
    if (!s2c.n) return 0;
    if (cap > s2c.n) cap = s2c.n;
    memcpy(b, s2c.buf, cap);
    memmove(s2c.buf, s2c.buf + cap, s2c.n - cap), s2c.n -= cap;
    return (int)cap;
}

int main(int argc, char **argv) {
    static char rep[8192];
    uint8_t seed[32], pub[32], der[300], key[48], d[32], ct[64], tag[16], a[32], b[32], pa[32], pb[32], s1[32], s2[32];
    static uint8_t ek[ATLS_MLKEM768_EK], dk[ATLS_MLKEM768_DK], kc[ATLS_MLKEM768_CT];
    size_t dl, n;
    atls_cert *cert;
    atls_trust *trust;
    atls_identity *id;
    atls_conn *cli = NULL;
    atls_config cc, sc;
    atls_info info;
    atls_io io;
    atls_aead ae;
    char name[128], line[64];
    const uint8_t *ders[1];
    size_t lens[1];
    int rc;
    (void)argc, (void)argv;
    OK(!strcmp(ATLS_VERSION, "1.0.0") && !strcmp(ATLS_SCHEMA, "acuens-tls/1"), "version");
    OK(atls_selftest(rep, sizeof rep) == ATLS_OK, "atls_selftest");
    atls_sha256("abc", 3, d);
    OK(d[0] == 0xba && d[31] == 0xad, "SHA-256");
    memset(key, 7, sizeof key);
    atls_aead_init(&ae, ATLS_CHACHA20_POLY1305, key, 32);
    OK(atls_aead_seal(&ae, key, "aad", 3, (const uint8_t *)"embedded", 8, ct, tag) == ATLS_OK &&
           atls_aead_open(&ae, key, "aad", 3, ct, 8, tag, ct) == ATLS_OK && !memcmp(ct, "embedded", 8),
       "ChaCha20-Poly1305");
    atls_x25519_keygen(a, pa), atls_x25519_keygen(b, pb);
    OK(atls_x25519(s1, a, pb) == ATLS_OK && atls_x25519(s2, b, pa) == ATLS_OK && !memcmp(s1, s2, 32), "X25519");
    atls_mlkem768_keygen(ek, dk);
    atls_mlkem768_encaps(kc, s1, ek);
    OK(atls_mlkem768_decaps(s2, kc, dk) == ATLS_OK && !memcmp(s1, s2, 32), "ML-KEM-768");
    /* the certificate, its parse, a trust store holding it, an identity */
    atls_ed25519_keygen(pub, seed);
    dl = make_cert(der, seed, pub);
    OK(atls_x509_parse(&cert, der, dl) == ATLS_OK, "parse the certificate");
    OK(atls_x509_name(cert, 0, name, sizeof name) == ATLS_OK && !strcmp(name, "CN=embed.test"), "subject");
    OK(atls_x509_match_host(cert, "embed.test") == ATLS_OK && atls_x509_match_host(cert, "other.test") == ATLS_ERR_CERT_NAME, "host names");
    atls_x509_free(cert);
    OK(atls_trust_new(&trust) == ATLS_OK && atls_trust_add_der(trust, der, dl) == ATLS_OK, "trust store");
    {
        uint8_t p8[48];
        memcpy(p8, "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20", 16);
        memcpy(p8 + 16, seed, 32);
        ders[0] = der, lens[0] = dl;
        OK(atls_identity_new_der(&id, ders, lens, 1, p8, 48) == ATLS_OK, "identity");
        memset(p8, 0, sizeof p8);
    }
    /* TLS 1.3: a Sans-I/O server, a client on callbacks */
    atls_config_init(&cc), atls_config_init(&sc);
    cc.trust = trust, cc.now = 1798761600;
    sc.identity = id;
    OK(atls_conn_new_server(&srv, &sc) == ATLS_OK && atls_conn_new_client(&cli, &cc, "embed.test") == ATLS_OK, "connections");
    io.read = c_read, io.write = c_write, io.ctx = NULL;
    rc = atls_handshake(cli, &io);
    OK(rc == ATLS_OK, atls_conn_error(cli));
    OK(atls_io_write(cli, &io, "hello, embedded TLS 1.3\n", 24) == ATLS_OK, "write");
    OK(atls_io_read(cli, &io, line, sizeof line, &n) == ATLS_OK && n == 24 && !memcmp(line, "hello, embedded TLS 1.3\n", 24), "echo");
    atls_negotiated_info(cli, &info);
    OK(info.version == 0x0304 && info.group == ATLS_GROUP_X25519MLKEM768 && info.sig_scheme == 0x0807 && info.peer_verified, "negotiated");
    OK(atls_io_close(cli, &io) == ATLS_OK, "close");
    serve();
    printf("embed: acuens/tls %s through acuens_tls.h and the static library: self-test, primitives, an Ed25519 certificate made here, "
           "TLS 1.3 (%s, %s) between a Sans-I/O server and a client on callbacks, echo; %s\n",
           ATLS_VERSION, info.group == ATLS_GROUP_X25519MLKEM768 ? "X25519MLKEM768" : "?", info.cipher == ATLS_TLS_AES_128_GCM_SHA256 ? "AES-128-GCM" : "?",
           fails ? "FAILED" : "OK");
    atls_conn_free(cli), atls_conn_free(srv), atls_identity_free(id), atls_trust_free(trust);
    memset(seed, 0, sizeof seed);
    return fails ? 1 : 0;
}
