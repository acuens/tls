/*
 * tls_peer.c - a TLS 1.3 client or server of acuens/tls whose transport is stdin and stdout,
 * for test/openssl_parity.py, which bridges those pipes to a local socket of openssl s_server
 * or s_client. This program opens no socket either: only the test script does.
 *
 *   tls_peer client [--host H] [--ca F] [--cert F --key F] [--groups G,G] [--shares N] [--ciphers 1301,1302]
 *                   [--alpn A,B] [--no-verify] [--key-update] [--lines N] [--rev] [--time T] --report F
 *   tls_peer server --cert F --key F [--ca F --verify-client] [--groups G] [--ciphers C] [--alpn A] --report F
 *
 * The client sends N lines ("acuens line 1", ...) and, with --rev, expects each back reversed
 * (openssl s_server -rev); with --key-update it updates its keys, asking the peer to do the
 * same, after the first line. The server sends every line back reversed until close_notify.
 * The report is one JSON line with the negotiated parameters.
 */
#include "acuens_tls.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <fcntl.h>
#include <io.h>
#define RD(b, n) _read(0, (b), (unsigned)(n))
#define WR(b, n) _write(1, (b), (unsigned)(n))
#else
#include <unistd.h>
#define RD(b, n) read(0, (b), (n))
#define WR(b, n) write(1, (b), (n))
#endif

static int io_read(void *ctx, void *buf, size_t cap) {
    (void)ctx;
    if (cap > 65536) cap = 65536;
    return (int)RD(buf, cap);
}

static int io_write(void *ctx, const void *buf, size_t n) {
    (void)ctx;
    if (n > 65536) n = 65536;
    return (int)WR(buf, n);
}

static char *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    char *b;
    long len;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);
    b = (char *)malloc((size_t)len + 1);
    if (b && fread(b, 1, (size_t)len, f) != (size_t)len) {
        free(b);
        b = NULL;
    }
    fclose(f);
    if (b) b[len] = 0, *n = (size_t)len;
    return b;
}

static size_t split16(const char *s, uint16_t *out, size_t max, int names) {
    size_t n = 0;
    char tok[64];
    while (s && *s && n < max) {
        size_t k = 0;
        while (*s && *s != ',' && k < sizeof tok - 1) tok[k++] = *s++;
        tok[k] = 0;
        if (*s == ',') s++;
        if (names)
            out[n++] = !strcmp(tok, "x25519") ? 0x001d : !strcmp(tok, "p256") ? 0x0017 : 0x11ec;
        else
            out[n++] = (uint16_t)strtoul(tok, NULL, 16);
    }
    return n;
}

static size_t split_str(char *s, const char **out, size_t max) {
    size_t n = 0;
    while (s && *s && n < max) {
        out[n++] = s;
        while (*s && *s != ',') s++;
        if (*s) *s++ = 0;
    }
    return n;
}

static void reverse(char *s, size_t n) {
    size_t i;
    for (i = 0; i < n / 2; i++) {
        char t = s[i];
        s[i] = s[n - 1 - i], s[n - 1 - i] = t;
    }
}

int main(int argc, char **argv) {
    const char *host = NULL, *ca = NULL, *cert = NULL, *key = NULL, *groups = NULL, *ciphers = NULL, *report = NULL;
    char *alpn = NULL, line[512], acc[4096];
    int server, i, verify_client = 0, no_verify = 0, key_update = 0, rev = 0, lines = 2, rc = 0, done_lines = 0;
    long long now = 0;
    size_t shares = 0, accn = 0;
    uint16_t g[3], cs[3];
    const char *alpns[8];
    atls_config cfg;
    atls_trust *trust = NULL;
    atls_identity *id = NULL;
    atls_conn *c = NULL;
    atls_io io;
    atls_info info;
    FILE *rf;
    if (argc < 2) return 2;
    server = !strcmp(argv[1], "server");
    for (i = 2; i + 1 < argc || (i < argc && argv[i][0] == '-'); i++) {
        const char *o = argv[i], *v = i + 1 < argc ? argv[i + 1] : "";
        if (!strcmp(o, "--host")) host = v, i++;
        else if (!strcmp(o, "--ca")) ca = v, i++;
        else if (!strcmp(o, "--cert")) cert = v, i++;
        else if (!strcmp(o, "--key")) key = v, i++;
        else if (!strcmp(o, "--groups")) groups = v, i++;
        else if (!strcmp(o, "--shares")) shares = (size_t)atoi(v), i++;
        else if (!strcmp(o, "--ciphers")) ciphers = v, i++;
        else if (!strcmp(o, "--alpn")) alpn = argv[++i];
        else if (!strcmp(o, "--lines")) lines = atoi(v), i++;
        else if (!strcmp(o, "--time")) now = atoll(v), i++;
        else if (!strcmp(o, "--report")) report = v, i++;
        else if (!strcmp(o, "--verify-client")) verify_client = 1;
        else if (!strcmp(o, "--no-verify")) no_verify = 1;
        else if (!strcmp(o, "--key-update")) key_update = 1;
        else if (!strcmp(o, "--rev")) rev = 1;
        else return 2;
    }
    if (!report) return 2;
#if defined(_WIN32)
    _setmode(0, _O_BINARY);
    _setmode(1, _O_BINARY);
#endif
    atls_config_init(&cfg);
    if (ca) {
        size_t n, added;
        char *pem = slurp(ca, &n);
        if (!pem || atls_trust_new(&trust) || atls_trust_add_pem(trust, pem, n, &added)) rc = -100;
        free(pem);
        cfg.trust = trust;
    }
    if (cert && key && !rc) {
        size_t cn, kn;
        char *cp = slurp(cert, &cn), *kp = slurp(key, &kn);
        if (!cp || !kp || atls_identity_new_pem(&id, cp, cn, kp, kn)) rc = -101;
        free(cp), free(kp);
        cfg.identity = id;
    }
    if (groups) cfg.groups = g, cfg.n_groups = split16(groups, g, 3, 1);
    if (ciphers) cfg.ciphers = cs, cfg.n_ciphers = split16(ciphers, cs, 3, 0);
    if (alpn) cfg.alpn = alpns, cfg.n_alpn = split_str(alpn, alpns, 8);
    cfg.key_shares = shares;
    cfg.now = now;
    if (verify_client) cfg.verify = ATLS_VERIFY_CLIENT;
    if (no_verify) cfg.verify = ATLS_VERIFY_NONE;
    if (!rc) rc = server ? atls_conn_new_server(&c, &cfg) : atls_conn_new_client(&c, &cfg, host);
    io.read = io_read, io.write = io_write, io.ctx = NULL;
    if (!rc) rc = atls_handshake(c, &io);
    if (!rc && !server) {
        for (i = 1; i <= lines && !rc; i++) {
            size_t n = (size_t)sprintf(line, "acuens line %d\n", i), got;
            if ((rc = atls_io_write(c, &io, line, n)) != 0) break;
            accn = 0;
            while (!rc && (!accn || acc[accn - 1] != '\n')) {
                rc = atls_io_read(c, &io, acc + accn, sizeof acc - 1 - accn, &got);
                accn += got;
                if (accn >= sizeof acc - 1) rc = -102;
            }
            if (rc) break;
            if (rev) { /* "acuens line 1\n" comes back as "1 enil sneuca\n" */
                reverse(line, n - 1);
                if (accn != n || memcmp(acc, line, n)) rc = -103;
            }
            done_lines++;
            if (i == 1 && key_update && !rc) rc = atls_key_update(c, 1);
        }
        if (!rc) {
            size_t got;
            int r;
            atls_io_close(c, &io);
            do r = atls_io_read(c, &io, acc, sizeof acc, &got);
            while (r == ATLS_OK);
            if (r != ATLS_CLOSED && r != ATLS_ERR_PROTOCOL) rc = r; /* a peer may just drop the connection after close_notify */
        }
    } else if (!rc) {
        for (;;) { /* echo every line reversed until close_notify */
            size_t got, k;
            int r = atls_io_read(c, &io, acc + accn, sizeof acc - accn, &got);
            if (r == ATLS_CLOSED) break;
            if (r) {
                rc = r;
                break;
            }
            accn += got;
            for (;;) {
                char *nl = (char *)memchr(acc, '\n', accn);
                if (!nl) break;
                k = (size_t)(nl - acc);
                memcpy(line, acc, k + 1);
                reverse(line, k);
                if ((rc = atls_io_write(c, &io, line, k + 1)) != 0) break;
                memmove(acc, acc + k + 1, accn - k - 1);
                accn -= k + 1;
                done_lines++;
            }
            if (rc) break;
            if (accn == sizeof acc) {
                rc = -102;
                break;
            }
        }
        if (!rc) atls_io_close(c, &io);
    }
    memset(&info, 0, sizeof info);
    if (c) atls_negotiated_info(c, &info);
    rf = fopen(report, "wb");
    if (rf) {
        fprintf(rf,
                "{\"ok\":%s,\"rc\":%d,\"error\":\"%s\",\"reason\":\"%s\",\"cipher\":%u,\"group\":%u,\"sig_scheme\":%u,\"hrr\":%d,\"alpn\":\"%s\","
                "\"tickets\":%u,\"ku_sent\":%u,\"ku_rcvd\":%u,\"verified\":%d,\"client_auth\":%d,\"lines\":%d,\"peer_certs\":%u,\"sni\":\"%s\","
                "\"alert_sent\":%d,\"alert_received\":%d}\n",
                rc ? "false" : "true", rc, atls_strerror(rc), c ? atls_conn_error(c) : "", info.cipher, info.group, info.sig_scheme, info.hrr,
                info.alpn, info.tickets, info.key_updates_sent, info.key_updates_received, info.peer_verified, info.client_auth, done_lines,
                (unsigned)info.peer_certs, info.sni, info.alert_sent, info.alert_received);
        fclose(rf);
    }
    atls_conn_free(c);
    atls_identity_free(id);
    atls_trust_free(trust);
    return rc ? 1 : 0;
}
