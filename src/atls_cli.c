/*
 * atls_cli.c - acuens-tls, the command line: hash, keygen, inspect-cert, verify-cert, loopback,
 * --selftest, --bench, --version, --help. It opens no socket: loopback runs a client and a
 * server in memory. All but --version and --help take --json, anywhere on the line: exactly
 * one RFC 8259 object on stdout ("schema": "acuens-tls/1", "version", "command", "ok"), errors
 * too, and nothing on stderr. Exit status: 0 success, 1 a file, certificate or runtime error,
 * 2 bad arguments. An option given twice, an option of another command, a value that starts
 * with "-", a number that is not a whole decimal in its range, a missing or extra argument:
 * exit 2. After "--" every argument is a path. Windows: UTF-8 arguments through wmain, UTF-8
 * output, LF line ends.
 */
#include "atls_internal.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#endif

#define MAX_FILE (16u << 20)

/* ------------------------------------------------------------------ output */

typedef struct out {
    char *p;
    size_t n, cap;
    int oom, json, secret; /* json: head() written (cmd names the command); secret: keys inside, wiped */
    const char *cmd;
} out;

static void put(out *o, const char *s, size_t n) {
    if (o->oom) return;
    if (o->n + n + 1 > o->cap) {
        size_t cap = o->cap ? o->cap : 4096;
        char *q;
        while (cap < o->n + n + 1) cap *= 2;
        if (o->secret) { /* never realloc: the old block would keep a copy of the keys */
            if (!(q = (char *)malloc(cap))) {
                o->oom = 1;
                return;
            }
            if (o->p) {
                atls_cpy(q, o->p, o->n + 1);
                atls_wipe(o->p, o->cap);
                free(o->p);
            }
        } else if (!(q = (char *)realloc(o->p, cap))) {
            o->oom = 1;
            return;
        }
        o->p = q, o->cap = cap;
    }
    atls_cpy(o->p + o->n, s, n);
    o->n += n;
    o->p[o->n] = 0;
}

static void puts_(out *o, const char *s) { put(o, s, strlen(s)); }

static void putf(out *o, const char *fmt, ...) {
    char b[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) put(o, b, (size_t)n < sizeof b ? (size_t)n : sizeof b - 1);
}

/* the length of a valid UTF-8 sequence at s, 0 when it is not one */
static size_t utf8_len(const unsigned char *s, size_t n) {
    unsigned c = s[0], k, i, v;
    if (c < 0x80) return 1;
    if (c >= 0xc2 && c <= 0xdf) k = 2, v = c & 0x1f;
    else if (c >= 0xe0 && c <= 0xef) k = 3, v = c & 0x0f;
    else if (c >= 0xf0 && c <= 0xf4) k = 4, v = c & 0x07;
    else return 0;
    if (n < k) return 0;
    for (i = 1; i < k; i++) {
        if ((s[i] & 0xc0) != 0x80) return 0;
        v = v << 6 | (s[i] & 0x3f);
    }
    if ((k == 3 && v < 0x800) || (k == 4 && (v < 0x10000 || v > 0x10ffff)) || (v >= 0xd800 && v < 0xe000)) return 0;
    return k;
}

/* text as whole UTF-8 (bad bytes become '?'), cut after max bytes at a character with "..." */
static void put_text(out *o, const char *s, size_t max, int json) {
    const unsigned char *p = (const unsigned char *)s;
    size_t n = strlen(s), i = 0, used = 0;
    while (i < n) {
        size_t k = utf8_len(p + i, n - i);
        if (used + (k ? k : 1) > max) {
            put(o, "...", 3);
            return;
        }
        if (!k) {
            put(o, "?", 1), i++, used++;
            continue;
        }
        if (json && (p[i] == '"' || p[i] == '\\')) {
            char e[2] = {'\\', (char)p[i]};
            put(o, e, 2);
        } else if (p[i] < 0x20 || p[i] == 0x7f) {
            if (json) putf(o, "\\u%04x", p[i]);
            else put(o, "?", 1);
        } else {
            put(o, s + i, k);
        }
        i += k, used += k;
    }
}

static void jstr(out *o, const char *s) {
    put(o, "\"", 1);
    put_text(o, s, 4096, 1);
    put(o, "\"", 1);
}

static void head(out *o, const char *cmd) {
    o->json = 1, o->cmd = cmd;
    puts_(o, "{\"schema\":\"" ATLS_SCHEMA "\",\"version\":\"" ATLS_VERSION "\",\"command\":");
    jstr(o, cmd);
}

/* out of memory under --json: one JSON object from literals, no heap; nothing on stderr */
static void oom_json(const char *cmd) {
    const char *s = cmd ? cmd : "";
    fputs("{\"schema\":\"" ATLS_SCHEMA "\",\"version\":\"" ATLS_VERSION "\",\"command\":\"", stdout);
    for (; *s; s++) fputc(*s >= 0x20 && *s < 0x7f && *s != '"' && *s != '\\' ? *s : '?', stdout);
    fputs("\",\"ok\":false,\"error\":\"out of memory\"}\n", stdout);
}

static int flush(out *o, FILE *f) {
    int rc = 0;
    if (o->oom) {
        if (o->json) oom_json(o->cmd), f = stdout;
        else fputs("acuens-tls: out of memory\n", stderr);
        rc = 1;
    } else if (o->n && fwrite(o->p, 1, o->n, f) != o->n) {
        rc = 1;
    }
    fflush(f);
    if (o->p && o->secret) atls_wipe(o->p, o->cap);
    free(o->p);
    memset(o, 0, sizeof *o);
    return rc;
}

static int fail(int code, int json, const char *cmd, const char *msg) {
    out o;
    memset(&o, 0, sizeof o);
    if (json) {
        head(&o, cmd);
        puts_(&o, ",\"ok\":false,\"error\":");
        jstr(&o, msg);
        puts_(&o, "}\n");
        flush(&o, stdout);
    } else {
        puts_(&o, "acuens-tls: ");
        put_text(&o, msg, 4096, 0);
        puts_(&o, "\n");
        flush(&o, stderr);
    }
    return code;
}

/* "reason: path", the path whole UTF-8 and at most 300 bytes */
static void why_path(char *buf, size_t cap, const char *reason, const char *path) {
    out o;
    memset(&o, 0, sizeof o);
    puts_(&o, reason);
    puts_(&o, ": ");
    put_text(&o, path, 300, 0);
    snprintf(buf, cap, "%s", o.oom ? reason : o.p);
    free(o.p);
}

/* ------------------------------------------------------------------ files */

static FILE *open_file(const char *path) {
#if defined(_WIN32)
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    wchar_t *w;
    FILE *f;
    if (n <= 0) {
        errno = ENOENT;
        return NULL;
    }
    if (!(w = (wchar_t *)malloc((size_t)n * sizeof *w))) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n);
    f = _wfopen(w, L"rb");
    free(w);
    return f;
#else
    return fopen(path, "rb");
#endif
}

static const char *errno_reason(int e) {
    switch (e) {
    case ENOENT: return "cannot open (not found)";
    case EACCES: return "cannot open (permission denied)";
#ifdef EISDIR
    case EISDIR: return "cannot open (a directory)";
#endif
    default: return "cannot open";
    }
}

/* the whole file, at most 16 MiB, NUL-terminated */
static int read_file(const char *path, char **data, size_t *len, char *err, size_t cap) {
    FILE *f = open_file(path);
    size_t n = 0, sz = 65536;
    char *b;
    *data = 0, *len = 0;
    if (!f) return why_path(err, cap, errno_reason(errno), path), -1;
    if (!(b = (char *)malloc(sz + 1))) {
        fclose(f);
        return snprintf(err, cap, "out of memory"), -1;
    }
    for (;;) {
        size_t k = fread(b + n, 1, sz - n, f);
        n += k;
        if (n < sz) break;
        if (sz >= MAX_FILE) {
            free(b), fclose(f);
            return why_path(err, cap, "too large (over 16 MiB)", path), -1;
        } else {
            char *nb = (char *)realloc(b, sz * 2 + 1);
            if (!nb) {
                free(b), fclose(f);
                return snprintf(err, cap, "out of memory"), -1;
            }
            b = nb, sz *= 2;
        }
    }
    if (ferror(f)) {
        free(b), fclose(f);
        return why_path(err, cap, "cannot read (a directory or a device?)", path), -1;
    }
    fclose(f);
    b[n] = 0;
    *data = b, *len = n;
    return 0;
}

/* ------------------------------------------------------------------ arguments */

static const char CMDS[] = "hash\0keygen\0inspect-cert\0verify-cert\0loopback\0--selftest\0--bench\0";
enum { C_HASH, C_KEYGEN, C_INSPECT, C_VERIFY, C_LOOP, C_SELF, C_BENCH, NCMD };
static const char NPOS[NCMD] = {2, 1, 1, 1, 0, 0, 0};
static const char ONAMES[] = "--ca\0--host\0--time\0--group\0--cipher\0--hrr\0--key-update\0--bytes\0";
enum { F_CA, F_HOST, F_TIME, F_GROUP, F_CIPHER, F_HRR, F_KU, F_BYTES, NSLOT };
enum { K_FLAG, K_STR, K_NUM };
enum { VE = 1 << C_VERIFY, LO = 1 << C_LOOP };
static const uint8_t OPTS[NSLOT][2] = {{VE, K_STR}, {VE, K_STR}, {VE, K_NUM}, {LO, K_STR}, {LO, K_STR}, {LO, K_FLAG}, {LO, K_FLAG}, {LO, K_NUM}};
static const int64_t HI[NSLOT] = {0, 0, 253402300799ll, 0, 0, 0, 0, 1073741824ll};

typedef struct args {
    const char *cmd, *pos[2], *str[NSLOT];
    int ci, npos, json, set[NSLOT];
    int64_t num[NSLOT];
} args;

static int find(const char *names, const char *s) {
    int k = 0;
    for (; *names && strcmp(s, names); k++) names += strlen(names) + 1;
    return k;
}

static int whole(const char *s, int64_t *v) { /* digits only: no sign, space, exponent or hex */
    int64_t x = 0;
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || x > (INT64_MAX - 9) / 10) return 0;
        x = x * 10 + (*s - '0');
    }
    *v = x;
    return 1;
}

static void usage(FILE *f) {
    fputs("acuens-tls " ATLS_VERSION " - cryptography, X.509 and TLS 1.3 in pure C99 (no socket)\n\n"
          "usage:\n"
          "  acuens-tls hash sha256|sha384|sha512|sha3-256 FILE|-\n"
          "  acuens-tls keygen ed25519|x25519|mlkem768\n"
          "  acuens-tls inspect-cert CERT.pem|CERT.der\n"
          "  acuens-tls verify-cert CHAIN.pem --ca ROOTS.pem [--host NAME|IP] [--time UNIX-SECONDS]\n"
          "  acuens-tls loopback [--group x25519mlkem768|x25519|p256] [--cipher aes128|aes256|chacha20]\n"
          "             [--hrr] [--key-update] [--bytes N]\n"
          "  acuens-tls --selftest\n"
          "  acuens-tls --bench\n"
          "  acuens-tls --version | --help\n\n"
          "loopback runs a TLS 1.3 client and server in memory (a three-certificate chain, verified),\n"
          "N bytes each way (default 1048576, at most 1073741824).\n"
          "All but --version and --help take --json (one JSON object on stdout, errors too).\n"
          "A value never starts with \"-\"; after \"--\" every argument is a path.\n"
          "Exit status: 0 success, 1 error, 2 bad arguments.\n",
          f);
}

static int parse(int argc, char **argv, args *a, char *err, size_t cap) {
    int i, k, dd = 0;
    memset(a, 0, sizeof *a);
    a->ci = -1;
    for (i = 1; i < argc; i++) {
        const char *s = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!dd && !strcmp(s, "--json")) {
            if (a->json) return snprintf(err, cap, "option given twice: --json"), -1;
            a->json = 1;
            continue;
        }
        if (!a->cmd) {
            if ((a->ci = find(CMDS, s)) == NCMD) {
                a->ci = -1;
                return why_path(err, cap, "unknown command", s), -1;
            }
            a->cmd = s;
            continue;
        }
        if (!dd && !strcmp(s, "--")) {
            dd = 1;
            continue;
        }
        if (dd || s[0] != '-' || !s[1]) { /* a positional argument ("-" alone is one: stdin) */
            if (a->npos < 2) a->pos[a->npos] = s;
            a->npos++;
            continue;
        }
        if ((k = find(ONAMES, s)) == NSLOT) return why_path(err, cap, "unknown option", s), -1;
        if (!((OPTS[k][0] >> a->ci) & 1)) return snprintf(err, cap, "option not valid for %s: %s", a->cmd, s), -1;
        if (a->set[k]) return snprintf(err, cap, "option given twice: %s", s), -1;
        a->set[k] = 1;
        if (OPTS[k][1] == K_FLAG) continue;
        if (!v || v[0] == '-' || !v[0]) return snprintf(err, cap, "missing value for %s (a value never starts with \"-\")", s), -1;
        i++;
        if (OPTS[k][1] == K_STR) {
            a->str[k] = v;
        } else if (!whole(v, &a->num[k]) || a->num[k] > HI[k]) {
            char t[64];
            snprintf(t, sizeof t, "bad value for %s (a whole number, 0 to %lld)", s, (long long)HI[k]);
            return why_path(err, cap, t, v), -1;
        }
    }
    if (!a->cmd) return snprintf(err, cap, "no command (try --help)"), -1;
    if (a->npos != NPOS[a->ci])
        return snprintf(err, cap, "wrong number of arguments for %s: %d, want %d (see --help)", a->cmd, a->npos, (int)NPOS[a->ci]), -1;
    if (a->ci == C_HASH && strcmp(a->pos[0], "sha256") && strcmp(a->pos[0], "sha384") && strcmp(a->pos[0], "sha512") &&
        strcmp(a->pos[0], "sha3-256"))
        return why_path(err, cap, "bad algorithm for hash (sha256, sha384, sha512 or sha3-256)", a->pos[0]), -1;
    if (a->ci == C_KEYGEN && strcmp(a->pos[0], "ed25519") && strcmp(a->pos[0], "x25519") && strcmp(a->pos[0], "mlkem768"))
        return why_path(err, cap, "bad algorithm for keygen (ed25519, x25519 or mlkem768)", a->pos[0]), -1;
    if (a->ci == C_VERIFY && !a->set[F_CA]) return snprintf(err, cap, "verify-cert needs --ca ROOTS.pem"), -1;
    if (a->set[F_HOST]) {
        const char *h = a->str[F_HOST];
        size_t n = strlen(h), j;
        for (j = 0; j < n; j++)
            if ((unsigned char)h[j] < 0x21 || (unsigned char)h[j] > 0x7e) break;
        if (j < n || n > 253) return why_path(err, cap, "bad value for --host (an ASCII host name or IP address)", h), -1;
    }
    if (a->set[F_GROUP] && strcmp(a->str[F_GROUP], "x25519mlkem768") && strcmp(a->str[F_GROUP], "x25519") && strcmp(a->str[F_GROUP], "p256"))
        return why_path(err, cap, "bad value for --group (x25519mlkem768, x25519 or p256)", a->str[F_GROUP]), -1;
    if (a->set[F_CIPHER] && strcmp(a->str[F_CIPHER], "aes128") && strcmp(a->str[F_CIPHER], "aes256") && strcmp(a->str[F_CIPHER], "chacha20"))
        return why_path(err, cap, "bad value for --cipher (aes128, aes256 or chacha20)", a->str[F_CIPHER]), -1;
    return 0;
}

/* ------------------------------------------------------------------ hash, keygen */

/* a hex digit with no table and no branch: keys go through here */
static char hex_nibble(unsigned v) {
    unsigned gt9 = (9u - v) >> 31;
    return (char)('0' + v + gt9 * ('a' - '0' - 10u));
}

static void hex(out *o, const uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        char t[2];
        t[0] = hex_nibble(p[i] >> 4), t[1] = hex_nibble(p[i] & 15u);
        put(o, t, 2);
    }
}

static int cmd_hash(const args *a) {
    const char *alg = a->pos[0], *path = a->pos[1];
    int id = !strcmp(alg, "sha256") ? ATLS_SHA256 : !strcmp(alg, "sha384") ? ATLS_SHA384 : !strcmp(alg, "sha512") ? ATLS_SHA512 : ATLS_SHA3_256;
    atls_hash_ctx h;
    uint8_t d[64];
    static uint8_t buf[1 << 16];
    uint64_t total = 0;
    char err[400];
    FILE *f;
    out o;
    if (!strcmp(path, "-")) {
#if defined(_WIN32)
        _setmode(_fileno(stdin), _O_BINARY);
#endif
        f = stdin;
    } else if (!(f = open_file(path))) {
        why_path(err, sizeof err, errno_reason(errno), path);
        return fail(1, a->json, "hash", err);
    }
    atls_hash_init(&h, id);
    for (;;) {
        size_t k = fread(buf, 1, sizeof buf, f);
        atls_hash_update(&h, buf, k);
        total += k;
        if (k < sizeof buf) break;
    }
    if (ferror(f)) {
        if (f != stdin) fclose(f);
        why_path(err, sizeof err, "cannot read (a directory or a device?)", path);
        return fail(1, a->json, "hash", err);
    }
    if (f != stdin) fclose(f);
    atls_hash_final(&h, d);
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "hash");
        puts_(&o, ",\"ok\":true,\"algorithm\":");
        jstr(&o, alg);
        puts_(&o, ",\"file\":");
        jstr(&o, path);
        putf(&o, ",\"bytes\":%llu,\"digest\":\"", (unsigned long long)total);
        hex(&o, d, atls_hash_len(id));
        puts_(&o, "\"}\n");
    } else {
        hex(&o, d, atls_hash_len(id));
        puts_(&o, "  ");
        put_text(&o, path, 4096, 0);
        puts_(&o, "\n");
    }
    return flush(&o, stdout);
}

static int cmd_keygen(const args *a) {
    static uint8_t pub[ATLS_MLKEM768_EK], priv[ATLS_MLKEM768_DK];
    uint8_t seed[64];
    const char *alg = a->pos[0];
    size_t pl, sl, kl = 0;
    int rc;
    out o;
    if (!strcmp(alg, "ed25519")) {
        rc = atls_ed25519_keygen(pub, priv), pl = 32, sl = 32;
    } else if (!strcmp(alg, "x25519")) {
        rc = atls_x25519_keygen(priv, pub), pl = 32, sl = 32;
    } else {
        rc = atls_random(seed, 64), pl = ATLS_MLKEM768_EK, sl = ATLS_MLKEM768_DK, kl = 64;
        if (!rc) atls_mlkem768_keygen_internal(pub, priv, seed, seed + 32);
    }
    if (rc) {
        atls_wipe(priv, sizeof priv), atls_wipe(seed, sizeof seed);
        return fail(1, a->json, "keygen", atls_strerror(rc));
    }
    memset(&o, 0, sizeof o);
    o.secret = 1;
    if (a->json) {
        head(&o, "keygen");
        puts_(&o, ",\"ok\":true,\"algorithm\":");
        jstr(&o, alg);
        puts_(&o, ",\"public_key\":\"");
        hex(&o, pub, pl);
        puts_(&o, "\",\"private_key\":\"");
        hex(&o, priv, sl);
        if (kl) {
            puts_(&o, "\",\"seed\":\"");
            hex(&o, seed, kl);
        }
        puts_(&o, "\"}\n");
    } else {
        puts_(&o, "algorithm: ");
        puts_(&o, alg);
        puts_(&o, "\npublic_key: ");
        hex(&o, pub, pl);
        puts_(&o, "\nprivate_key: ");
        hex(&o, priv, sl);
        if (kl) {
            puts_(&o, "\nseed (d || z): ");
            hex(&o, seed, kl);
        }
        puts_(&o, "\n");
    }
    atls_wipe(priv, sizeof priv), atls_wipe(seed, sizeof seed);
    return flush(&o, stdout);
}

/* ------------------------------------------------------------------ certificates */

static void utc(char *b, size_t cap, int64_t t) {
    int64_t days = t / 86400, sec = t % 86400, z, era, doe, yoe, y, doy, mp, d, m;
    if (sec < 0) sec += 86400, days--;
    z = days + 719468;
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
    snprintf(b, cap, "%04d-%02d-%02dT%02d:%02d:%02dZ", (int)y, (int)m, (int)d, (int)(sec / 3600), (int)(sec / 60 % 60), (int)(sec % 60));
}

static const char *key_name(int t) {
    return t == ATLS_KEY_RSA ? "rsa" : t == ATLS_KEY_P256 ? "ec-p256" : t == ATLS_KEY_P384 ? "ec-p384" : t == ATLS_KEY_ED25519 ? "ed25519" : "unknown";
}

static const char *sig_name(const atls_x509_info *i) {
    static const char *const n[] = {"unknown", "sha256WithRSAEncryption", "sha384WithRSAEncryption", "sha512WithRSAEncryption",
                                    "rsassa-pss-sha256", "rsassa-pss-sha384", "rsassa-pss-sha512", "ecdsa-with-SHA256",
                                    "ecdsa-with-SHA384", "ecdsa-with-SHA512", "Ed25519"};
    if (i->sig_weak) return "weak (SHA-1, MD5 or MD2)";
    return i->sig_alg >= 0 && i->sig_alg <= 10 ? n[i->sig_alg] : "unknown";
}

static void list(out *o, int json, const char *const *names, unsigned bits, unsigned n) {
    unsigned i, first = 1;
    for (i = 0; i < n; i++) {
        if (!((bits >> i) & 1)) continue;
        if (!first) puts_(o, json ? "," : ", ");
        if (json) jstr(o, names[i]);
        else puts_(o, names[i]);
        first = 0;
    }
}

static void cert_text(out *o, const atls_cert *c, int json) {
    static const char *const ku[] = {"encipherOnly", "cRLSign", "keyCertSign", "keyAgreement", "dataEncipherment", "keyEncipherment",
                                     "nonRepudiation", "digitalSignature", "decipherOnly"};
    static const char *const eku[] = {"serverAuth", "clientAuth", "anyExtendedKeyUsage", "other"};
    atls_x509_info i;
    char name[2048], nb[32], na[32];
    size_t k;
    unsigned kubits;
    atls_x509_get_info(c, &i);
    kubits = (i.key_usage & 0xff) | ((i.key_usage >> 15) & 1) << 8; /* decipherOnly is bit 8 (the second byte's top bit) */
    utc(nb, sizeof nb, i.not_before), utc(na, sizeof na, i.not_after);
    if (json) {
        putf(o, "{\"version\":%d,\"serial\":\"", i.version);
        hex(o, i.serial, i.serial_len);
        puts_(o, "\",\"subject\":");
        atls_x509_name(c, 0, name, sizeof name);
        jstr(o, name);
        puts_(o, ",\"issuer\":");
        atls_x509_name(c, 1, name, sizeof name);
        jstr(o, name);
        putf(o, ",\"not_before\":%lld,\"not_after\":%lld,\"not_before_utc\":\"%s\",\"not_after_utc\":\"%s\",\"key_type\":\"%s\",\"key_bits\":%d,",
             (long long)i.not_before, (long long)i.not_after, nb, na, key_name(i.key_type), i.key_bits);
        puts_(o, "\"signature_algorithm\":");
        jstr(o, sig_name(&i));
        putf(o, ",\"is_ca\":%s,\"path_len\":", i.is_ca ? "true" : "false");
        if (i.path_len >= 0) putf(o, "%d", i.path_len);
        else puts_(o, "null");
        puts_(o, ",\"key_usage\":");
        if (i.has_key_usage) {
            puts_(o, "[");
            list(o, 1, ku, kubits, 9);
            puts_(o, "]");
        } else {
            puts_(o, "null");
        }
        puts_(o, ",\"extended_key_usage\":");
        if (i.has_ext_key_usage) {
            puts_(o, "[");
            list(o, 1, eku, i.ext_key_usage, 4);
            puts_(o, "]");
        } else {
            puts_(o, "null");
        }
        puts_(o, ",\"subject_alt_names\":[");
        for (k = 0; k < i.n_san; k++) {
            int type;
            atls_x509_san(c, k, &type, name, sizeof name);
            puts_(o, k ? ",{\"type\":" : "{\"type\":");
            jstr(o, type == ATLS_SAN_DNS ? "dns" : "ip");
            puts_(o, ",\"value\":");
            jstr(o, name);
            puts_(o, "}");
        }
        puts_(o, "],\"subject_key_id\":");
        if (i.ski) {
            puts_(o, "\"");
            hex(o, i.ski, i.ski_len);
            puts_(o, "\"");
        } else {
            puts_(o, "null");
        }
        puts_(o, ",\"authority_key_id\":");
        if (i.aki) {
            puts_(o, "\"");
            hex(o, i.aki, i.aki_len);
            puts_(o, "\"");
        } else {
            puts_(o, "null");
        }
        putf(o, ",\"self_issued\":%s,\"sha256\":\"", i.self_issued ? "true" : "false");
        hex(o, i.sha256, 32);
        puts_(o, "\"}");
        return;
    }
    atls_x509_name(c, 0, name, sizeof name);
    puts_(o, "subject:     ");
    put_text(o, name, 4096, 0);
    atls_x509_name(c, 1, name, sizeof name);
    puts_(o, "\nissuer:      ");
    put_text(o, name, 4096, 0);
    puts_(o, "\nserial:      ");
    hex(o, i.serial, i.serial_len);
    putf(o, "\nvalidity:    %s to %s\nkey:         %s, %d bits\nsignature:   %s\n", nb, na, key_name(i.key_type), i.key_bits, sig_name(&i));
    if (i.is_ca) {
        if (i.path_len >= 0) putf(o, "ca:          yes, path length %d\n", i.path_len);
        else puts_(o, "ca:          yes\n");
    }
    if (i.has_key_usage) {
        puts_(o, "key usage:   ");
        list(o, 0, ku, kubits, 9);
        puts_(o, "\n");
    }
    if (i.has_ext_key_usage) {
        puts_(o, "ext. usage:  ");
        list(o, 0, eku, i.ext_key_usage, 4);
        puts_(o, "\n");
    }
    for (k = 0; k < i.n_san; k++) {
        int type;
        atls_x509_san(c, k, &type, name, sizeof name);
        puts_(o, type == ATLS_SAN_DNS ? "dns:         " : "ip:          ");
        put_text(o, name, 4096, 0);
        puts_(o, "\n");
    }
    puts_(o, "sha256:      ");
    hex(o, i.sha256, 32);
    puts_(o, "\n");
}

/* every certificate of a PEM file, or one DER certificate */
static int load_certs(const char *path, atls_cert ***list, size_t *n, int *pem, char *err, size_t cap) {
    char *data;
    size_t len;
    int rc;
    if (read_file(path, &data, &len, err, cap)) return -1;
    *pem = strstr(data, "-----BEGIN ") != NULL;
    if (*pem) {
        rc = atls_x509_parse_pem(list, n, data, len);
    } else {
        atls_cert *c;
        rc = len ? atls_x509_parse(&c, (const uint8_t *)data, len) : ATLS_ERR_DECODE;
        if (!rc) {
            if (!(*list = (atls_cert **)malloc(sizeof **list))) {
                atls_x509_free(c);
                rc = ATLS_ERR_NOMEM;
            } else {
                (*list)[0] = c, *n = 1;
            }
        }
        if (rc && *list == 0) *n = 0;
    }
    free(data);
    if (rc) {
        char t[120];
        snprintf(t, sizeof t, "not a certificate this tool reads (%s)", atls_strerror(rc));
        why_path(err, cap, t, path);
        return -1;
    }
    return 0;
}

static void free_certs(atls_cert **list, size_t n, int pem) {
    if (pem) {
        atls_x509_free_list(list, n);
    } else if (list) {
        atls_x509_free(list[0]);
        free(list);
    }
}

static int cmd_inspect(const args *a) {
    atls_cert **list = 0;
    size_t n = 0, i;
    int pem = 0;
    char err[512];
    out o;
    if (load_certs(a->pos[0], &list, &n, &pem, err, sizeof err)) return fail(1, a->json, "inspect-cert", err);
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "inspect-cert");
        puts_(&o, ",\"ok\":true,\"file\":");
        jstr(&o, a->pos[0]);
        putf(&o, ",\"format\":\"%s\",\"count\":%u,\"certificates\":[", pem ? "pem" : "der", (unsigned)n);
        for (i = 0; i < n; i++) {
            if (i) puts_(&o, ",");
            cert_text(&o, list[i], 1);
        }
        puts_(&o, "]}\n");
    } else {
        for (i = 0; i < n; i++) {
            if (n > 1) putf(&o, "%scertificate %u of %u\n", i ? "\n" : "", (unsigned)i + 1, (unsigned)n);
            cert_text(&o, list[i], 0);
        }
    }
    free_certs(list, n, pem);
    return flush(&o, stdout);
}

static int cmd_verify(const args *a) {
    atls_cert **chain = 0;
    atls_trust *t = 0;
    atls_verify_result vr;
    size_t n = 0, added = 0, i;
    int pem = 0, rc;
    int64_t now = a->set[F_TIME] ? a->num[F_TIME] : atls_os_time();
    char err[512], name[2048], *roots;
    size_t rlen;
    out o;
    if (load_certs(a->pos[0], &chain, &n, &pem, err, sizeof err)) return fail(1, a->json, "verify-cert", err);
    if (n > ATLS_MAX_CHAIN) {
        free_certs(chain, n, pem);
        why_path(err, sizeof err, "more than 10 certificates", a->pos[0]);
        return fail(1, a->json, "verify-cert", err);
    }
    if (read_file(a->str[F_CA], &roots, &rlen, err, sizeof err)) {
        free_certs(chain, n, pem);
        return fail(1, a->json, "verify-cert", err);
    }
    if ((rc = atls_trust_new(&t)) == ATLS_OK) {
        if (strstr(roots, "-----BEGIN ")) rc = atls_trust_add_pem(t, roots, rlen, &added);
        else if ((rc = rlen ? atls_trust_add_der(t, (const uint8_t *)roots, rlen) : ATLS_ERR_DECODE) == ATLS_OK) added = 1;
    }
    free(roots);
    if (rc || !added) {
        char why[120];
        atls_trust_free(t);
        free_certs(chain, n, pem);
        snprintf(why, sizeof why, "no usable root certificate (%s)", atls_strerror(rc ? rc : ATLS_ERR_DECODE));
        why_path(err, sizeof err, why, a->str[F_CA]);
        return fail(1, a->json, "verify-cert", err);
    }
    rc = atls_x509_verify_chain(t, chain, n, a->set[F_HOST] ? a->str[F_HOST] : NULL, now, ATLS_PURPOSE_SERVER, &vr);
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "verify-cert");
        putf(&o, ",\"ok\":%s,\"chain\":", rc ? "false" : "true");
        jstr(&o, a->pos[0]);
        puts_(&o, ",\"ca\":");
        jstr(&o, a->str[F_CA]);
        puts_(&o, ",\"host\":");
        if (a->set[F_HOST]) jstr(&o, a->str[F_HOST]);
        else puts_(&o, "null");
        putf(&o, ",\"time\":%lld,\"certificates\":%u,\"roots\":%u,\"verified\":%s", (long long)now, (unsigned)n, (unsigned)added, rc ? "false" : "true");
        if (rc) {
            puts_(&o, ",\"error\":");
            jstr(&o, atls_strerror(rc));
            putf(&o, ",\"error_index\":%d", vr.error_index);
        } else {
            puts_(&o, ",\"path\":[");
            for (i = 0; i < vr.depth; i++) {
                const atls_cert *c = vr.path[i] == (size_t)-1 ? vr.anchor : chain[vr.path[i]];
                if (i) puts_(&o, ",");
                atls_x509_name(c, 0, name, sizeof name);
                jstr(&o, name);
            }
            puts_(&o, "]");
        }
        puts_(&o, "}\n");
    } else if (!rc) {
        putf(&o, "verified: %u certificate%s to a trust anchor (%u roots loaded)\n", (unsigned)vr.depth, vr.depth == 1 ? "" : "s", (unsigned)added);
        for (i = 0; i < vr.depth; i++) {
            const atls_cert *c = vr.path[i] == (size_t)-1 ? vr.anchor : chain[vr.path[i]];
            atls_x509_name(c, 0, name, sizeof name);
            putf(&o, "  %u. ", (unsigned)i + 1);
            put_text(&o, name, 4096, 0);
            puts_(&o, vr.path[i] == (size_t)-1 ? " (trust anchor)\n" : "\n");
        }
    }
    free_certs(chain, n, pem);
    atls_trust_free(t);
    if (rc && !a->json) {
        flush(&o, stdout);
        return fail(1, 0, "verify-cert", atls_strerror(rc));
    }
    return flush(&o, stdout) ? 1 : rc ? 1 : 0;
}

/* ------------------------------------------------------------------ loopback, self-test, bench */

static const char *group_name(unsigned g) { return g == ATLS_GROUP_X25519MLKEM768 ? "x25519mlkem768" : g == ATLS_GROUP_X25519 ? "x25519" : g == ATLS_GROUP_SECP256R1 ? "secp256r1" : "none"; }

static const char *suite_name(unsigned s) {
    return s == 0x1301 ? "TLS_AES_128_GCM_SHA256" : s == 0x1302 ? "TLS_AES_256_GCM_SHA384" : s == 0x1303 ? "TLS_CHACHA20_POLY1305_SHA256" : "none";
}

static const char *scheme_name(unsigned s) { return s == 0x0807 ? "ed25519" : s == 0x0403 ? "ecdsa_secp256r1_sha256" : "none"; }

static int cmd_loopback(const args *a) {
    atls_loop_opts lo;
    atls_loop_result r;
    out o;
    double hs, xs, mbs;
    memset(&lo, 0, sizeof lo);
    if (a->set[F_GROUP]) lo.group = !strcmp(a->str[F_GROUP], "x25519") ? ATLS_GROUP_X25519 : !strcmp(a->str[F_GROUP], "p256") ? ATLS_GROUP_SECP256R1 : ATLS_GROUP_X25519MLKEM768;
    if (a->set[F_CIPHER])
        lo.cipher = !strcmp(a->str[F_CIPHER], "aes256") ? ATLS_TLS_AES_256_GCM_SHA384 : !strcmp(a->str[F_CIPHER], "chacha20") ? ATLS_TLS_CHACHA20_POLY1305_SHA256 : ATLS_TLS_AES_128_GCM_SHA256;
    lo.hrr = a->set[F_HRR], lo.key_update = a->set[F_KU];
    lo.bytes = a->set[F_BYTES] ? (uint64_t)a->num[F_BYTES] : 1048576u;
    if (atls_loopback(&lo, &r)) return fail(1, a->json, "loopback", r.error);
    hs = (double)r.hs_ns / 1e6, xs = (double)r.xfer_ns / 1e6;
    mbs = r.xfer_ns ? 2.0 * (double)lo.bytes / 1e6 / ((double)r.xfer_ns / 1e9) : 0;
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "loopback");
        putf(&o, ",\"ok\":true,\"protocol\":\"TLS 1.3\",\"group\":\"%s\",\"cipher\":\"%s\",\"hrr\":%s,\"key_updates\":%u,", group_name(r.client.group),
             suite_name(r.client.cipher), r.client.hrr ? "true" : "false", (unsigned)r.client.key_updates_sent);
        putf(&o, "\"server_signature\":\"%s\",\"chain\":%u,\"peer_verified\":%s,\"alpn\":\"%s\",\"bytes_each_way\":%llu,", scheme_name(r.client.sig_scheme),
             (unsigned)r.chain_len, r.client.peer_verified ? "true" : "false", r.client.alpn, (unsigned long long)lo.bytes);
        putf(&o, "\"records_out\":%llu,\"records_in\":%llu,\"handshake_ms\":%.3f,\"transfer_ms\":%.3f,\"throughput_mb_s\":%.1f}\n",
             (unsigned long long)r.client.records_out, (unsigned long long)r.client.records_in, hs, xs, mbs);
    } else {
        putf(&o, "TLS 1.3 in memory: %s, %s%s, server signature %s, a %u-certificate chain verified, ALPN %s\n", group_name(r.client.group),
             suite_name(r.client.cipher), r.client.hrr ? " after HelloRetryRequest" : "", scheme_name(r.client.sig_scheme), (unsigned)r.chain_len,
             r.client.alpn);
        putf(&o, "handshake %.3f ms; %llu bytes each way in %.3f ms (%.1f MB/s), %u key update(s); close_notify both ways\n", hs,
             (unsigned long long)lo.bytes, xs, mbs, (unsigned)r.client.key_updates_sent);
    }
    return flush(&o, stdout);
}

static int cmd_selftest(const args *a) {
    static char rep[8192];
    int rc = atls_selftest(rep, sizeof rep);
    out o;
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "selftest");
        putf(&o, ",\"ok\":%s,\"report\":", rc ? "false" : "true");
        jstr(&o, rep);
        puts_(&o, "}\n");
    } else {
        puts_(&o, rep);
    }
    flush(&o, stdout);
    return rc ? 1 : 0;
}

static int cmd_bench(const args *a) {
    static const char *const keys[12] = {"sha256_mb_s", "aes128_gcm_mb_s", "aes256_gcm_mb_s", "chacha20_poly1305_mb_s", "x25519_ops_s",
                                         "ed25519_sign_s", "ed25519_verify_s", "p256_sign_s", "mlkem768_encaps_decaps_s", "tls_handshakes_s",
                                         "tls_mb_s", "p256_verify_s"};
    static char rep[4096];
    double v[12];
    int rc = atls_bench(rep, sizeof rep, v, 12), i;
    out o;
    if (rc) return fail(1, a->json, "bench", atls_strerror(rc));
    memset(&o, 0, sizeof o);
    if (a->json) {
        head(&o, "bench");
        puts_(&o, ",\"ok\":true");
        for (i = 0; i < 12; i++) putf(&o, ",\"%s\":%.1f", keys[i], v[i]);
        puts_(&o, ",\"report\":");
        jstr(&o, rep);
        puts_(&o, "}\n");
    } else {
        puts_(&o, rep);
    }
    return flush(&o, stdout);
}

/* ------------------------------------------------------------------ main */

/* 1 for --version / -V, 2 for --help / -h */
static int meta_flag(const char *s) {
    return !strcmp(s, "--version") || !strcmp(s, "-V") ? 1 : !strcmp(s, "--help") || !strcmp(s, "-h") ? 2 : 0;
}

static int run_main(int argc, char **argv) {
    args a;
    char err[600];
    int i, j = 0, meta = 0, n_meta = 0, n_json = 0, other = 0;
    /* --json anywhere before "--"; --version and --help first (after one --json, or with one
       after them): plain text. Anything else beside them is a bad argument (exit 2) */
    for (i = 1; i < argc && strcmp(argv[i], "--"); i++) j |= !strcmp(argv[i], "--json");
    for (i = 1; i < argc && !strcmp(argv[i], "--json"); i++) {}
    if (i < argc && meta_flag(argv[i])) {
        for (i = 1; i < argc; i++) {
            int k = meta_flag(argv[i]);
            if (k) meta = k, n_meta++;
            else if (!strcmp(argv[i], "--json")) n_json++;
            else other++;
        }
        if (n_meta > 1 || n_json > 1 || other) {
            if (!j) usage(stderr);
            return fail(2, j, "",
                        n_json > 1 ? "option given twice: --json"
                                   : "--help and --version take no other argument (one --json at most)");
        }
        if (meta == 1) fputs("acuens-tls " ATLS_VERSION "\n", stdout);
        else usage(stdout);
        return 0;
    }
    if (parse(argc, argv, &a, err, sizeof err)) {
        int ci = a.ci;
        const char *name = a.cmd;
        for (i = 1; ci < 0 && !a.cmd && i < argc && strcmp(argv[i], "--"); i++) /* an error before the command: the first one named */
            if (find(CMDS, argv[i]) != NCMD) ci = find(CMDS, argv[i]), name = argv[i];
        if (!j) usage(stderr);
        return fail(2, j, ci < 0 ? "" : ci == C_SELF ? "selftest" : ci == C_BENCH ? "bench" : name, err);
    }
    switch (a.ci) {
    case C_HASH: return cmd_hash(&a);
    case C_KEYGEN: return cmd_keygen(&a);
    case C_INSPECT: return cmd_inspect(&a);
    case C_VERIFY: return cmd_verify(&a);
    case C_LOOP: return cmd_loopback(&a);
    case C_SELF: return cmd_selftest(&a);
    default: return cmd_bench(&a);
    }
}

#if defined(_WIN32)
/* UTF-16 to UTF-8 by hand: a lone surrogate becomes '?', never U+FFFD */
static char *utf8_of(const wchar_t *w) {
    size_t n = 0, i, o = 0;
    char *s;
    while (w[n]) n++;
    if (!(s = (char *)malloc(3 * n + 1))) return NULL;
    for (i = 0; i < n; i++) {
        uint32_t c = (uint16_t)w[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && (uint16_t)w[i + 1] >= 0xdc00 && (uint16_t)w[i + 1] < 0xe000)
            c = 0x10000 + ((c - 0xd800) << 10) + ((uint16_t)w[++i] - 0xdc00);
        else if (c >= 0xd800 && c < 0xe000)
            c = '?';
        if (c < 0x80) {
            s[o++] = (char)c;
        } else if (c < 0x800) {
            s[o++] = (char)(0xc0 | c >> 6), s[o++] = (char)(0x80 | (c & 63));
        } else if (c < 0x10000) {
            s[o++] = (char)(0xe0 | c >> 12), s[o++] = (char)(0x80 | ((c >> 6) & 63)), s[o++] = (char)(0x80 | (c & 63));
        } else {
            s[o++] = (char)(0xf0 | c >> 18), s[o++] = (char)(0x80 | ((c >> 12) & 63)), s[o++] = (char)(0x80 | ((c >> 6) & 63));
            s[o++] = (char)(0x80 | (c & 63));
        }
    }
    s[o] = 0;
    return s;
}

int wmain(int argc, wchar_t **wargv) {
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    int i, rc;
    if (!argv) return 1;
    for (i = 0; i < argc; i++)
        if (!(argv[i] = utf8_of(wargv[i]))) {
            while (i--) free(argv[i]);
            free(argv);
            return 1;
        }
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    rc = run_main(argc, argv);
    for (i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return rc;
}
#else
int main(int argc, char **argv) { return run_main(argc, argv); }
#endif
