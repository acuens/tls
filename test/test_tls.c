/*
 * test_tls.c - the tests of acuens/tls: known answers from FIPS 180-4, FIPS 202, FIPS 203 (NIST
 * ACVP), SP 800-38D, RFC 4231, 5869, 6979, 7748, 7914, 8032, 8439, 8448; negative cases for DER,
 * PEM, X.509 and TLS (malformed encodings, expired and misused certificates, wildcards,
 * downgrade, a tampered Finished and record); TLS 1.3 in memory for every group, suite and key;
 * injected allocation failures at every point; mutation fuzzing of the DER, X.509, PEM, record
 * and handshake parsers; a leak count over everything.
 *
 *   test_tls [--vectors DIR] [--fuzz N] [--quick]
 */
#include "atls_internal.h"

#include <stdio.h>
#include <stdlib.h>

#include "test_vectors.h"

static int checks, fails;
#define CHECK(c, ...)                                                                                                                      \
    do {                                                                                                                                   \
        checks++;                                                                                                                          \
        if (!(c)) {                                                                                                                        \
            fails++;                                                                                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                                                    \
            printf(__VA_ARGS__);                                                                                                           \
            printf("\n");                                                                                                                  \
        }                                                                                                                                  \
    } while (0)

/* ------------------------------------------------------------------ counting allocator */

static long n_alloc, n_free, alloc_calls, fail_at = -1;
static size_t live;

static void *t_alloc(void *ctx, size_t n) {
    size_t *h;
    (void)ctx;
    if (fail_at >= 0 && alloc_calls++ == fail_at) return NULL;
    if (!(h = (size_t *)malloc(n + 16))) return NULL;
    h[0] = n;
    n_alloc++, live += n;
    return (uint8_t *)h + 16;
}

static void t_free(void *ctx, void *p) {
    size_t *h = (size_t *)(void *)((uint8_t *)p - 16);
    (void)ctx;
    n_free++, live -= h[0];
    free(h);
}

static void inject(long k) { fail_at = k, alloc_calls = 0; }

/* ------------------------------------------------------------------ helpers */

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    while (h[0] && h[1]) {
        int a = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10, b = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
        out[n++] = (uint8_t)(a << 4 | b);
        h += 2;
    }
    return n;
}

static int eqhex(const uint8_t *p, size_t n, const char *h) {
    static uint8_t b[8192];
    return unhex(h, b) == n && !memcmp(p, b, n);
}

static uint32_t rng_state = 0x12345678u;
static uint32_t rnd(void) {
    rng_state ^= rng_state << 13, rng_state ^= rng_state >> 17, rng_state ^= rng_state << 5;
    return rng_state;
}

/* deterministic "entropy" for reproducible runs */
static int test_rng(void *ctx, void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    (void)ctx;
    while (n--) *p++ = (uint8_t)(rnd() >> 7);
    return 0;
}

static uint8_t big[1 << 20], big2[1 << 20], big3[1 << 20];

/* a DER element with a short length around v (v may be at out: wrapped in place) */
static size_t tlv(uint8_t *out, unsigned tag, const void *v, size_t n) {
    memmove(out + 2, v, n);
    out[0] = (uint8_t)tag, out[1] = (uint8_t)n;
    return n + 2;
}

static int zeros(const uint8_t *p, size_t n) {
    while (n--)
        if (*p++) return 0;
    return 1;
}

/* a source that writes part of the output, then fails */
static int half_rng(void *ctx, void *dst, size_t n) {
    (void)ctx;
    memset(dst, 0xa5, n / 2 + 1);
    return ATLS_ERR_RNG;
}

/* ------------------------------------------------------------------ hashes, MACs, KDFs */

static void test_hashes(void) {
    size_t i, j;
    for (i = 0; i < sizeof HASHV / sizeof *HASHV; i++) {
        const struct hv *v = &HASHV[i];
        uint8_t out[300];
        size_t ml = strlen(v->msg);
        if (v->msg[0] == '\\') ml = 1; /* "\xa3" is spelt out in the table */
        if (v->alg == ATLS_SHAKE128 || v->alg == ATLS_SHAKE256) {
            atls_sha3_ctx c;
            atls_sha3_init(&c, v->alg);
            for (j = 0; j < v->rep; j++) atls_sha3_update(&c, v->msg[0] == '\\' ? (const void *)"\xa3" : v->msg, ml);
            for (j = 0; j < v->outlen; j++) atls_shake_squeeze(&c, out + j, 1); /* byte by byte */
        } else {
            atls_hash_ctx c;
            atls_hash_init(&c, v->alg);
            for (j = 0; j < v->rep; j++) atls_hash_update(&c, v->msg[0] == '\\' ? (const void *)"\xa3" : v->msg, ml);
            atls_hash_final(&c, out);
        }
        CHECK(eqhex(out, v->outlen, v->hex), "hash vector %u (alg %d)", (unsigned)i, v->alg);
    }
    for (i = 0; i < 20000; i++) big[i] = (uint8_t)rnd();
    for (i = ATLS_SHA256; i <= ATLS_SHA3_512; i++) { /* any split gives the one-shot digest */
        uint8_t a[64], b[64];
        atls_hash_ctx c;
        size_t at = 0;
        atls_hash((int)i, big, 20000, a);
        atls_hash_init(&c, (int)i);
        while (at < 20000) {
            size_t k = rnd() % 300;
            if (k > 20000 - at) k = 20000 - at;
            atls_hash_update(&c, big + at, k);
            at += k;
        }
        atls_hash_final(&c, b);
        CHECK(!memcmp(a, b, atls_hash_len((int)i)), "streamed hash %u", (unsigned)i);
    }
    {
        uint8_t a[64], b[64];
        atls_sha256_ctx c;
        atls_sha256("abc", 3, a);
        atls_sha256_init(&c), atls_sha256_update(&c, "a", 1), atls_sha256_update(&c, "bc", 2), atls_sha256_final(&c, b);
        CHECK(!memcmp(a, b, 32), "atls_sha256_* streaming");
        CHECK(atls_hash_len(99) == 0 && atls_hash(99, "", 0, a) == ATLS_ERR_UNSUPPORTED, "unknown hash");
    }
}

static void test_mac_kdf(void) {
    size_t i;
    uint8_t k[256], d[256], out[128], prk[64];
    for (i = 0; i < sizeof HMACV / sizeof *HMACV; i++) {
        size_t kl = unhex(HMACV[i].key, k), dl = unhex(HMACV[i].data, d);
        atls_hmac(HMACV[i].alg, k, kl, d, dl, out);
        CHECK(eqhex(out, atls_hash_len(HMACV[i].alg), HMACV[i].mac), "HMAC vector %u", (unsigned)i);
    }
    for (i = 0; i < sizeof HKDFV / sizeof *HKDFV; i++) {
        uint8_t salt[128], info[128];
        size_t il = unhex(HKDFV[i].ikm, k), sl = unhex(HKDFV[i].salt, salt), nl = unhex(HKDFV[i].info, info);
        atls_hkdf_extract(ATLS_SHA256, salt, sl, k, il, prk);
        CHECK(eqhex(prk, 32, HKDFV[i].prk), "HKDF-Extract %u", (unsigned)i + 1);
        CHECK(atls_hkdf_expand(ATLS_SHA256, prk, 32, info, nl, out, HKDFV[i].len) == ATLS_OK && eqhex(out, HKDFV[i].len, HKDFV[i].okm),
              "HKDF-Expand %u", (unsigned)i + 1);
    }
    CHECK(atls_hkdf_expand(ATLS_SHA256, prk, 32, "", 0, big, 255 * 32 + 1) == ATLS_ERR_LIMIT, "HKDF output over 255 blocks");
    for (i = 0; i < sizeof PBKDF2V / sizeof *PBKDF2V; i++) {
        atls_pbkdf2_sha256(PBKDF2V[i].pw, strlen(PBKDF2V[i].pw), PBKDF2V[i].salt, strlen(PBKDF2V[i].salt), PBKDF2V[i].iter, out, 64);
        CHECK(eqhex(out, 64, PBKDF2V[i].dk), "PBKDF2 vector %u", (unsigned)i);
    }
    CHECK(atls_pbkdf2_sha256("a", 1, "b", 1, 0, out, 32) == ATLS_ERR_ARG, "PBKDF2 with 0 iterations");
    CHECK(atls_hmac(ATLS_SHA3_256, "k", 1, "d", 1, out) == ATLS_ERR_UNSUPPORTED, "HMAC with SHA-3 refused");
}

/* ------------------------------------------------------------------ AEAD */

static void test_aead(void) {
    size_t i, n;
    uint8_t key[32], iv[12], aad[64], pt[600], ct[600], tag[16], out[600];
    atls_aead a;
    for (i = 0; i < sizeof GCMV / sizeof *GCMV; i++) {
        const struct gv *v = &GCMV[i];
        size_t kl = unhex(v->key, key), pl = unhex(v->pt, pt), al = unhex(v->aad, aad);
        unhex(v->iv, iv);
        CHECK(atls_aead_init(&a, kl == 16 ? ATLS_AES128_GCM : ATLS_AES256_GCM, key, kl) == ATLS_OK, "GCM init %s", v->name);
        CHECK(atls_aead_seal(&a, iv, aad, al, pt, pl, ct, tag) == ATLS_OK && eqhex(ct, pl, v->ct) && eqhex(tag, 16, v->tag), "GCM test case %s", v->name);
        memcpy(out, ct, pl);
        CHECK(atls_aead_open(&a, iv, aad, al, out, pl, tag, out) == ATLS_OK && !memcmp(out, pt, pl), "GCM open in place %s", v->name);
        memset(out, 0x55, sizeof out);
        tag[15] ^= 0x80;
        CHECK(atls_aead_open(&a, iv, aad, al, ct, pl, tag, out) == ATLS_ERR_VERIFY && out[0] == 0x55 && (!pl || out[pl - 1] == 0x55),
              "GCM forged tag refused, nothing decrypted %s", v->name);
    }
    unhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", key);
    unhex("000000000000004a00000000", iv);
    n = unhex(CHACHA_PT, pt);
    CHECK(atls_chacha20(key, iv, 1, pt, ct, n) == ATLS_OK && eqhex(ct, n, CHACHA_CT), "ChaCha20 RFC 8439 2.4.2");
    unhex(POLY_KEY, key);
    atls_poly1305(key, "Cryptographic Forum Research Group", 34, tag);
    CHECK(eqhex(tag, 16, POLY_TAG), "Poly1305 RFC 8439 2.5.2");
    unhex(A5_KEY, key), unhex(A5_NONCE, iv);
    {
        size_t al = unhex(A5_AAD, aad);
        uint8_t t5[16];
        n = unhex(A5_CT, ct);
        unhex(A5_TAG, t5);
        atls_aead_init(&a, ATLS_CHACHA20_POLY1305, key, 32);
        CHECK(atls_aead_open(&a, iv, aad, al, ct, n, t5, out) == ATLS_OK && eqhex(out, n, A5_PT), "ChaCha20-Poly1305 RFC 8439 A.5");
        CHECK(atls_aead_seal(&a, iv, aad, al, out, n, pt, tag) == ATLS_OK && !memcmp(pt, ct, n) && !memcmp(tag, t5, 16), "ChaCha20-Poly1305 reseal A.5");
        aad[0] ^= 1;
        CHECK(atls_aead_open(&a, iv, aad, al, ct, n, t5, out) == ATLS_ERR_VERIFY, "ChaCha20-Poly1305 changed AAD refused");
    }
    { /* bounds: the 32-bit ChaCha20 block counter, GCM's and ChaCha20-Poly1305's lengths, PBKDF2's output */
        memset(out, 0x55, sizeof out);
        CHECK(atls_chacha20(key, iv, 0xffffffffu, pt, ct, 64) == ATLS_OK, "ChaCha20 counter 0xffffffff, 64 bytes: the last block");
        CHECK(atls_chacha20(key, iv, 0xffffffffu, pt, out, 65) == ATLS_ERR_LIMIT && out[0] == 0x55, "ChaCha20 counter 0xffffffff, 65 bytes: refused, out untouched");
        CHECK(atls_chacha20(NULL, iv, 1, pt, ct, 1) == ATLS_ERR_ARG && atls_chacha20(key, iv, 1, NULL, ct, 1) == ATLS_ERR_ARG &&
                  atls_chacha20(key, iv, 1, NULL, NULL, 0) == ATLS_OK,
              "ChaCha20 arguments");
        atls_aead_init(&a, ATLS_AES128_GCM, key, 16);
        a.alg = 9;
        CHECK(atls_aead_seal(&a, iv, "", 0, pt, 1, ct, tag) == ATLS_ERR_ARG && atls_aead_open(&a, iv, "", 0, ct, 1, tag, out) == ATLS_ERR_ARG,
              "AEAD of an unknown algorithm refused");
#if SIZE_MAX > 0xffffffffu
        { /* past the bounds: refused before any buffer is touched (NULL buffers here) */
            static const int gcm[2] = {ATLS_AES128_GCM, ATLS_AES256_GCM};
            int k;
            for (k = 0; k < 2; k++) {
                atls_aead_init(&a, gcm[k], key, k ? 32 : 16);
                CHECK(atls_aead_seal(&a, iv, NULL, 0, NULL, (size_t)(((uint64_t)1 << 36) - 31), NULL, NULL) == ATLS_ERR_LIMIT &&
                          atls_aead_open(&a, iv, NULL, 0, NULL, (size_t)(((uint64_t)1 << 36) - 31), NULL, NULL) == ATLS_ERR_LIMIT,
                      "GCM %d: 2^36 - 31 bytes of text refused", k);
                CHECK(atls_aead_seal(&a, iv, NULL, (size_t)((uint64_t)1 << 61), NULL, 0, NULL, NULL) == ATLS_ERR_LIMIT &&
                          atls_aead_open(&a, iv, NULL, (size_t)((uint64_t)1 << 61), NULL, 0, NULL, NULL) == ATLS_ERR_LIMIT,
                      "GCM %d: 2^61 bytes of AAD refused", k);
            }
            atls_aead_init(&a, ATLS_CHACHA20_POLY1305, key, 32);
            CHECK(atls_aead_seal(&a, iv, NULL, 0, NULL, (size_t)274877906881ull, NULL, NULL) == ATLS_ERR_LIMIT &&
                      atls_aead_open(&a, iv, NULL, 0, NULL, (size_t)274877906881ull, NULL, NULL) == ATLS_ERR_LIMIT,
                  "ChaCha20-Poly1305: 274,877,906,881 bytes refused");
            CHECK(atls_pbkdf2_sha256("p", 1, "s", 1, 1, NULL, (size_t)(0xffffffffull * 32u + 1u)) == ATLS_ERR_LIMIT,
                  "PBKDF2: more than (2^32 - 1) * 32 bytes refused");
        }
#endif
    }
    CHECK(atls_aead_init(&a, ATLS_AES128_GCM, key, 32) == ATLS_ERR_ARG && atls_aead_init(&a, ATLS_CHACHA20_POLY1305, key, 16) == ATLS_ERR_ARG &&
              atls_aead_init(&a, 9, key, 16) == ATLS_ERR_ARG,
          "AEAD key sizes");
    for (i = 0; i < 3; i++) { /* every length up to 300 and 1 MiB, in place */
        int alg = (int)i + 1;
        size_t len;
        int ok = 1;
        for (n = 0; n < 32; n++) key[n] = (uint8_t)rnd();
        atls_aead_init(&a, alg, key, alg == ATLS_AES128_GCM ? 16 : 32);
        for (len = 0; len <= 300 && ok; len++) {
            for (n = 0; n < len; n++) pt[n] = (uint8_t)rnd();
            atls_aead_seal(&a, iv, "ad", 2, pt, len, ct, tag);
            ok = atls_aead_open(&a, iv, "ad", 2, ct, len, tag, out) == ATLS_OK && !memcmp(out, pt, len);
        }
        CHECK(ok, "AEAD %d round trip, every length 0..300", alg);
        for (n = 0; n < sizeof big; n++) big[n] = (uint8_t)n;
        atls_aead_seal(&a, iv, 0, 0, big, sizeof big, big, tag);
        CHECK(atls_aead_open(&a, iv, 0, 0, big, sizeof big, tag, big) == ATLS_OK && big[12345] == (uint8_t)12345, "AEAD %d 1 MiB in place", alg);
    }
}

/* ------------------------------------------------------------------ X25519, Ed25519, ECDSA, RSA */

static void test_x25519(void) {
    uint8_t k[32], u[32], o[32], a[32], b[32], s1[32], s2[32];
    int i;
    for (i = 0; i < 2; i++) {
        unhex(X25519V[i][0], k), unhex(X25519V[i][1], u);
        CHECK(atls_x25519(o, k, u) == ATLS_OK && eqhex(o, 32, X25519V[i][2]), "X25519 RFC 7748 5.2 vector %d", i + 1);
    }
    memset(k, 0, 32), k[0] = 9;
    memcpy(u, k, 32);
    for (i = 1; i <= 1000; i++) {
        atls_x25519(o, k, u);
        memcpy(u, k, 32), memcpy(k, o, 32);
        if (i == 1) CHECK(eqhex(k, 32, X25519_IT1), "X25519 after 1 iteration");
    }
    CHECK(eqhex(k, 32, X25519_IT1000), "X25519 after 1,000 iterations");
    unhex(DH_A_PRIV, a), unhex(DH_B_PRIV, b);
    atls_x25519_base(s1, a);
    CHECK(eqhex(s1, 32, DH_A_PUB), "X25519 Alice public");
    atls_x25519_base(s2, b);
    CHECK(eqhex(s2, 32, DH_B_PUB), "X25519 Bob public");
    CHECK(atls_x25519(o, a, s2) == ATLS_OK && eqhex(o, 32, DH_K) && atls_x25519(o, b, s1) == ATLS_OK && eqhex(o, 32, DH_K), "X25519 shared secret");
    { /* low-order points: 0, 1, p, p + 1 give an all-zero secret */
        static const char *const low[] = {"0000000000000000000000000000000000000000000000000000000000000000",
                                          "0100000000000000000000000000000000000000000000000000000000000000",
                                          "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
                                          "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"};
        for (i = 0; i < 4; i++) {
            unhex(low[i], u);
            CHECK(atls_x25519(o, a, u) == ATLS_ERR_VERIFY, "X25519 low-order point %d refused", i);
        }
        unhex("f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", u); /* p + 9: reduced to 9 */
        atls_x25519(o, a, u);
        CHECK(!memcmp(o, s1, 32), "X25519 non-canonical u reduced");
    }
}

static void test_ed25519(void) {
    size_t i;
    uint8_t sk[32], pk[32], pub[32], sig[64], s2[64];
    static uint8_t msg[2048];
    for (i = 0; i < sizeof EDV / sizeof *EDV; i++) {
        size_t ml = unhex(EDV[i].msg, msg);
        unhex(EDV[i].sk, sk), unhex(EDV[i].pk, pk);
        atls_ed25519_public(pub, sk);
        atls_ed25519_sign(sig, msg, ml, sk, pk);
        CHECK(!memcmp(pub, pk, 32) && eqhex(sig, 64, EDV[i].sig), "Ed25519 RFC 8032 TEST %s", EDV[i].name);
        CHECK(atls_ed25519_verify(sig, msg, ml, pk) == ATLS_OK, "Ed25519 verify TEST %s", EDV[i].name);
        memcpy(s2, sig, 64), s2[5] ^= 4;
        CHECK(atls_ed25519_verify(s2, msg, ml, pk) == ATLS_ERR_VERIFY, "Ed25519 changed R refused");
        memcpy(s2, sig, 64), s2[40] ^= 1;
        CHECK(atls_ed25519_verify(s2, msg, ml, pk) == ATLS_ERR_VERIFY, "Ed25519 changed S refused");
        if (ml) {
            msg[0] ^= 1;
            CHECK(atls_ed25519_verify(sig, msg, ml, pk) == ATLS_ERR_VERIFY, "Ed25519 changed message refused");
        }
        { /* S + L: the same value mod L, not canonical */
            static const uint8_t L[32] = {0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
                                          0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10};
            unsigned c = 0;
            int j;
            if (ml) msg[0] ^= 1;
            memcpy(s2, sig, 64);
            for (j = 0; j < 32; j++) c += (unsigned)s2[32 + j] + L[j], s2[32 + j] = (uint8_t)c, c >>= 8;
            CHECK(atls_ed25519_verify(s2, msg, ml, pk) == ATLS_ERR_VERIFY, "Ed25519 S + L refused");
        }
    }
    unhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", pk); /* y = p */
    CHECK(atls_ed25519_verify(sig, "", 0, pk) == ATLS_ERR_VERIFY, "Ed25519 non-canonical public key refused");
    for (i = 0; i < 16; i++) {
        size_t ml = rnd() % 300, j;
        for (j = 0; j < ml; j++) msg[j] = (uint8_t)rnd();
        atls_ed25519_keygen(pk, sk);
        atls_ed25519_sign(sig, msg, ml, sk, pk);
        CHECK(atls_ed25519_verify(sig, msg, ml, pk) == ATLS_OK, "Ed25519 random round trip %u", (unsigned)i);
    }
}

static void test_ecdsa(void) {
    size_t i;
    uint8_t x[48], pub[97], want[97], h[64], sig[96], s2[96], der[120], rs[96];
    for (i = 0; i < sizeof ECV / sizeof *ECV; i++) {
        const struct ec6979 *v = &ECV[i];
        size_t sz = (size_t)atls_ec_size(v->curve), hl = atls_hash_len(v->hash);
        unhex(v->x, x);
        want[0] = 4, unhex(v->ux, want + 1), unhex(v->uy, want + 1 + sz);
        atls_ec_mul(v->curve, 0, pub, x, 0);
        CHECK(!memcmp(pub, want, 1 + 2 * sz), "ECDSA public key %u", (unsigned)i);
        atls_hash(v->hash, v->msg, strlen(v->msg), h);
        CHECK(atls_ecdsa_sign(v->curve, sig, h, hl, x) == ATLS_OK && eqhex(sig, sz, v->r) && eqhex(sig + sz, sz, v->s), "RFC 6979 %s hash %d \"%s\"",
              v->curve == ATLS_P256 ? "P-256" : "P-384", v->hash, v->msg);
        CHECK(atls_ecdsa_verify(v->curve, pub, 1 + 2 * sz, h, hl, sig, 2 * sz) == ATLS_OK, "ECDSA verify %u", (unsigned)i);
        memcpy(s2, sig, 2 * sz), s2[sz - 1] ^= 1;
        CHECK(atls_ecdsa_verify(v->curve, pub, 1 + 2 * sz, h, hl, s2, 2 * sz) == ATLS_ERR_VERIFY, "ECDSA changed r refused");
        memset(s2, 0, 2 * sz), memcpy(s2 + sz, sig + sz, sz);
        CHECK(atls_ecdsa_verify(v->curve, pub, 1 + 2 * sz, h, hl, s2, 2 * sz) == ATLS_ERR_VERIFY, "ECDSA r = 0 refused");
        CHECK(atls_ecdsa_sig_from_der(v->curve, der, atls_ecdsa_sig_to_der(sig, sz, der), rs) == ATLS_OK && !memcmp(rs, sig, 2 * sz),
              "ECDSA DER round trip");
        pub[2 * sz] ^= 1;
        CHECK(atls_ecdsa_verify(v->curve, pub, 1 + 2 * sz, h, hl, sig, 2 * sz) == ATLS_ERR_DECODE, "ECDSA public key off the curve refused");
    }
    { /* s = n and r = n are out of range */
        uint8_t n[32];
        unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", n);
        unhex(ECV[0].x, x), atls_p256_public(pub, x), atls_sha256("sample", 6, h);
        atls_ecdsa_sign(ATLS_P256, sig, h, 32, x);
        memcpy(s2, sig, 32), memcpy(s2 + 32, n, 32);
        CHECK(atls_ecdsa_verify(ATLS_P256, pub, 65, h, 32, s2, 64) == ATLS_ERR_VERIFY, "ECDSA s = n refused");
        memcpy(s2, n, 32), memcpy(s2 + 32, sig + 32, 32);
        CHECK(atls_ecdsa_verify(ATLS_P256, pub, 65, h, 32, s2, 64) == ATLS_ERR_VERIFY, "ECDSA r = n refused");
        CHECK(atls_ecdsa_sign(ATLS_P256, sig, h, 32, n) == ATLS_ERR_ARG, "ECDSA private key n refused");
        unhex("3006020100020101", der);
        CHECK(atls_ecdsa_sig_from_der(ATLS_P256, der, 8, rs) == ATLS_OK, "DER signature 0, 1 parses");
        unhex("300702020001020101", der);
        CHECK(atls_ecdsa_sig_from_der(ATLS_P256, der, 9, rs) == ATLS_ERR_DECODE, "DER signature with a non-minimal INTEGER refused");
        unhex("3006020180020101", der);
        CHECK(atls_ecdsa_sig_from_der(ATLS_P256, der, 8, rs) == ATLS_ERR_DECODE, "DER signature with a negative INTEGER refused");
        unhex("300602010102010100", der);
        CHECK(atls_ecdsa_sig_from_der(ATLS_P256, der, 9, rs) == ATLS_ERR_DECODE, "DER signature with trailing data refused");
    }
    for (i = 0; i < 4; i++) {
        uint8_t a[32], b[32], pa[65], pb[65], s1[32], sb[32];
        atls_p256_keygen(a, pa), atls_p256_keygen(b, pb);
        CHECK(atls_p256_ecdh(s1, a, pb) == ATLS_OK && atls_p256_ecdh(sb, b, pa) == ATLS_OK && !memcmp(s1, sb, 32), "P-256 ECDH %u", (unsigned)i);
        pb[64] ^= 1;
        CHECK(atls_p256_ecdh(s1, a, pb) != ATLS_OK, "P-256 ECDH invalid point refused");
    }
}

static void test_rsa(void) {
    static uint8_t n2[256], n4[512], sig[512];
    static const uint8_t e[3] = {1, 0, 1};
    size_t i;
    unhex(RSA2048_N, n2), unhex(RSA4096_N, n4);
    for (i = 0; i < sizeof RSAV / sizeof *RSAV; i++) {
        const struct rs *v = &RSAV[i];
        uint8_t h[64];
        size_t sl = unhex(v->sig, sig), nl = (size_t)v->bits / 8;
        const uint8_t *n = v->bits == 2048 ? n2 : n4;
        int (*fn)(int, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, const uint8_t *, size_t) =
            v->pss ? atls_rsa_verify_pss : atls_rsa_verify_pkcs1;
        int (*other)(int, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, const uint8_t *, size_t) =
            v->pss ? atls_rsa_verify_pkcs1 : atls_rsa_verify_pss;
        atls_hash(v->hash, RSA_MSG, strlen(RSA_MSG), h);
        CHECK(fn(v->hash, n, nl, e, 3, h, sig, sl) == ATLS_OK, "RSA-%d %s hash %d (OpenSSL signature)", v->bits, v->pss ? "PSS" : "PKCS1", v->hash);
        CHECK(other(v->hash, n, nl, e, 3, h, sig, sl) == ATLS_ERR_VERIFY, "RSA signature under the other padding refused");
        CHECK(fn(v->hash == ATLS_SHA256 ? ATLS_SHA384 : ATLS_SHA256, n, nl, e, 3, h, sig, sl) == ATLS_ERR_VERIFY, "RSA under another hash refused");
        sig[sl / 2] ^= 1;
        CHECK(fn(v->hash, n, nl, e, 3, h, sig, sl) == ATLS_ERR_VERIFY, "RSA changed signature refused");
        CHECK(fn(v->hash, n, nl, e, 3, h, sig, sl - 1) == ATLS_ERR_VERIFY, "RSA short signature refused");
        memcpy(sig, n, nl); /* s = n */
        CHECK(fn(v->hash, n, nl, e, 3, h, sig, sl) == ATLS_ERR_VERIFY, "RSA s >= n refused");
    }
    CHECK(atls_rsa_verify_pss(ATLS_SHA256, n2, 128, e, 3, sig, sig, 128) == ATLS_ERR_CERT_WEAK, "RSA-1024 refused as weak");
}

/* ------------------------------------------------------------------ ML-KEM */

static void test_mlkem(const char *dir) {
    static uint8_t ek[1184], dk[2400], ct[1088], a[2400], b[2400], c2[1088], ss[64], s2[64], line[20000];
    static uint8_t cs[1216], sec[2432], sv[1120];
    char path[600];
    FILE *f;
    int counts[5] = {0, 0, 0, 0, 0}, i;
    snprintf(path, sizeof path, "%s/mlkem768_acvp.txt", dir);
    f = fopen(path, "rb");
    CHECK(f != NULL, "open %s", path);
    while (f && fgets((char *)line, sizeof line, f)) {
        char *t[8], *s = (char *)line;
        int nt = 0, ok = 0;
        if (line[0] == '#' || line[0] == '\n') continue;
        line[strcspn((char *)line, "\r\n")] = 0;
        while (nt < 8 && (t[nt] = strtok(nt ? NULL : s, " ")) != NULL) nt++;
        if (!strcmp(t[0], "keygen")) {
            uint8_t h[32];
            unhex(t[2], a), unhex(t[3], b);
            atls_mlkem768_keygen_internal(ek, dk, a, b);
            atls_sha3_256(ek, 1184, h);
            ok = eqhex(h, 32, t[4] + 2);
            atls_sha3_256(dk, 2400, h);
            ok &= eqhex(h, 32, t[5] + 2);
            counts[0]++;
        } else if (!strcmp(t[0], "encaps")) {
            uint8_t h[32];
            unhex(t[2], ek), unhex(t[3], a);
            ok = atls_mlkem768_encaps_internal(ct, ss, ek, a) == ATLS_OK;
            atls_sha3_256(ct, 1088, h);
            ok &= eqhex(h, 32, t[4] + 2) && eqhex(ss, 32, t[5]);
            counts[1]++;
        } else if (!strcmp(t[0], "decaps")) {
            unhex(t[2], dk), unhex(t[3], c2);
            ok = atls_mlkem768_decaps(ss, c2, dk) == ATLS_OK && eqhex(ss, 32, t[4]);
            counts[2]++;
        } else if (!strcmp(t[0], "dkcheck")) {
            unhex(t[3], dk);
            memset(c2, 0, sizeof c2);
            ok = (atls_mlkem768_decaps(ss, c2, dk) == ATLS_OK) == (atoi(t[2]) == 1);
            counts[3]++;
        } else if (!strcmp(t[0], "ekcheck")) {
            unhex(t[3], ek);
            ok = (atls_mlkem768_encaps_internal(ct, ss, ek, a) == ATLS_OK) == (atoi(t[2]) == 1);
            counts[4]++;
        }
        CHECK(ok, "ML-KEM-768 ACVP %s tcId %s", t[0], t[1]);
    }
    if (f) fclose(f);
    CHECK(counts[0] == 25 && counts[1] == 10 && counts[2] == 10 && counts[3] == 10 && counts[4] == 10, "ML-KEM-768 ACVP case counts");
    printf("ml-kem-768: NIST ACVP keyGen %d, encapsulation %d, decapsulation %d, decapsulation key check %d, encapsulation key check %d\n", counts[0],
           counts[1], counts[2], counts[3], counts[4]);
    for (i = 0; i < 20; i++) {
        atls_mlkem768_keygen(ek, dk);
        atls_mlkem768_encaps(ct, ss, ek);
        CHECK(atls_mlkem768_decaps(s2, ct, dk) == ATLS_OK && !memcmp(ss, s2, 32), "ML-KEM-768 round trip %d", i);
        {
            size_t at = rnd() % 1088; /* one call per statement: the same order with every compiler */
            ct[at] ^= (uint8_t)(1u << (rnd() & 7));
        }
        CHECK(atls_mlkem768_decaps(s2, ct, dk) == ATLS_OK && memcmp(ss, s2, 32), "ML-KEM-768 tampered ciphertext: implicit rejection");
    }
    /* RFC 10024: the hybrid shares and secret, component by component */
    CHECK(atls_x25519mlkem768_keygen(cs, sec) == ATLS_OK && atls_x25519mlkem768_encaps(sv, ss, cs) == ATLS_OK &&
              atls_x25519mlkem768_decaps(s2, sv, sec) == ATLS_OK && !memcmp(ss, s2, 64),
          "X25519MLKEM768 round trip");
    {
        uint8_t xp[32], km[32], kx[32];
        atls_x25519_base(xp, sec + 2400);
        CHECK(!memcmp(cs, sec + 1152, 1184) && !memcmp(cs + 1184, xp, 32), "X25519MLKEM768 client share = ek || X25519 public key");
        CHECK(atls_mlkem768_decaps(km, sv, sec) == ATLS_OK && !memcmp(km, ss, 32), "X25519MLKEM768 secret begins with the ML-KEM secret");
        CHECK(atls_x25519(kx, sec + 2400, sv + 1088) == ATLS_OK && !memcmp(kx, ss + 32, 32), "X25519MLKEM768 secret ends with the X25519 secret");
        memset(cs + 1184, 0, 32); /* a zero X25519 share: refused */
        CHECK(atls_x25519mlkem768_encaps(sv, ss, cs) == ATLS_ERR_VERIFY, "X25519MLKEM768 low-order X25519 share refused");
        cs[0] = 0xff, cs[1] = 0xff; /* a coefficient of 4095 >= q */
        CHECK(atls_x25519mlkem768_encaps(sv, ss, cs) == ATLS_ERR_DECODE, "X25519MLKEM768 ek modulus check");
    }
}

/* ------------------------------------------------------------------ a small PKI */

typedef struct key {
    int type;
    uint8_t priv[32], pub[65];
} key;

static void mkkey(key *k, int type) {
    k->type = type;
    if (type == ATLS_KEY_ED25519) atls_ed25519_keygen(k->pub, k->priv);
    else atls_p256_keygen(k->priv, k->pub);
}

typedef struct cert {
    uint8_t *der;
    size_t len;
    atls_cert *c;
} cert;

static atls_certgen G(const char *cn, const key *subj, const cert *iss, const key *signer, int ca) {
    atls_certgen g;
    memset(&g, 0, sizeof g);
    g.cn = cn, g.not_before = 1700000000, g.not_after = 1900000000, g.ca = ca, g.path_len = -1;
    g.has_ku = 1, g.ku = ca ? ATLS_KU_KEY_CERT_SIGN | ATLS_KU_CRL_SIGN : ATLS_KU_DIGITAL_SIGNATURE;
    g.eku = ca ? 0 : ATLS_EKU_SERVER;
    g.key_type = subj->type, g.pub = subj->pub;
    g.issuer = iss ? iss->c : NULL;
    g.signer_type = signer->type, g.signer_priv = signer->priv, g.signer_pub = signer->pub;
    g.serial = 0x01020304;
    return g;
}

static void mk(cert *out, const atls_certgen *g) {
    int rc = atls_certgen_make(&out->der, &out->len, g);
    CHECK(rc == ATLS_OK && atls_x509_parse(&out->c, out->der, out->len) == ATLS_OK, "make certificate %s", g->cn);
}

static void unmk(cert *c) {
    atls_free(c->der);
    atls_x509_free(c->c);
    memset(c, 0, sizeof *c);
}

#define NOW 1800000000

static int vfy(atls_trust *t, cert *const *list, size_t n, const char *host, int64_t now, int purpose) {
    atls_cert *chain[ATLS_MAX_CHAIN];
    size_t i;
    for (i = 0; i < n; i++) chain[i] = list[i]->c;
    return atls_x509_verify_chain(t, chain, n, host, now, purpose, NULL);
}

/* parse a self-signed certificate carrying one more extension: oid (5 DER bytes), value SEQUENCE { body } */
static int ext_parse(const key *k, const char *oid, const void *body, size_t n) {
    uint8_t d[200], *der = NULL;
    size_t len = 0;
    atls_certgen g;
    atls_cert *pc = NULL;
    int rc;
    memcpy(d, body, n);
    n = tlv(d, 0x30, d, n), n = tlv(d, 0x04, d, n);
    memmove(d + 5, d, n), memcpy(d, oid, 5), n += 5;
    n = tlv(d, 0x30, d, n);
    g = G("ext", k, NULL, k, 0), g.ext = d, g.ext_len = n;
    if (atls_certgen_make(&der, &len, &g) != ATLS_OK) return 1;
    rc = atls_x509_parse(&pc, der, len);
    atls_x509_free(pc);
    atls_free(der);
    return rc;
}

static void b64(const uint8_t *in, size_t n, char *out) {
    static const char a[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, o = 0;
    for (i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = a[v >> 18], out[o++] = a[(v >> 12) & 63];
        out[o++] = i + 1 < n ? a[(v >> 6) & 63] : '=';
        out[o++] = i + 2 < n ? a[v & 63] : '=';
        if ((i / 3 + 1) % 16 == 0) out[o++] = '\n';
    }
    out[o] = 0;
}

static size_t pem(char *out, const char *label, const uint8_t *der, size_t n) {
    char *p = out;
    p += sprintf(p, "-----BEGIN %s-----\n", label);
    b64(der, n, p);
    p += strlen(p);
    if (p[-1] != '\n') *p++ = '\n';
    p += sprintf(p, "-----END %s-----\n", label);
    return (size_t)(p - out);
}

/* ------------------------------------------------------------------ DER and PEM */

static void test_der_pem(void) {
    static const char *const bad[] = {"3081050102030405", "3080020100", "308200050102030405", "1f0100", "3005020100", "300a0201"};
    static char text[20000], t2[20000];
    atls_slice in, v;
    unsigned tag;
    size_t i, n;
    uint8_t b[300];
    key k;
    cert c, c2;
    atls_certgen g;
    atls_cert **list;
    for (i = 0; i < sizeof bad / sizeof *bad; i++) {
        n = unhex(bad[i], b);
        in.p = b, in.n = n;
        CHECK(atls_der_next(&in, &tag, &v) == ATLS_ERR_DECODE || (v.n && atls_der_check(v.p, v.n, 4) == ATLS_ERR_DECODE) || in.n,
              "DER %s refused", bad[i]);
    }
    n = unhex("3003020101", b);
    in.p = b, in.n = n;
    CHECK(atls_der_next(&in, &tag, &v) == ATLS_OK && tag == 0x30 && v.n == 3 && !in.n, "DER minimal SEQUENCE");
    for (i = 0; i < 40; i++) b[2 * i] = 0x30, b[2 * i + 1] = (uint8_t)(78 - 2 * i);
    CHECK(atls_der_check(b, 80, 24) == ATLS_ERR_DECODE && atls_der_check(b + 60, 20, 24) == ATLS_OK, "DER depth bound (40 nested, 10 nested)");
    CHECK(atls_der_check((const uint8_t *)"\x02\x02\x00\x01", 4, 4) == ATLS_ERR_DECODE, "DER non-minimal INTEGER refused");
    CHECK(atls_der_check((const uint8_t *)"\x01\x01\x01", 3, 4) == ATLS_ERR_DECODE, "DER BOOLEAN other than 00 / ff refused");
    {
        atls_slice s4;
        long x;
        s4.p = (const uint8_t *)"\x00\x80\x00\x00\x00", s4.n = 5;
        CHECK(atls_der_small(s4, 255, &x) == ATLS_ERR_DECODE, "a 4-byte INTEGER where a small one belongs refused (no overflow)");
        s4.p = (const uint8_t *)"\x00\xff", s4.n = 2;
        CHECK(atls_der_small(s4, 255, &x) == ATLS_OK && x == 255, "small INTEGER 255");
    }
    mkkey(&k, ATLS_KEY_ED25519);
    g = G("der.test", &k, NULL, &k, 0);
    mk(&c, &g);
    memcpy(big, c.der, c.len), big[c.len] = 0;
    CHECK(atls_x509_parse(&c2.c, big, c.len + 1) == ATLS_ERR_DECODE, "certificate with trailing data refused");
    for (i = 0; i + 6 < c.len; i++) /* the serial 01 02 03 04 */
        if (!memcmp(c.der + i, "\x02\x04\x01\x02\x03\x04", 6)) break;
    memcpy(big, c.der, c.len), big[i + 2] = 0;
    CHECK(atls_x509_parse(&c2.c, big, c.len) == ATLS_ERR_DECODE, "serial with a leading zero refused");
    big[i + 2] = 0x81;
    CHECK(atls_x509_parse(&c2.c, big, c.len) == ATLS_ERR_DECODE, "negative serial refused");
    for (i = 0; i + 3 < c.len; i++)
        if (!memcmp(c.der + i, "\x01\x01\xff", 3)) break;
    memcpy(big, c.der, c.len), big[i + 2] = 0;
    CHECK(atls_x509_parse(&c2.c, big, c.len) == ATLS_ERR_DECODE, "critical FALSE written out refused (DER default)");
    memcpy(big, c.der, c.len);
    for (i = c.len - 7; i > 0; i--) /* the outer AlgorithmIdentifier (Ed25519), just before the signature */
        if (!memcmp(big + i, "\x30\x05\x06\x03\x2b\x65\x70", 7)) break;
    big[i + 6] ^= 1;
    CHECK(atls_x509_parse(&c2.c, big, c.len) == ATLS_ERR_DECODE, "outer signature algorithm different from the inner one refused");
    g.dup_ski = 1;
    CHECK(atls_certgen_make(&c2.der, &c2.len, &g) == ATLS_OK && atls_x509_parse(&c2.c, c2.der, c2.len) == ATLS_ERR_DECODE, "duplicate extension refused");
    atls_free(c2.der);
    /* PEM */
    n = (size_t)sprintf(text, "a bundle with comments\r\n");
    n += pem(text + n, "CERTIFICATE", c.der, c.len);
    n += (size_t)sprintf(text + n, "between\n");
    n += pem(text + n, "CERTIFICATE", c.der, c.len);
    CHECK(atls_x509_parse_pem(&list, &i, text, n) == ATLS_OK && i == 2, "PEM bundle of 2");
    if (i == 2) atls_x509_free_list(list, 2);
    memcpy(t2, text, n + 1);
    t2[strstr(t2, "-----BEGIN") - t2 + 40] = '*';
    CHECK(atls_x509_parse_pem(&list, &i, t2, n) == ATLS_ERR_DECODE, "PEM with a bad base64 character refused");
    memcpy(t2, text, n + 1);
    *strstr(t2, "-----END") = 'x';
    CHECK(atls_x509_parse_pem(&list, &i, t2, n) == ATLS_ERR_DECODE, "PEM without END refused");
    memcpy(t2, text, n + 1);
    t2[strstr(t2, "-----BEGIN") - t2 + 30] = '=';
    CHECK(atls_x509_parse_pem(&list, &i, t2, n) == ATLS_ERR_DECODE, "PEM with padding inside refused");
    CHECK(atls_x509_parse_pem(&list, &i, "no pem here", 11) == ATLS_ERR_DECODE, "text without PEM refused");
    {
        size_t ol;
        CHECK(atls_b64_decode("QQ==", 4, b, &ol) == ATLS_OK && ol == 1 && b[0] == 'A', "base64 QQ==");
        CHECK(atls_b64_decode("QR==", 4, b, &ol) == ATLS_ERR_DECODE, "base64 non-zero unused bits refused");
        CHECK(atls_b64_decode("QQ=", 3, b, &ol) == ATLS_ERR_DECODE && atls_b64_decode("Q", 1, b, &ol) == ATLS_ERR_DECODE, "base64 short refused");
    }
    unmk(&c);
}

/* ------------------------------------------------------------------ X.509 */

static void test_x509(void) {
    static const char *const dns[] = {"www.example.com", "*.wild.example.com"};
    static const char *const odd[] = {"*.com", "f*o.example.com", "*.*.example.com", "*"};
    static char text[20000];
    static const uint8_t ip4[4] = {192, 0, 2, 7};
    static const uint8_t ip6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7};
    key rk, ik, lk, ok_, xk;
    cert root, inter, leaf, l4, l6, lw, other, tmp, tmp2, nroot, ninter;
    cert *chain[4];
    atls_trust *t, *t2;
    atls_certgen g;
    atls_x509_info info;
    char name[300];
    int type;
    size_t added;
    mkkey(&rk, ATLS_KEY_ED25519), mkkey(&ik, ATLS_KEY_P256), mkkey(&lk, ATLS_KEY_P256), mkkey(&ok_, ATLS_KEY_ED25519), mkkey(&xk, ATLS_KEY_P256);
    g = G("Test Root", &rk, NULL, &rk, 1), g.path_len = 1, mk(&root, &g);
    g = G("Test Intermediate", &ik, &root, &rk, 1), g.path_len = 0, mk(&inter, &g);
    g = G("www.example.com", &lk, &inter, &ik, 0), g.dns = dns, g.n_dns = 2, mk(&leaf, &g);
    g = G("ip4", &lk, &inter, &ik, 0), g.ip = ip4, g.ip_len = 4, mk(&l4, &g);
    g = G("ip6", &lk, &inter, &ik, 0), g.ip = ip6, g.ip_len = 16, mk(&l6, &g);
    g = G("odd", &lk, &inter, &ik, 0), g.dns = odd, g.n_dns = 4, mk(&lw, &g);
    g = G("Other Root", &ok_, NULL, &ok_, 1), mk(&other, &g);
    atls_trust_new(&t);
    CHECK(atls_trust_add_der(t, root.der, root.len) == ATLS_OK && atls_trust_add_der(t, root.der, root.len) == ATLS_OK && atls_trust_count(t) == 1,
          "trust store keeps one copy");
    chain[0] = &leaf, chain[1] = &inter;
    CHECK(vfy(t, chain, 2, "www.example.com", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK, "chain verifies");
    {
        atls_cert *ch[3];
        atls_verify_result r;
        ch[0] = leaf.c, ch[1] = other.c, ch[2] = inter.c; /* unordered, with an unrelated certificate */
        CHECK(atls_x509_verify_chain(t, ch, 3, "www.example.com", NOW, ATLS_PURPOSE_SERVER, &r) == ATLS_OK && r.depth == 3 && r.path[0] == 0 &&
                  r.path[1] == 2 && r.path[2] == (size_t)-1 && r.anchor,
              "unordered chain builds the path leaf, intermediate, anchor");
    }
    CHECK(vfy(t, chain, 2, "WWW.Example.COM.", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK, "host name: case and trailing dot ignored");
    CHECK(vfy(t, chain, 2, "a.wild.example.com", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK, "wildcard matches one label");
    CHECK(vfy(t, chain, 2, "wild.example.com", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "wildcard needs a label");
    CHECK(vfy(t, chain, 2, "a.b.wild.example.com", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "wildcard matches one label only");
    CHECK(vfy(t, chain, 2, "example.com", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "other name refused");
    CHECK(vfy(t, chain, 2, "192.0.2.7", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "an address against DNS names refused");
    chain[0] = &l4;
    CHECK(vfy(t, chain, 2, "192.0.2.7", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK, "IPv4 address matches");
    CHECK(vfy(t, chain, 2, "192.0.2.8", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "other IPv4 address refused");
    CHECK(vfy(t, chain, 2, "192.000.2.7", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "IPv4 with leading zeros is no address");
    chain[0] = &l6;
    CHECK(vfy(t, chain, 2, "2001:db8::7", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK && vfy(t, chain, 2, "[2001:DB8:0:0:0:0:0:7]", NOW, ATLS_PURPOSE_SERVER) == ATLS_OK,
          "IPv6 address matches (compressed, bracketed, full)");
    CHECK(vfy(t, chain, 2, "2001:db8::8", NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_NAME, "other IPv6 address refused");
    chain[0] = &lw;
    CHECK(vfy(t, chain, 2, "example.com", NOW, 1) == ATLS_ERR_CERT_NAME && vfy(t, chain, 2, "foo.example.com", NOW, 1) == ATLS_ERR_CERT_NAME &&
              vfy(t, chain, 2, "a.b.example.com", NOW, 1) == ATLS_ERR_CERT_NAME && vfy(t, chain, 2, "x", NOW, 1) == ATLS_ERR_CERT_NAME,
          "wildcards *.com, f*o, *.*, * match nothing");
    chain[0] = &leaf;
    CHECK(vfy(t, chain, 2, NULL, 1900000001, 1) == ATLS_ERR_CERT_EXPIRED && vfy(t, chain, 2, NULL, 1600000000, 1) == ATLS_ERR_CERT_EXPIRED,
          "expired and not yet valid refused");
    CHECK(vfy(t, chain, 2, NULL, NOW, ATLS_PURPOSE_CLIENT) == ATLS_ERR_CERT_USAGE, "serverAuth leaf refused for a client");
    CHECK(vfy(t, chain, 1, "www.example.com", NOW, 1) == ATLS_ERR_CERT_UNTRUSTED, "missing intermediate: untrusted");
    atls_trust_new(&t2);
    atls_trust_add_der(t2, other.der, other.len);
    CHECK(vfy(t2, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_UNTRUSTED, "unknown root: untrusted");
    /* intermediate expired, not a CA, path length, critical extension, SHA-1, bad signature */
    g = G("Test Intermediate", &ik, &root, &rk, 1), g.path_len = 0, g.not_after = 1750000000, mk(&tmp, &g);
    chain[1] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_EXPIRED, "expired intermediate refused");
    unmk(&tmp);
    g = G("Test Intermediate", &ik, &root, &rk, 0), mk(&tmp, &g);
    chain[1] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_USAGE, "intermediate without CA refused");
    unmk(&tmp);
    g = G("Test Intermediate", &ik, &root, &rk, 1), g.eku = ATLS_EKU_CLIENT, mk(&tmp, &g);
    chain[1] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_USAGE, "intermediate restricted to clientAuth refused for a server");
    unmk(&tmp);
    g = G("Test Intermediate", &ik, &root, &rk, 1), g.critical_unknown = 1, mk(&tmp, &g);
    chain[1] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_CRITICAL, "intermediate with an unknown critical extension refused");
    unmk(&tmp);
    chain[1] = &inter;
    g = G("www.example.com", &lk, &inter, &ik, 0), g.critical_unknown = 1, mk(&tmp, &g);
    chain[0] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_CRITICAL, "leaf with an unknown critical extension refused");
    unmk(&tmp);
    g = G("www.example.com", &lk, &inter, &ik, 0), g.sha1 = 1, mk(&tmp, &g);
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_WEAK, "SHA-1 signature refused as weak");
    atls_x509_get_info(tmp.c, &info);
    CHECK(info.sig_weak && !info.sig_alg, "SHA-1 shown as weak");
    unmk(&tmp);
    g = G("www.example.com", &lk, &inter, &ik, 0), g.eku = ATLS_EKU_CLIENT, mk(&tmp, &g);
    CHECK(vfy(t, chain, 2, NULL, NOW, ATLS_PURPOSE_SERVER) == ATLS_ERR_CERT_USAGE && vfy(t, chain, 2, NULL, NOW, ATLS_PURPOSE_CLIENT) == ATLS_OK,
          "clientAuth leaf: refused for a server, accepted for a client");
    unmk(&tmp);
    g = G("www.example.com", &lk, &inter, &ik, 0), g.ku = ATLS_KU_KEY_ENCIPHERMENT, mk(&tmp, &g);
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_USAGE, "leaf without digitalSignature refused");
    unmk(&tmp);
    memcpy(big, leaf.der, leaf.len), big[leaf.len - 5] ^= 1;
    CHECK(atls_x509_parse(&tmp.c, big, leaf.len) == ATLS_OK, "tampered signature still parses");
    chain[0] = &tmp;
    CHECK(vfy(t, chain, 2, NULL, NOW, 1) == ATLS_ERR_CERT_SIGNATURE, "tampered signature refused");
    atls_x509_free(tmp.c);
    /* path length: root (path length 0) -> intermediate 1 -> intermediate 2 -> leaf */
    {
        atls_trust *t3;
        g = G("PL Root", &rk, NULL, &rk, 1), g.path_len = 0, mk(&tmp, &g);
        g = G("PL Inter 1", &ik, &tmp, &rk, 1), mk(&tmp2, &g);
        g = G("PL Inter 2", &xk, &tmp2, &ik, 1), mk(&nroot, &g);
        g = G("pl.example", &lk, &nroot, &xk, 0), mk(&ninter, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, tmp.der, tmp.len);
        chain[0] = &ninter, chain[1] = &nroot, chain[2] = &tmp2;
        CHECK(vfy(t3, chain, 3, NULL, NOW, 1) == ATLS_ERR_CERT_USAGE, "path length constraint enforced");
        atls_trust_free(t3);
        unmk(&tmp), unmk(&tmp2), unmk(&nroot), unmk(&ninter);
    }
    /* a loop: A <- B <- A' (A' has A's name and key, signed by B) */
    {
        key ak, bk;
        atls_trust *t3;
        mkkey(&ak, ATLS_KEY_ED25519), mkkey(&bk, ATLS_KEY_ED25519);
        g = G("Loop A", &ak, NULL, &ak, 1), mk(&tmp, &g);
        g = G("Loop B", &bk, &tmp, &ak, 1), mk(&tmp2, &g);
        g = G("Loop A", &ak, &tmp2, &bk, 1), mk(&nroot, &g);
        g = G("loop.example", &lk, &tmp, &ak, 0), mk(&ninter, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, other.der, other.len);
        chain[0] = &ninter, chain[1] = &nroot, chain[2] = &tmp2;
        CHECK(vfy(t3, chain, 3, NULL, NOW, 1) == ATLS_ERR_CERT_UNTRUSTED, "issuer loop ends untrusted");
        atls_trust_add_der(t3, tmp.der, tmp.len);
        CHECK(vfy(t3, chain, 3, NULL, NOW, 1) == ATLS_OK, "loop with A trusted verifies");
        atls_trust_free(t3);
        unmk(&tmp), unmk(&tmp2), unmk(&nroot), unmk(&ninter);
    }
    /* name constraints */
    {
        static const char *const in_dns[] = {"www.example.com"}, *const out_dns[] = {"www.other.org"};
        atls_trust *t3;
        g = G("NC Root", &rk, NULL, &rk, 1), g.nc_dns = "example.com", mk(&nroot, &g);
        g = G("nc in", &lk, &nroot, &rk, 0), g.dns = in_dns, g.n_dns = 1, mk(&tmp, &g);
        g = G("nc out", &lk, &nroot, &rk, 0), g.dns = out_dns, g.n_dns = 1, mk(&tmp2, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, nroot.der, nroot.len);
        chain[0] = &tmp;
        CHECK(vfy(t3, chain, 1, "www.example.com", NOW, 1) == ATLS_OK, "name constraints: permitted subtree");
        chain[0] = &tmp2;
        CHECK(vfy(t3, chain, 1, "www.other.org", NOW, 1) == ATLS_ERR_CERT_USAGE, "name constraints: outside the permitted subtree refused");
        atls_trust_free(t3);
        unmk(&tmp), unmk(&tmp2), unmk(&nroot);
    }
    { /* an excluded subtree: a wildcard that could stand for an excluded name is refused */
        static const char *const wild[] = {"*.example.com"}, *const fine[] = {"www.example.org"};
        atls_trust *t3;
        g = G("NC Excluding Root", &rk, NULL, &rk, 1), g.nc_dns = "secret.example.com", g.nc_exclude = 1, mk(&nroot, &g);
        g = G("nc wild", &lk, &nroot, &rk, 0), g.dns = wild, g.n_dns = 1, mk(&tmp, &g);
        g = G("nc fine", &lk, &nroot, &rk, 0), g.dns = fine, g.n_dns = 1, mk(&tmp2, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, nroot.der, nroot.len);
        chain[0] = &tmp;
        CHECK(vfy(t3, chain, 1, "secret.example.com", NOW, 1) == ATLS_ERR_CERT_USAGE && vfy(t3, chain, 1, "www.example.com", NOW, 1) == ATLS_ERR_CERT_USAGE,
              "name constraints: a wildcard over an excluded subtree refused");
        chain[0] = &tmp2;
        CHECK(vfy(t3, chain, 1, "www.example.org", NOW, 1) == ATLS_OK, "name constraints: a name outside the excluded subtree");
        atls_trust_free(t3);
        unmk(&tmp), unmk(&tmp2), unmk(&nroot);
    }
    { /* trailing dots on either side, minimum in a GeneralSubtree, the base "." */
        static const char *const wdot[] = {"*.example.com."}, *const wild[] = {"*.example.com"}, *const sec[] = {"secret.example.com"},
                                 *const www[] = {"www.example.com"};
        struct { const char *base; int excl, minimum; const char *const *san; const char *host; int want; } nc[] = {
            {"secret.example.com", 1, 0, wdot, "secret.example.com", ATLS_ERR_CERT_USAGE},
            {"secret.example.com.", 1, 0, wild, "secret.example.com", ATLS_ERR_CERT_USAGE},
            {"secret.example.com.", 1, 0, sec, "secret.example.com", ATLS_ERR_CERT_USAGE},
            {"secret.example.com.", 1, 0, www, "www.example.com", ATLS_OK},
            {".example.com.", 0, 0, www, "www.example.com", ATLS_OK},
            {"example.com", 0, 1, www, "www.example.com", ATLS_ERR_CERT_USAGE},
            {"example.com", 0, 1, NULL, NULL, ATLS_ERR_CERT_USAGE},
            {".", 0, 0, www, "www.example.com", ATLS_ERR_CERT_USAGE},
            {".", 1, 0, www, "www.example.com", ATLS_OK}};
        size_t k;
        for (k = 0; k < sizeof nc / sizeof *nc; k++) {
            atls_trust *t3;
            int rc;
            g = G("NC Root", &rk, NULL, &rk, 1), g.nc_dns = nc[k].base, g.nc_exclude = nc[k].excl, g.nc_minimum = nc[k].minimum, mk(&nroot, &g);
            g = G("nc leaf", &lk, &nroot, &rk, 0), g.dns = nc[k].san, g.n_dns = nc[k].san ? 1 : 0, mk(&tmp, &g);
            atls_trust_new(&t3);
            atls_trust_add_der(t3, nroot.der, nroot.len);
            chain[0] = &tmp;
            rc = vfy(t3, chain, 1, nc[k].host, NOW, 1);
            CHECK(rc == nc[k].want, "name constraints %s base %s minimum %d, SAN %s: %d, want %d", nc[k].excl ? "excluded" : "permitted", nc[k].base,
                  nc[k].minimum, nc[k].san ? nc[k].san[0] : "(none)", rc, nc[k].want);
            atls_trust_free(t3);
            unmk(&tmp), unmk(&nroot);
        }
    }
    { /* policy extensions are never processed: critical ones refused (RFC 5280 4.2), others pass */
        static const uint8_t pol_c[] = {0x30, 0x14, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x01, 0x01, 0xff, 0x04, 0x0a,
                                        0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00},
                             pol_n[] = {0x30, 0x11, 0x06, 0x03, 0x55, 0x1d, 0x20, 0x04, 0x0a, 0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00},
                             cons_c[] = {0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x24, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x80, 0x01, 0x00},
                             inh_c[] = {0x30, 0x0d, 0x06, 0x03, 0x55, 0x1d, 0x36, 0x01, 0x01, 0xff, 0x04, 0x03, 0x02, 0x01, 0x00};
        struct { const uint8_t *ext; size_t n; int want; const char *what; } pc[] = {
            {pol_c, sizeof pol_c, ATLS_ERR_CERT_CRITICAL, "critical certificatePolicies"},
            {cons_c, sizeof cons_c, ATLS_ERR_CERT_CRITICAL, "critical policyConstraints"},
            {inh_c, sizeof inh_c, ATLS_ERR_CERT_CRITICAL, "critical inhibitAnyPolicy"},
            {pol_n, sizeof pol_n, ATLS_OK, "non-critical certificatePolicies"}};
        size_t k;
        for (k = 0; k < sizeof pc / sizeof *pc; k++) {
            g = G("policy leaf", &lk, &inter, &ik, 0), g.ext = pc[k].ext, g.ext_len = pc[k].n, mk(&tmp, &g);
            chain[0] = &tmp, chain[1] = &inter;
            CHECK(vfy(t, chain, 2, NULL, NOW, 1) == pc[k].want, "%s: %d", pc[k].what, vfy(t, chain, 2, NULL, NOW, 1));
            unmk(&tmp);
        }
    }
    { /* a self-issued intermediate (a key rollover) is exempt from the root's name constraints; the leaf never is */
        static const char *const evil[] = {"evil.test"}, *const www[] = {"www.example.com"};
        atls_trust *t3;
        cert si;
        g = G("NC Root", &rk, NULL, &rk, 1), g.nc_dns = "example.com", mk(&nroot, &g);
        g = G("NC Root", &xk, &nroot, &rk, 1), g.dns = evil, g.n_dns = 1, mk(&si, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, nroot.der, nroot.len);
        g = G("leaf", &lk, &si, &xk, 0), g.dns = www, g.n_dns = 1, mk(&tmp, &g);
        chain[0] = &tmp, chain[1] = &si;
        CHECK(vfy(t3, chain, 2, "www.example.com", NOW, 1) == ATLS_OK, "self-issued intermediate outside the constraints: exempt, chain ok");
        unmk(&tmp);
        g = G("leaf", &lk, &nroot, &rk, 0), g.dns = evil, g.n_dns = 1, mk(&tmp, &g);
        chain[0] = &tmp;
        CHECK(vfy(t3, chain, 1, "evil.test", NOW, 1) == ATLS_ERR_CERT_USAGE, "leaf outside the constraints refused");
        unmk(&tmp);
        g = G("NC Root", &lk, &nroot, &rk, 0), g.dns = evil, g.n_dns = 1, mk(&tmp, &g);
        CHECK(vfy(t3, chain, 1, "evil.test", NOW, 1) == ATLS_ERR_CERT_USAGE, "self-issued leaf outside the constraints refused (no exemption)");
        unmk(&tmp), unmk(&si), unmk(&nroot);
        atls_trust_free(t3);
    }
    { /* IP subtrees: address and mask, 8 or 32 bytes, checked even when the leaf has no IP name */
        static const char *const www[] = {"www.example.com"};
        static const uint8_t ip[32] = {192, 168, 0, 0, 255, 255, 0, 0};
        static const size_t lens[] = {6, 12, 8};
        size_t k;
        for (k = 0; k < 3; k++) {
            uint8_t d[128], e[64];
            size_t n, m;
            atls_trust *t3;
            n = tlv(d, 0x82, "example.com", 11), n = tlv(d, 0x30, d, n);
            m = tlv(e, 0x87, ip, lens[k]), m = tlv(e, 0x30, e, m);
            memcpy(d + n, e, m), n += m;
            n = tlv(d, 0xa0, d, n), n = tlv(d, 0x30, d, n), n = tlv(d, 0x04, d, n);
            memmove(d + 8, d, n), memcpy(d, "\x06\x03\x55\x1d\x1e\x01\x01\xff", 8), n += 8;
            n = tlv(d, 0x30, d, n);
            g = G("IP NC Root", &rk, NULL, &rk, 1), g.ext = d, g.ext_len = n, mk(&nroot, &g);
            g = G("leaf", &lk, &nroot, &rk, 0), g.dns = www, g.n_dns = 1, mk(&tmp, &g);
            atls_trust_new(&t3);
            atls_trust_add_der(t3, nroot.der, nroot.len);
            chain[0] = &tmp;
            CHECK(vfy(t3, chain, 1, "www.example.com", NOW, 1) == (lens[k] == 8 ? ATLS_OK : ATLS_ERR_CERT_USAGE),
                  "an iPAddress subtree of %u bytes, a leaf with a DNS name only", (unsigned)lens[k]);
            atls_trust_free(t3);
            unmk(&tmp), unmk(&nroot);
        }
    }
    { /* AKI: [0] [1] [2] in this order, nothing more (RFC 5280 4.2.1.1) */
        static const uint8_t name[] = {0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 't', 'e', 's', 't'};
        static const char *const what[] = {"[0] [1] [2]", "[0] [1] [2] and a NULL after", "[0] twice", "[2] not minimal"};
        int k;
        for (k = 0; k < 4; k++) {
            uint8_t d[160], e[64], keyid[20];
            size_t n, m;
            atls_cert *pc = NULL;
            memset(keyid, 0x42, sizeof keyid);
            n = tlv(d, 0x80, keyid, 20);
            if (k == 2) n += tlv(d + n, 0x80, keyid, 20);
            m = tlv(e, 0xa4, name, sizeof name), m = tlv(e, 0xa1, e, m);
            memcpy(d + n, e, m), n += m;
            if (k == 3) memcpy(d + n, "\x82\x02\x00\x01", 4), n += 4;
            else memcpy(d + n, "\x82\x01\x01", 3), n += 3;
            if (k == 1) memcpy(d + n, "\x05\x00", 2), n += 2;
            n = tlv(d, 0x30, d, n), n = tlv(d, 0x04, d, n);
            memmove(d + 5, d, n), memcpy(d, "\x06\x03\x55\x1d\x23", 5), n += 5;
            n = tlv(d, 0x30, d, n);
            g = G("aki", &lk, NULL, &lk, 0), g.ext = d, g.ext_len = n;
            CHECK(atls_certgen_make(&tmp.der, &tmp.len, &g) == ATLS_OK, "make the AKI certificate");
            CHECK(atls_x509_parse(&pc, tmp.der, tmp.len) == (k ? ATLS_ERR_DECODE : ATLS_OK), "AKI %s", what[k]);
            atls_x509_free(pc);
            atls_free(tmp.der);
            memset(&tmp, 0, sizeof tmp);
        }
    }
    { /* PKCS#8 / OneAsymmetricKey: [0] attributes, [1] publicKey in version 1 only, nothing more */
        static const char *const what[] = {"plain", "[0] attributes", "[0] then a NULL", "version 1 with [1] publicKey", "version 0 with [1] publicKey"};
        static const int want[] = {ATLS_OK, ATLS_OK, ATLS_ERR_DECODE, ATLS_OK, ATLS_ERR_DECODE};
        int k;
        for (k = 0; k < 5; k++) {
            uint8_t d[128], e[40];
            const uint8_t *ders[1];
            size_t n, m, lens1[1];
            atls_identity *id = NULL;
            memcpy(d, "\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70", 10), n = 10;
            if (k == 3) d[2] = 1;
            m = tlv(e, 0x04, rk.priv, 32), m = tlv(e, 0x04, e, m);
            memcpy(d + n, e, m), n += m;
            if (k == 1 || k == 2) memcpy(d + n, "\xa0\x07\x30\x05\x06\x03\x2a\x03\x04", 9), n += 9;
            if (k == 2) memcpy(d + n, "\x05\x00", 2), n += 2;
            if (k >= 3) d[n] = 0x81, d[n + 1] = 33, d[n + 2] = 0, memcpy(d + n + 3, rk.pub, 32), n += 35;
            n = tlv(d, 0x30, d, n);
            ders[0] = root.der, lens1[0] = root.len;
            CHECK(atls_identity_new_der(&id, ders, lens1, 1, d, n) == want[k], "PKCS#8 %s", what[k]);
            atls_identity_free(id);
        }
    }
#define LIT(s) s, sizeof(s) - 1
#define AKI_DIR "\xa1\x13\xa4\x11\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04" "test"
#define AKI_SER "\x82\x01\x01"
    { /* AKI [1]: GeneralNames, each one of the nine forms (RFC 5280 4.2.1.6); [1] and [2] together or neither (A.2) */
        static const struct { const char *b; size_t n; int want; const char *what; } ak[] = {
            {LIT(""), ATLS_OK, "[0] alone"},
            {LIT(AKI_DIR AKI_SER), ATLS_OK, "[0] [1] directoryName [2]"},
            {LIT("\xa1\x05\x82\x03" "a.b" AKI_SER), ATLS_OK, "[1] dNSName"},
            {LIT("\xa1\x07\x81\x05" "a@b.c" AKI_SER), ATLS_OK, "[1] rfc822Name"},
            {LIT("\xa1\x05\x86\x03" "u:x" AKI_SER), ATLS_OK, "[1] uniformResourceIdentifier"},
            {LIT("\xa1\x06\x87\x04\x7f\x00\x00\x01" AKI_SER), ATLS_OK, "[1] iPAddress"},
            {LIT("\xa1\x05\x88\x03\x2a\x03\x04" AKI_SER), ATLS_OK, "[1] registeredID"},
            {LIT("\xa1\x0c\xa0\x0a\x06\x03\x2a\x03\x04\xa0\x03\x0c\x01" "x" AKI_SER), ATLS_OK, "[1] otherName"},
            {LIT("\xa1\x04\xa3\x02\x30\x00" AKI_SER), ATLS_OK, "[1] x400Address"},
            {LIT("\xa1\x07\xa5\x05\xa1\x03\x0c\x01" "x" AKI_SER), ATLS_OK, "[1] ediPartyName"},
            {LIT("\xa1\x0b\x82\x03" "a.b" "\x87\x04\x7f\x00\x00\x01" AKI_SER), ATLS_OK, "[1] two names"},
            {LIT("\xa1\x02\x05\x00" AKI_SER), ATLS_ERR_DECODE, "[1] holding a NULL"},
            {LIT(AKI_DIR), ATLS_ERR_DECODE, "[1] without [2]"},
            {LIT(AKI_SER), ATLS_ERR_DECODE, "[2] without [1]"},
            {LIT(AKI_DIR AKI_SER "\x05\x00"), ATLS_ERR_DECODE, "a NULL after [2]"},
            {LIT("\xa1\x00" AKI_SER), ATLS_ERR_DECODE, "[1] empty"},
            {LIT("\xa1\x03\x02\x01\x01" AKI_SER), ATLS_ERR_DECODE, "[1] holding an INTEGER"},
            {LIT("\xa1\x03\x80\x01\x00" AKI_SER), ATLS_ERR_DECODE, "[1] primitive [0]"},
            {LIT("\xa1\x03\x84\x01\x00" AKI_SER), ATLS_ERR_DECODE, "[1] primitive [4]"},
            {LIT("\xa1\x04\xa2\x02\x04\x00" AKI_SER), ATLS_ERR_DECODE, "[1] constructed [2]"},
            {LIT("\xa1\x03\x89\x01\x00" AKI_SER), ATLS_ERR_DECODE, "[1] tag [9]"},
            {LIT("\xa1\x02\x82\x00" AKI_SER), ATLS_ERR_DECODE, "[1] empty dNSName"},
            {LIT("\xa1\x05\x82\x03" "a b" AKI_SER), ATLS_ERR_DECODE, "[1] dNSName with a space"},
            {LIT("\xa1\x03\x81\x01\x80" AKI_SER), ATLS_ERR_DECODE, "[1] rfc822Name not ASCII"},
            {LIT("\xa1\x03\x86\x01\xff" AKI_SER), ATLS_ERR_DECODE, "[1] URI not ASCII"},
            {LIT("\xa1\x07\x87\x05\x01\x02\x03\x04\x05" AKI_SER), ATLS_ERR_DECODE, "[1] iPAddress of 5 bytes"},
            {LIT("\xa1\x04\x88\x02\x2a\x83" AKI_SER), ATLS_ERR_DECODE, "[1] registeredID unterminated"},
            {LIT("\xa1\x02\x88\x00" AKI_SER), ATLS_ERR_DECODE, "[1] registeredID empty"},
            {LIT("\xa1\x02\xa0\x00" AKI_SER), ATLS_ERR_DECODE, "[1] otherName empty"},
            {LIT("\xa1\x04\xa3\x02\x05\x01" AKI_SER), ATLS_ERR_DECODE, "[1] x400Address not DER"},
            {LIT("\xa1\x02\xa4\x00" AKI_SER), ATLS_ERR_DECODE, "[1] directoryName empty"},
            {LIT("\xa1\x04\xa4\x02\x05\x00" AKI_SER), ATLS_ERR_DECODE, "[1] directoryName not a Name"},
            {LIT("\xa1\x06\xa4\x04\x30\x00\x30\x00" AKI_SER), ATLS_ERR_DECODE, "[1] directoryName of two Names"},
            {LIT("\xa1\x06\xa4\x04\x30\x02\x31\x00" AKI_SER), ATLS_ERR_DECODE, "[1] directoryName with an empty RDN"},
            {LIT("\xa1\x07\x82\x03" "a.b" "\x05\x00" AKI_SER), ATLS_ERR_DECODE, "[1] a name, then a NULL"}};
        /* subjectAltName shares the GeneralName rules */
        static const struct { const char *b; size_t n; int want; const char *what; } sn[] = {
            {LIT("\x81\x05" "a@b.c"), ATLS_OK, "rfc822Name"},
            {LIT("\x86\x03" "u:x"), ATLS_OK, "uniformResourceIdentifier"},
            {LIT("\x88\x03\x2a\x03\x04"), ATLS_OK, "registeredID"},
            {LIT("\xa4\x11\x30\x0f\x31\x0d\x30\x0b\x06\x03\x55\x04\x03\x0c\x04" "test"), ATLS_OK, "directoryName"},
            {LIT("\x82\x03" "a.b" "\x05\x00"), ATLS_ERR_DECODE, "a dNSName, then a NULL"},
            {LIT("\x84\x01\x00"), ATLS_ERR_DECODE, "primitive [4]"},
            {LIT("\x81\x01\x80"), ATLS_ERR_DECODE, "rfc822Name not ASCII"},
            {LIT(""), ATLS_ERR_DECODE, "no name"}};
        uint8_t keyid[20];
        size_t k;
        memset(keyid, 0x42, sizeof keyid);
        for (k = 0; k < sizeof ak / sizeof *ak; k++) {
            uint8_t d[128];
            size_t n = tlv(d, 0x80, keyid, 20);
            memcpy(d + n, ak[k].b, ak[k].n), n += ak[k].n;
            CHECK(ext_parse(&lk, "\x06\x03\x55\x1d\x23", d, n) == ak[k].want, "AKI %s", ak[k].what);
        }
        for (k = 0; k < sizeof sn / sizeof *sn; k++)
            CHECK(ext_parse(&lk, "\x06\x03\x55\x1d\x11", sn[k].b, sn[k].n) == sn[k].want, "subjectAltName %s", sn[k].what);
    }
    { /* OneAsymmetricKey version 1 (RFC 5958 2): [1] publicKey optional; when present a BIT STRING of at least one
         byte, its unused bits zero (X.690 11.2.1) */
        static const struct { const char *t; size_t n; int want; const char *what; } pk[] = {
            {LIT(""), ATLS_OK, "none"},
            {LIT("\xa0\x07\x30\x05\x06\x03\x2a\x03\x04\x81\x02\x00\x07"), ATLS_OK, "after [0] attributes"},
            {LIT("\x81\x02\x01\xfe"), ATLS_OK, "1 unused bit, zero"},
            {LIT("\x81\x02\x07\x80"), ATLS_OK, "7 unused bits, zero"},
            {LIT("\x81\x02\x00\xff"), ATLS_OK, "no unused bit"},
            {LIT("\x81\x01\x00"), ATLS_ERR_DECODE, "0 bits"},
            {LIT("\x81\x00"), ATLS_ERR_DECODE, "no byte at all"},
            {LIT("\x81\x01\x01"), ATLS_ERR_DECODE, "1 unused bit of none"},
            {LIT("\x81\x02\x01\xff"), ATLS_ERR_DECODE, "1 unused bit, set"},
            {LIT("\x81\x02\x07\x81"), ATLS_ERR_DECODE, "7 unused bits, one set"},
            {LIT("\x81\x02\x08\x00"), ATLS_ERR_DECODE, "8 unused bits"},
            {LIT("\x81\x02\x00\x07\x05\x00"), ATLS_ERR_DECODE, "then a NULL"},
            {LIT("\x81\x02\x00\x07\xa0\x07\x30\x05\x06\x03\x2a\x03\x04"), ATLS_ERR_DECODE, "before [0] attributes"},
            {LIT("\x81\x02\x00\x07\x81\x02\x00\x07"), ATLS_ERR_DECODE, "twice"}};
        size_t k;
        for (k = 0; k < sizeof pk / sizeof *pk; k++) {
            uint8_t d[128], e[40];
            const uint8_t *ders[1];
            size_t n, m, lens1[1];
            atls_identity *id = NULL;
            memcpy(d, "\x02\x01\x01\x30\x05\x06\x03\x2b\x65\x70", 10), n = 10;
            m = tlv(e, 0x04, rk.priv, 32), m = tlv(e, 0x04, e, m);
            memcpy(d + n, e, m), n += m;
            memcpy(d + n, pk[k].t, pk[k].n), n += pk[k].n;
            n = tlv(d, 0x30, d, n);
            ders[0] = root.der, lens1[0] = root.len;
            CHECK(atls_identity_new_der(&id, ders, lens1, 1, d, n) == pk[k].want, "PKCS#8 version 1, publicKey %s", pk[k].what);
            atls_identity_free(id);
        }
    }
#undef AKI_SER
#undef AKI_DIR
#undef LIT
    /* a self-signed leaf trusted directly */
    {
        atls_trust *t3;
        g = G("self.example", &lk, NULL, &lk, 0), mk(&tmp, &g);
        atls_trust_new(&t3);
        atls_trust_add_der(t3, tmp.der, tmp.len);
        chain[0] = &tmp;
        CHECK(vfy(t3, chain, 1, NULL, NOW, 1) == ATLS_OK, "a trusted leaf verifies alone");
        atls_trust_free(t3);
        unmk(&tmp);
    }
    /* fields and text */
    atls_x509_get_info(leaf.c, &info);
    CHECK(info.version == 3 && info.key_type == ATLS_KEY_P256 && info.key_bits == 256 && info.sig_alg == ATLS_SIG_ECDSA_SHA256 && !info.is_ca &&
              info.path_len == -1 && info.has_key_usage && info.key_usage == ATLS_KU_DIGITAL_SIGNATURE && info.ext_key_usage == ATLS_EKU_SERVER &&
              info.ski && info.aki && info.n_san == 2 && !info.self_issued,
          "leaf fields");
    CHECK(atls_x509_name(leaf.c, 0, name, sizeof name) == ATLS_OK && !strcmp(name, "CN=www.example.com"), "subject text %s", name);
    CHECK(atls_x509_name(leaf.c, 1, name, sizeof name) == ATLS_OK && !strcmp(name, "CN=Test Intermediate"), "issuer text %s", name);
    CHECK(atls_x509_name(leaf.c, 0, name, 5) == ATLS_ERR_LIMIT && strlen(name) < 5, "name cut at the buffer");
    CHECK(atls_x509_san(l6.c, 0, &type, name, sizeof name) == ATLS_OK && type == ATLS_SAN_IP && !strcmp(name, "2001:db8::7"), "IPv6 SAN text %s", name);
    CHECK(atls_x509_san(l4.c, 0, &type, name, sizeof name) == ATLS_OK && !strcmp(name, "192.0.2.7") && atls_x509_san(l4.c, 1, &type, 0, 0) == ATLS_CLOSED,
          "IPv4 SAN text");
    atls_x509_get_info(root.c, &info);
    CHECK(info.is_ca && info.path_len == 1 && info.self_issued && info.key_type == ATLS_KEY_ED25519 && info.sig_alg == ATLS_SIG_ED25519, "root fields");
    /* PEM trust bundles and identities */
    {
        size_t n = pem(text, "CERTIFICATE", root.der, root.len), kl;
        atls_trust *t3;
        atls_identity *id;
        atls_buf p8;
        char kp[2000], cp[6000];
        n += (size_t)sprintf(text + n, "# junk between\n");
        n += pem(text + n, "CERTIFICATE", other.der, other.len);
        atls_trust_new(&t3);
        CHECK(atls_trust_add_pem(t3, text, n, &added) == ATLS_OK && added == 2 && atls_trust_count(t3) == 2, "trust bundle of 2");
        atls_trust_free(t3);
        memset(&p8, 0, sizeof p8);
        atls_pkcs8_make(&p8, ATLS_KEY_P256, lk.priv);
        kl = pem(kp, "PRIVATE KEY", p8.p, p8.n);
        n = pem(cp, "CERTIFICATE", leaf.der, leaf.len);
        n += pem(cp + n, "CERTIFICATE", inter.der, inter.len);
        CHECK(atls_identity_new_pem(&id, cp, n, kp, kl) == ATLS_OK, "identity from PEM chain and PKCS #8 P-256 key");
        atls_identity_free(id);
        atls_buf_free(&p8);
        memset(&p8, 0, sizeof p8);
        atls_pkcs8_make(&p8, ATLS_KEY_P256, xk.priv);
        kl = pem(kp, "PRIVATE KEY", p8.p, p8.n);
        CHECK(atls_identity_new_pem(&id, cp, n, kp, kl) == ATLS_ERR_ARG, "identity with a key of another certificate refused");
        atls_buf_free(&p8);
        memset(&p8, 0, sizeof p8);
        atls_pkcs8_make(&p8, ATLS_KEY_ED25519, rk.priv);
        kl = pem(kp, "PRIVATE KEY", p8.p, p8.n);
        n = pem(cp, "CERTIFICATE", root.der, root.len);
        CHECK(atls_identity_new_pem(&id, cp, n, kp, kl) == ATLS_OK, "identity with a PKCS #8 Ed25519 key");
        atls_identity_free(id);
        atls_buf_free(&p8);
        { /* SEC 1: the ECPrivateKey inside the PKCS #8 OCTET STRING */
            uint8_t sec1[200];
            size_t sl;
            memset(&p8, 0, sizeof p8);
            atls_pkcs8_make(&p8, ATLS_KEY_P256, lk.priv);
            {
                atls_slice in, s, x;
                in.p = p8.p, in.n = p8.n;
                atls_der_get(&in, 0x30, &s);
                atls_der_get(&s, 0x02, &x);
                atls_der_get(&s, 0x30, &x);
                atls_der_get(&s, 0x04, &x);
                memcpy(sec1, x.p, x.n), sl = x.n;
            }
            kl = pem(kp, "EC PRIVATE KEY", sec1, sl);
            n = pem(cp, "CERTIFICATE", leaf.der, leaf.len);
            CHECK(atls_identity_new_pem(&id, cp, n, kp, kl) == ATLS_OK, "identity with a SEC 1 EC PRIVATE KEY");
            atls_identity_free(id);
            atls_buf_free(&p8);
        }
    }
    atls_trust_free(t), atls_trust_free(t2);
    unmk(&root), unmk(&inter), unmk(&leaf), unmk(&l4), unmk(&l6), unmk(&lw), unmk(&other);
    { /* RSA under 2048 bits refused as a leaf, even one trusted directly (RFC 8448's RSA-1024 certificate) */
        static uint8_t der[600];
        size_t dl = unhex(R8448_CERT_DER, der);
        atls_trust *s;
        atls_cert *rc1024 = NULL;
        atls_trust_new(&s);
        CHECK(atls_trust_add_der(s, der, dl) == ATLS_OK && atls_x509_parse(&rc1024, der, dl) == ATLS_OK, "RFC 8448 certificate parses");
        CHECK(atls_x509_verify_chain(s, &rc1024, 1, NULL, 1500000000, ATLS_PURPOSE_ANY, NULL) == ATLS_ERR_CERT_WEAK, "RSA-1024 leaf refused as weak");
        atls_x509_free(rc1024);
        atls_trust_free(s);
    }
    { /* the system's roots: the Windows ROOT store, a Linux bundle, /etc/ssl/cert.pem */
        atls_trust *s;
        int rc;
        atls_trust_new(&s);
        rc = atls_trust_load_system(s, &added);
        CHECK(rc == ATLS_OK && added >= 10 && atls_trust_count(s) == added, "system roots: rc %d, %u loaded", rc, (unsigned)added);
        printf("system roots: %u certificates loaded\n", (unsigned)added);
        atls_trust_free(s);
    }
}

/* ------------------------------------------------------------------ TLS: RFC 8448 */

static void test_rfc8448(void) {
    static uint8_t ch[300], rec[1000], want[1000], out[1000];
    uint8_t xk[32];
    size_t chl = unhex(R8448_CH, ch), n, got, taken;
    atls_config cfg;
    atls_conn *c;
    atls_info info;
    int rc;
    unhex(R8448_CLIENT_X25519, xk);
    atls_config_init(&cfg);
    cfg.verify = ATLS_VERIFY_NONE;
    CHECK(atls_conn_new_client(&c, &cfg, "server") == ATLS_OK, "replay client");
    CHECK(atls_test_client_replay(c, ch, chl, xk) == ATLS_OK, "replay ClientHello");
    n = unhex(R8448_S_SH, rec), atls_feed_cipher(c, rec, n, &taken);
    n = unhex(R8448_S_FLIGHT, rec), atls_feed_cipher(c, rec, n, &taken);
    rc = atls_handshake_step(c);
    CHECK(rc == ATLS_WANT_WRITE, "RFC 8448 handshake: %d %s", rc, atls_conn_error(c));
    atls_drain_cipher(c, out, sizeof out, &got);
    n = unhex(R8448_C_FIN, want);
    CHECK(got == n && !memcmp(out, want, n), "RFC 8448: our client Finished record is byte for byte the trace's (%u bytes)", (unsigned)got);
    CHECK(atls_handshake_step(c) == ATLS_OK, "RFC 8448 handshake done");
    atls_negotiated_info(c, &info);
    CHECK(info.cipher == 0x1301 && info.group == 0x1d && info.sig_scheme == 0x0804 && !info.peer_verified, "RFC 8448 parameters (RSA-PSS CertificateVerify checked)");
    n = unhex(R8448_S_NST, rec), atls_feed_cipher(c, rec, n, &taken);
    CHECK(atls_read_plain(c, out, sizeof out, &got) == ATLS_WANT_READ, "RFC 8448 NewSessionTicket taken");
    n = unhex(R8448_S_APP, rec), atls_feed_cipher(c, rec, n, &taken);
    CHECK(atls_read_plain(c, out, sizeof out, &got) == ATLS_OK && eqhex(out, got, R8448_APP_PAYLOAD), "RFC 8448 server application data decrypted");
    atls_negotiated_info(c, &info);
    CHECK(info.tickets == 1, "RFC 8448 ticket count");
    n = unhex(R8448_APP_PAYLOAD, rec);
    atls_write_plain(c, rec, n, &taken);
    atls_drain_cipher(c, out, sizeof out, &got);
    n = unhex(R8448_C_APP, want);
    CHECK(got == n && !memcmp(out, want, n), "RFC 8448: our application data record matches the trace");
    atls_close_notify(c);
    atls_drain_cipher(c, out, sizeof out, &got);
    n = unhex(R8448_C_ALERT, want);
    CHECK(got == n && !memcmp(out, want, n), "RFC 8448: our close_notify record matches the trace");
    n = unhex(R8448_S_ALERT, rec), atls_feed_cipher(c, rec, n, &taken);
    CHECK(atls_read_plain(c, out, sizeof out, &got) == ATLS_CLOSED, "RFC 8448 server close_notify");
    atls_conn_free(c);
    /* the same flight with one ciphertext byte changed: bad_record_mac */
    atls_conn_new_client(&c, &cfg, "server");
    atls_test_client_replay(c, ch, chl, xk);
    n = unhex(R8448_S_SH, rec), atls_feed_cipher(c, rec, n, &taken);
    n = unhex(R8448_S_FLIGHT, rec), rec[100] ^= 1, atls_feed_cipher(c, rec, n, &taken);
    rc = atls_handshake_step(c);
    atls_negotiated_info(c, &info);
    CHECK(rc == ATLS_ERR_VERIFY && info.alert_sent == 20, "RFC 8448 tampered record refused with bad_record_mac");
    atls_conn_free(c);
    /* the key schedule on its own */
    {
        uint8_t s[32];
        atls_hkdf_expand_label(ATLS_SHA256, (const uint8_t *)"\x33\xad\x0a\x1c\x60\x7e\xc0\x3b\x09\xe6\xcd\x98\x93\x68\x0c\xe2\x10\xad\xf3\x00\xaa\x1f\x26\x60\xe1\xb2\x2e\x10\xf1\x70\xf9\x2a",
                               "derived", "\xe3\xb0\xc4\x42\x98\xfc\x1c\x14\x9a\xfb\xf4\xc8\x99\x6f\xb9\x24\x27\xae\x41\xe4\x64\x9b\x93\x4c\xa4\x95\x99\x1b\x78\x52\xb8\x55",
                               32, s, 32);
        CHECK(eqhex(s, 32, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"), "RFC 8448 Derive-Secret(early, derived)");
    }
}

/* ------------------------------------------------------------------ TLS: in memory */

typedef struct pkit {
    key root, leaf, edleaf, cli, edcli;
    cert rootc, leafc, edc, clic, expc, edclic;
    atls_trust *trust;
    atls_identity *id, *edid, *cliid, *expid, *edcliid;
} pkit;

static pkit P;

static void pki_up(void) {
    static const char *const dns[] = {"localhost"};
    atls_certgen g;
    const uint8_t *ders[1];
    size_t lens[1];
    mkkey(&P.root, ATLS_KEY_ED25519), mkkey(&P.leaf, ATLS_KEY_P256), mkkey(&P.edleaf, ATLS_KEY_ED25519), mkkey(&P.cli, ATLS_KEY_P256);
    g = G("TLS Root", &P.root, NULL, &P.root, 1), mk(&P.rootc, &g);
    g = G("localhost", &P.leaf, &P.rootc, &P.root, 0), g.dns = dns, g.n_dns = 1, mk(&P.leafc, &g);
    g.key_type = ATLS_KEY_ED25519, g.pub = P.edleaf.pub, mk(&P.edc, &g);
    g = G("old.localhost", &P.leaf, &P.rootc, &P.root, 0), g.dns = dns, g.n_dns = 1, g.not_after = 1750000000, mk(&P.expc, &g);
    g = G("client", &P.cli, &P.rootc, &P.root, 0), g.eku = ATLS_EKU_CLIENT, mk(&P.clic, &g);
    mkkey(&P.edcli, ATLS_KEY_ED25519);
    g = G("ed25519 client", &P.edcli, &P.rootc, &P.root, 0), g.eku = ATLS_EKU_CLIENT, mk(&P.edclic, &g);
    atls_trust_new(&P.trust);
    atls_trust_add_der(P.trust, P.rootc.der, P.rootc.len);
    ders[0] = P.leafc.der, lens[0] = P.leafc.len;
    CHECK(atls_identity_new_raw(&P.id, ders, lens, 1, ATLS_KEY_P256, P.leaf.priv) == ATLS_OK, "server identity");
    ders[0] = P.edc.der, lens[0] = P.edc.len;
    CHECK(atls_identity_new_raw(&P.edid, ders, lens, 1, ATLS_KEY_ED25519, P.edleaf.priv) == ATLS_OK, "Ed25519 identity");
    ders[0] = P.clic.der, lens[0] = P.clic.len;
    CHECK(atls_identity_new_raw(&P.cliid, ders, lens, 1, ATLS_KEY_P256, P.cli.priv) == ATLS_OK, "client identity");
    ders[0] = P.expc.der, lens[0] = P.expc.len;
    CHECK(atls_identity_new_raw(&P.expid, ders, lens, 1, ATLS_KEY_P256, P.leaf.priv) == ATLS_OK, "expired identity");
    ders[0] = P.edclic.der, lens[0] = P.edclic.len;
    CHECK(atls_identity_new_raw(&P.edcliid, ders, lens, 1, ATLS_KEY_ED25519, P.edcli.priv) == ATLS_OK, "Ed25519 client identity");
}

static void pki_down(void) {
    atls_identity_free(P.id), atls_identity_free(P.edid), atls_identity_free(P.cliid), atls_identity_free(P.expid), atls_identity_free(P.edcliid);
    atls_trust_free(P.trust);
    unmk(&P.rootc), unmk(&P.leafc), unmk(&P.edc), unmk(&P.clic), unmk(&P.expc), unmk(&P.edclic);
}

static size_t move(atls_conn *a, atls_conn *b) {
    const uint8_t *p;
    size_t n, t, total = 0;
    while (atls_cipher_out_buf(a, &p, &n) == ATLS_OK && n) {
        if (atls_feed_cipher(b, p, n, &t) != ATLS_OK || !t) break;
        atls_cipher_out_commit(a, t);
        total += t;
    }
    return total;
}

/* both sides until done or an error: 0 done, else the first error (client's first) */
static int run(atls_conn *cl, atls_conn *sv, int *rc_c, int *rc_s) {
    int i, a = 0, b = 0;
    for (i = 0; i < 40; i++) {
        a = atls_handshake_step(cl);
        move(cl, sv);
        b = atls_handshake_step(sv);
        move(sv, cl);
        if ((a == ATLS_OK && b == ATLS_OK && !atls_pending_cipher(cl) && !atls_pending_cipher(sv)) || a < 0 || b < 0) break;
    }
    if (a < 0 || b < 0) { /* let the other side see the alert */
        int a2 = atls_handshake_step(cl), b2 = atls_handshake_step(sv);
        if (a >= 0) a = a2;
        if (b >= 0) b = b2;
    }
    *rc_c = a, *rc_s = b;
    return a < 0 ? a : b < 0 ? b : 0;
}

static void pair(atls_conn **cl, atls_conn **sv, atls_config *cc, atls_config *sc, const char *host) {
    *cl = *sv = NULL;
    CHECK(atls_conn_new_client(cl, cc, host) == ATLS_OK && atls_conn_new_server(sv, sc) == ATLS_OK, "new connections");
}

static void cfgs(atls_config *cc, atls_config *sc) {
    atls_config_init(cc), atls_config_init(sc);
    cc->trust = P.trust, cc->now = NOW;
    sc->identity = P.id, sc->trust = P.trust, sc->now = NOW;
}

static void test_loopback(int quick) {
    static const uint16_t groups[3] = {ATLS_GROUP_X25519MLKEM768, ATLS_GROUP_X25519, ATLS_GROUP_SECP256R1};
    static const uint16_t suites[3] = {0x1301, 0x1302, 0x1303};
    int g, s, h, e, n = 0;
    for (g = 0; g < 3; g++)
        for (s = 0; s < 3; s++)
            for (h = 0; h < 2; h++)
                for (e = 0; e < 2; e++) {
                    atls_loop_opts o;
                    atls_loop_result r;
                    if (quick && (s || e)) continue;
                    memset(&o, 0, sizeof o);
                    o.group = groups[g], o.cipher = suites[s], o.hrr = h, o.ed25519_leaf = e, o.bytes = 20000, o.key_update = (g + s) & 1;
                    atls_loopback(&o, &r);
                    CHECK(r.rc == ATLS_OK && r.client.group == groups[g] && r.client.cipher == suites[s] && r.client.hrr == h && r.client.peer_verified &&
                              r.client.sig_scheme == (e ? 0x0807 : 0x0403),
                          "loopback group %04x suite %04x hrr %d ed25519 %d: %s", groups[g], suites[s], h, e, r.error);
                    n++;
                }
    {
        atls_loop_opts o;
        atls_loop_result r;
        memset(&o, 0, sizeof o);
        o.mutual = 1, o.key_update = 1, o.bytes = quick ? 100000 : 4u << 20;
        atls_loopback(&o, &r);
        CHECK(r.rc == ATLS_OK && r.server.client_auth && r.server.peer_verified && r.client.key_updates_received >= 1 &&
                  r.client.app_bytes_in == o.bytes && r.server.app_bytes_in == o.bytes,
              "loopback with a client certificate, key updates and %llu bytes each way: %s", (unsigned long long)o.bytes, r.error);
        printf("loopback: %d runs over 3 groups x 3 suites x HelloRetryRequest x 2 server keys, then %llu bytes each way with mutual "
               "authentication (%.1f MB/s)\n",
               n, (unsigned long long)o.bytes, r.xfer_ns ? 2.0 * (double)o.bytes / 1e6 / ((double)r.xfer_ns / 1e9) : 0.0);
    }
    { /* the blocking-callback wrappers over a pair of in-memory pipes */
        atls_conn *cl, *sv;
        atls_config cc, sc;
        int rc_c, rc_s;
        cfgs(&cc, &sc);
        pair(&cl, &sv, &cc, &sc, "localhost");
        CHECK(run(cl, sv, &rc_c, &rc_s) == 0, "pair for the io wrappers");
        atls_conn_free(cl), atls_conn_free(sv);
    }
}

/* a ClientHello by hand: supported_groups [g], key shares for the groups of ks (0-terminated), SNI
 * with an extra list entry when bad_sni */
static size_t hand_hello(uint8_t *rec, unsigned g, const unsigned *ks, int bad_sni) {
    static const uint8_t base[] = {0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x07};
    uint8_t priv[32], pub[32], *p = rec + 9, *e, *k;
    size_t n;
    memset(rec, 0, 9);
    *p++ = 3, *p++ = 3;
    atls_random(p, 32), p += 32;
    *p++ = 0, *p++ = 0, *p++ = 2, *p++ = 0x13, *p++ = 0x01, *p++ = 1, *p++ = 0;
    e = p, p += 2;
    memcpy(p, base, sizeof base), p += sizeof base;
    *p++ = 0, *p++ = 10, *p++ = 0, *p++ = 4, *p++ = 0, *p++ = 2, *p++ = (uint8_t)(g >> 8), *p++ = (uint8_t)g;
    *p++ = 0, *p++ = 51, k = p, p += 4;
    for (; *ks; ks++) {
        atls_x25519_keygen(priv, pub);
        *p++ = (uint8_t)(*ks >> 8), *p++ = (uint8_t)*ks, *p++ = 0, *p++ = 32;
        memcpy(p, pub, 32), p += 32;
    }
    n = (size_t)(p - k - 4);
    k[0] = (uint8_t)((n + 2) >> 8), k[1] = (uint8_t)(n + 2), k[2] = (uint8_t)(n >> 8), k[3] = (uint8_t)n;
    if (bad_sni) { /* server_name: localhost, then a second entry */
        static const uint8_t sni[] = {0x00, 0x00, 0x00, 0x14, 0x00, 0x12, 0x00, 0x00, 0x09, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0x00, 0x00, 0x03, 'x', 'y', 'z'};
        memcpy(p, sni, sizeof sni), p += sizeof sni;
    }
    n = (size_t)(p - e - 2), e[0] = (uint8_t)(n >> 8), e[1] = (uint8_t)n;
    n = (size_t)(p - rec - 9); /* the handshake body */
    rec[0] = 22, rec[1] = 3, rec[2] = 1, rec[3] = (uint8_t)((n + 4) >> 8), rec[4] = (uint8_t)(n + 4);
    rec[5] = 1, rec[6] = 0, rec[7] = (uint8_t)(n >> 8), rec[8] = (uint8_t)n;
    return n + 9;
}

static void test_r1_tls(void) {
    atls_conn *cl, *sv;
    atls_config cc, sc;
    atls_info ic, is;
    uint8_t rec[600], buf[64];
    size_t n, got, taken;
    int rc_c, rc_s, i, rc;
    static const unsigned x[] = {0x1d, 0}, xx[] = {0x1d, 0x1d, 0};
    cfgs(&cc, &sc);
    CHECK(atls_conn_new_client(&cl, &cc, ".") == ATLS_ERR_ARG, "server name \".\" refused (no 0-byte SNI)");
    /* hand-made ClientHellos */
    {
        struct { unsigned g; const unsigned *ks; int bad_sni, want, alert; const char *what; } ch[] = {
            {0x1d, x, 0, ATLS_WANT_WRITE, -1, "a valid hand-made ClientHello"},
            {0x17, x, 0, ATLS_ERR_PROTOCOL, 47, "a key share for a group not in supported_groups"},
            {0x1d, xx, 0, ATLS_ERR_PROTOCOL, 47, "two key shares of one group"},
            {0x1d, x, 1, ATLS_ERR_DECODE, 50, "server_name_list with a trailing entry"}};
        for (i = 0; i < 4; i++) {
            n = hand_hello(rec, ch[i].g, ch[i].ks, ch[i].bad_sni);
            atls_conn_new_server(&sv, &sc);
            atls_feed_cipher(sv, rec, n, &taken);
            rc = atls_handshake_step(sv);
            atls_negotiated_info(sv, &is);
            CHECK(rc == ch[i].want && (ch[i].alert < 0 || is.alert_sent == ch[i].alert), "%s: %d alert %d (%s)", ch[i].what, rc, is.alert_sent,
                  atls_conn_error(sv));
            atls_conn_free(sv);
        }
    }
    /* records the server must refuse: a bad record version, change_cipher_spec floods, alerts */
    pair(&cl, &sv, &cc, &sc, "localhost");
    atls_handshake_step(cl);
    move(cl, sv);
    atls_handshake_step(sv);
    atls_feed_cipher(sv, "\x14\x03\x03\x00\x01\x01\x14\x03\x03\x00\x01\x01", 12, &taken);
    CHECK(atls_handshake_step(sv) == ATLS_WANT_WRITE, "two change_cipher_spec records tolerated");
    atls_feed_cipher(sv, "\x14\x03\x03\x00\x01\x01", 6, &taken);
    rc = atls_handshake_step(sv);
    atls_negotiated_info(sv, &is);
    CHECK(rc == ATLS_ERR_PROTOCOL && is.alert_sent == 10, "a third change_cipher_spec refused: unexpected_message");
    atls_conn_free(cl), atls_conn_free(sv);
    {
        static const uint8_t uc_fatal[] = {21, 3, 3, 0, 2, 2, 90}, lvl99[] = {21, 3, 3, 0, 2, 99, 90}, hs_warn[] = {21, 3, 3, 0, 2, 1, 40},
                             uc3[] = {21, 3, 3, 0, 2, 1, 90, 21, 3, 3, 0, 2, 1, 90, 21, 3, 3, 0, 2, 1, 90};
        struct { const uint8_t *rec; size_t len; int want, alert; const char *what; } al[] = {
            {uc_fatal, 7, ATLS_ERR_ALERT, -1, "a fatal user_canceled ends the connection"},
            {lvl99, 7, ATLS_ERR_PROTOCOL, 47, "alert level 99: illegal_parameter"},
            {uc3, 14, ATLS_WANT_READ, -1, "two warning user_canceled ignored"},
            {uc3, 21, ATLS_ERR_PROTOCOL, 10, "a third user_canceled refused"},
            {hs_warn, 7, ATLS_ERR_ALERT, -1, "a warning handshake_failure is fatal in TLS 1.3"}};
        for (i = 0; i < 5; i++) {
            atls_conn_new_server(&sv, &sc);
            atls_feed_cipher(sv, al[i].rec, al[i].len, &taken);
            rc = atls_handshake_step(sv);
            atls_negotiated_info(sv, &is);
            CHECK(rc == al[i].want && (al[i].alert < 0 || is.alert_sent == al[i].alert), "%s: %d alert %d", al[i].what, rc, is.alert_sent);
            atls_conn_free(sv);
        }
    }
    /* a CertificateRequest of 40 schemes, Ed25519 last: the Ed25519 client certificate still goes */
    cfgs(&cc, &sc);
    sc.verify = ATLS_VERIFY_CLIENT, cc.identity = P.edcliid;
    pair(&cl, &sv, &cc, &sc, "localhost");
    atls_test_set(sv, 32, 0);
    rc = run(cl, sv, &rc_c, &rc_s);
    atls_negotiated_info(sv, &is);
    CHECK(rc == 0 && is.client_auth && is.peer_verified && is.sig_scheme == 0x0807, "CertificateRequest of 40 schemes, Ed25519 40th: %d %d %s", rc_c, rc_s,
          atls_conn_error(sv));
    atls_conn_free(cl), atls_conn_free(sv);
    /* after the handshake: 32 empty records pass, the 33rd fails; 32 KeyUpdates pass, data resets the count, the 33rd fails */
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_test_set(cl, 64, 0);
    for (i = 0; i < 32; i++) atls_write_plain(cl, "", 0, &taken);
    move(cl, sv);
    CHECK(atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_WANT_READ, "32 empty records tolerated");
    atls_write_plain(cl, "", 0, &taken);
    move(cl, sv);
    rc = atls_read_plain(sv, buf, sizeof buf, &got);
    atls_negotiated_info(sv, &is);
    CHECK(rc == ATLS_ERR_PROTOCOL && is.alert_sent == 10, "a 33rd empty record in a row refused: unexpected_message");
    atls_conn_free(cl), atls_conn_free(sv);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    for (i = 0; i < 32; i++) atls_key_update(cl, 0);
    atls_write_plain(cl, "x", 1, &taken);
    for (i = 0; i < 32; i++) atls_key_update(cl, 0);
    move(cl, sv);
    rc = atls_read_plain(sv, buf, sizeof buf, &got);
    CHECK(rc == ATLS_OK && got == 1, "32 KeyUpdates, data, 32 KeyUpdates tolerated");
    while (atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_OK) {}
    atls_key_update(cl, 0);
    move(cl, sv);
    rc = atls_read_plain(sv, buf, sizeof buf, &got);
    atls_negotiated_info(sv, &is);
    CHECK(rc == ATLS_ERR_PROTOCOL && is.alert_sent == 10, "a 33rd KeyUpdate in a row refused: unexpected_message");
    atls_conn_free(cl), atls_conn_free(sv);
    (void)ic;
}

/* everything a side has to send, into buf */
static size_t take(atls_conn *c, uint8_t *buf, size_t cap) {
    size_t n = 0;
    atls_drain_cipher(c, buf, cap, &n);
    return n;
}

static int give(atls_conn *c, const uint8_t *buf, size_t n) {
    size_t t = 0;
    return atls_feed_cipher(c, buf, n, &t) == ATLS_OK && t == n;
}

/* the X25519MLKEM768 share in a ServerHello: after 00 33 04 64 11 ec 04 60 */
static uint8_t *hybrid_share(uint8_t *p, size_t n) {
    size_t i;
    for (i = 0; i + 8 + 1120 <= n; i++)
        if (!memcmp(p + i, "\x00\x33\x04\x64\x11\xec\x04\x60", 8)) return p + i + 8;
    return NULL;
}

static void test_r2_tls(void) {
    static uint8_t buf[1 << 16];
    atls_conn *cl, *sv;
    atls_config cc, sc;
    atls_info ic, is;
    uint8_t rd[256];
    size_t n, got, taken;
    int rc_c, rc_s, rc, k;
    cfgs(&cc, &sc);
    /* RFC 8446 5.1: legacy_record_version ignored for all purposes, in plaintext records both ways */
    for (k = 0; k < 2; k++) {
        static const uint8_t ver[2][2] = {{3, 0x99}, {0, 0}};
        pair(&cl, &sv, &cc, &sc, "localhost");
        atls_handshake_step(cl);
        n = take(cl, buf, sizeof buf);
        buf[1] = ver[k][0], buf[2] = ver[k][1]; /* the ClientHello record */
        CHECK(give(sv, buf, n), "feed the ClientHello");
        atls_handshake_step(sv);
        n = take(sv, buf, sizeof buf);
        buf[1] = ver[k][0], buf[2] = ver[k][1]; /* the ServerHello record */
        CHECK(give(cl, buf, n), "feed the server's flight");
        rc = run(cl, sv, &rc_c, &rc_s);
        CHECK(rc == 0, "plaintext records of version %02x%02x: ignored, handshake done (%d %d)", ver[k][0], ver[k][1], rc_c, rc_s);
        CHECK(atls_test_wiped(cl) == 1 && atls_test_wiped(sv) == 1, "handshake done: handshake secrets and key shares wiped, record keys kept");
        atls_conn_free(cl), atls_conn_free(sv);
    }
    /* an encrypted record with its header changed: bad_record_mac; then every secret is gone, the alert still goes out */
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_write_plain(cl, "hello", 5, &taken);
    n = take(cl, buf, sizeof buf);
    buf[2] ^= 1;
    give(sv, buf, n);
    rc = atls_read_plain(sv, rd, sizeof rd, &got);
    atls_negotiated_info(sv, &is);
    CHECK(rc == ATLS_ERR_VERIFY && is.alert_sent == 20, "encrypted record header changed: bad_record_mac (%d, alert %d)", rc, is.alert_sent);
    CHECK(atls_test_wiped(sv) == 3, "after the fatal error: handshake secrets and both record keys wiped");
    CHECK(atls_write_plain(sv, "x", 1, &taken) == ATLS_ERR_VERIFY && atls_read_plain(sv, rd, sizeof rd, &got) == ATLS_ERR_VERIFY &&
              atls_key_update(sv, 0) == ATLS_ERR_VERIFY,
          "after the fatal error: no more reading or writing");
    n = take(sv, buf, sizeof buf);
    give(cl, buf, n);
    rc = atls_read_plain(cl, rd, sizeof rd, &got);
    atls_negotiated_info(cl, &ic);
    CHECK(n > 5 && rc == ATLS_ERR_ALERT && ic.alert_received == 20, "the queued alert still reaches the peer, encrypted (%d, alert %d)", rc,
          ic.alert_received);
    atls_conn_free(cl), atls_conn_free(sv);
    /* RFC 8446 5.4: TLSInnerPlaintext at most 16,385 bytes, padding included */
    {
        struct { size_t content, pad; int ok; } ip[] = {{16384, 0, 1}, {16380, 4, 1}, {16384, 1, 0}, {100, 16285, 0}};
        for (k = 0; k < 4; k++) {
            size_t total = 0;
            pair(&cl, &sv, &cc, &sc, "localhost");
            run(cl, sv, &rc_c, &rc_s);
            if (ip[k].pad) atls_test_set(cl, 128, (uint32_t)ip[k].pad);
            memset(big, 'p', ip[k].content);
            atls_write_plain(cl, big, ip[k].content, &taken);
            move(cl, sv);
            while ((rc = atls_read_plain(sv, big2, sizeof big2, &got)) == ATLS_OK) total += got;
            atls_negotiated_info(sv, &is);
            if (ip[k].ok)
                CHECK(rc == ATLS_WANT_READ && total == ip[k].content, "inner plaintext %u + 1 + %u padding: accepted", (unsigned)ip[k].content,
                      (unsigned)ip[k].pad);
            else
                CHECK(rc == ATLS_ERR_LIMIT && is.alert_sent == 22, "inner plaintext %u + 1 + %u padding (16,386): record_overflow (%d, alert %d)",
                      (unsigned)ip[k].content, (unsigned)ip[k].pad, rc, is.alert_sent);
            atls_conn_free(cl), atls_conn_free(sv);
        }
    }
    /* RFC 10024 4.2: X25519MLKEM768 failures from the peer's share are illegal_parameter, our own internal_error;
       a changed ML-KEM ciphertext is implicitly rejected: no alert on the share, the keys simply differ */
    for (k = 0; k < 4; k++) {
        static const char *const what[] = {"a share one byte short", "an all-zero X25519 share", "our decapsulation key damaged",
                                           "the ML-KEM ciphertext changed"};
        static const int want[] = {47, 47, 80, 20};
        uint8_t *sh;
        pair(&cl, &sv, &cc, &sc, "localhost");
        if (k == 0) atls_test_set(sv, 256, 0);
        if (k == 2) atls_test_set(cl, 1024, 0);
        atls_handshake_step(cl);
        move(cl, sv);
        atls_handshake_step(sv);
        n = take(sv, buf, sizeof buf);
        sh = hybrid_share(buf, n);
        if (k == 1 && sh) memset(sh + 1088, 0, 32);
        if (k == 3 && sh) sh[100] ^= 1;
        give(cl, buf, n);
        run(cl, sv, &rc_c, &rc_s);
        atls_negotiated_info(cl, &ic);
        CHECK((k == 0 || sh) && ic.alert_sent == want[k] &&
                  rc_c == (k == 2 ? ATLS_ERR : k == 3 ? ATLS_ERR_VERIFY : k == 1 ? ATLS_ERR_PROTOCOL : ATLS_ERR_DECODE),
              "X25519MLKEM768, %s: client %d, alert %d (want %d)", what[k], rc_c, ic.alert_sent, want[k]);
        atls_conn_free(cl), atls_conn_free(sv);
    }
    /* max_handshake: a TLS handshake length has 24 bits */
    {
        static const size_t mh[] = {0x1000000u, (size_t)-1, 0xffffffu};
        for (k = 0; k < 3; k++) {
            int want = k < 2 ? ATLS_ERR_LIMIT : ATLS_OK, r1, r2;
            cc.max_handshake = sc.max_handshake = mh[k];
            cl = sv = NULL;
            r1 = atls_conn_new_client(&cl, &cc, "localhost"), r2 = atls_conn_new_server(&sv, &sc);
            CHECK(r1 == want && r2 == want, "max_handshake %lu: %d %d (want %d)", (unsigned long)mh[k], r1, r2, want);
            atls_conn_free(cl), atls_conn_free(sv);
        }
        cc.max_handshake = sc.max_handshake = 0;
    }
}

static void test_tls_negative(void) {
    atls_conn *cl, *sv;
    atls_config cc, sc;
    atls_info ic, is;
    int rc_c, rc_s;
    uint8_t buf[64];
    size_t got, taken;
    static const char *const a1[] = {"h2"}, *const a2[] = {"http/1.1"};
    static const uint16_t ONLY_1301[1] = {0x1301}, ONLY_1303[1] = {0x1303}, ONLY_X25519[1] = {0x001d}, ONLY_P256[1] = {0x0017};
#define NEG(setup, host, cond, ...)                                                                                                        \
    do {                                                                                                                                   \
        cfgs(&cc, &sc);                                                                                                                    \
        setup;                                                                                                                             \
        pair(&cl, &sv, &cc, &sc, host);                                                                                                    \
        if (cl && sv) {                                                                                                                    \
            PRE;                                                                                                                           \
            run(cl, sv, &rc_c, &rc_s);                                                                                                     \
            atls_negotiated_info(cl, &ic), atls_negotiated_info(sv, &is);                                                                  \
            CHECK(cond, __VA_ARGS__);                                                                                                      \
        }                                                                                                                                  \
        atls_conn_free(cl), atls_conn_free(sv);                                                                                            \
    } while (0)
#define PRE atls_test_set(sv, 1, 0)
    NEG((void)0, "localhost", rc_c == ATLS_ERR_VERIFY && ic.alert_sent == 51 && rc_s == ATLS_ERR_ALERT && is.alert_received == 51,
        "server Finished tampered: decrypt_error (client %d, server %d)", rc_c, rc_s);
#undef PRE
#define PRE atls_test_set(cl, 1, 0)
    NEG((void)0, "localhost", rc_s == ATLS_ERR_VERIFY && is.alert_sent == 51, "client Finished tampered: decrypt_error (server %d)", rc_s);
#undef PRE
#define PRE atls_test_set(sv, 2, 0)
    NEG((void)0, "localhost", rc_c == ATLS_ERR_VERIFY && ic.alert_sent == 51, "CertificateVerify tampered: decrypt_error (client %d)", rc_c);
#undef PRE
#define PRE atls_test_set(sv, 4, 0)
    NEG((void)0, "localhost", rc_c == ATLS_ERR_VERSION && ic.alert_sent == 70, "TLS 1.2 ServerHello refused: protocol_version (client %d)", rc_c);
#undef PRE
#define PRE atls_test_set(cl, 4, 0)
    NEG((void)0, "localhost", rc_s == ATLS_ERR_VERSION && is.alert_sent == 70 && rc_c == ATLS_ERR_ALERT,
        "ClientHello without TLS 1.3 refused: protocol_version (server %d)", rc_s);
#undef PRE
#define PRE (void)0
    NEG((cc.ciphers = ONLY_1301, cc.n_ciphers = 1, sc.ciphers = ONLY_1303, sc.n_ciphers = 1), "localhost", rc_s == ATLS_ERR_HANDSHAKE && is.alert_sent == 40, "no common cipher suite: handshake_failure (server %d)", rc_s);
    NEG((cc.groups = ONLY_X25519, cc.n_groups = 1, sc.groups = ONLY_P256, sc.n_groups = 1), "localhost",
        rc_s == ATLS_ERR_HANDSHAKE && is.alert_sent == 40, "no common group: handshake_failure (server %d)", rc_s);
    NEG((cc.alpn = a1, cc.n_alpn = 1, sc.alpn = a2, sc.n_alpn = 1), "localhost", rc_s == ATLS_ERR_HANDSHAKE && is.alert_sent == 120,
        "no common ALPN protocol: no_application_protocol (server %d)", rc_s);
    NEG(sc.identity = P.expid, "localhost", rc_c == ATLS_ERR_CERT_EXPIRED && ic.alert_sent == 45, "expired server certificate: certificate_expired (client %d)",
        rc_c);
    NEG((void)0, "other.example", rc_c == ATLS_ERR_CERT_NAME && ic.alert_sent == 42, "wrong host name: bad_certificate (client %d)", rc_c);
    NEG(cc.trust = NULL, "localhost", rc_c == ATLS_ERR_CERT_UNTRUSTED && ic.alert_sent == 48, "no trust store: unknown_ca (client %d)", rc_c);
    NEG(sc.verify = ATLS_VERIFY_CLIENT, "localhost", rc_s == ATLS_ERR_CERT_UNTRUSTED && is.alert_sent == 116,
        "client certificate required, none sent: certificate_required (server %d)", rc_s);
    NEG((sc.verify = ATLS_VERIFY_CLIENT, cc.identity = P.cliid), "localhost", rc_s == 0 && rc_c == 0 && is.client_auth && is.peer_verified,
        "client certificate verified by the server");
    NEG((sc.verify = ATLS_VERIFY_CLIENT, cc.identity = P.id), "localhost", rc_s == ATLS_ERR_CERT_USAGE,
        "a serverAuth certificate as a client certificate refused (server %d)", rc_s);
    NEG(cc.verify = ATLS_VERIFY_NONE, "other.example", rc_c == 0 && !ic.peer_verified, "ATLS_VERIFY_NONE skips the chain");
#undef PRE
    /* after the handshake: a tampered record, an oversized record, a stray change_cipher_spec, KeyUpdate 2 */
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_write_plain(cl, "hello", 5, &taken);
    {
        const uint8_t *p;
        size_t n;
        atls_cipher_out_buf(cl, &p, &n);
        ((uint8_t *)p)[n - 3] ^= 1;
    }
    move(cl, sv);
    CHECK(atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_ERR_VERIFY, "tampered record refused");
    atls_negotiated_info(sv, &is);
    CHECK(is.alert_sent == 20, "tampered record: bad_record_mac");
    atls_conn_free(cl), atls_conn_free(sv);
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_feed_cipher(sv, "\x17\x03\x03\x41\x01", 5, &taken);
    CHECK(atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_ERR_LIMIT, "record over 16640 bytes refused");
    atls_negotiated_info(sv, &is);
    CHECK(is.alert_sent == 22, "oversized record: record_overflow");
    atls_conn_free(cl), atls_conn_free(sv);
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_feed_cipher(sv, "\x14\x03\x03\x00\x01\x01", 6, &taken);
    CHECK(atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_ERR_PROTOCOL, "change_cipher_spec after the handshake refused");
    atls_conn_free(cl), atls_conn_free(sv);
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    run(cl, sv, &rc_c, &rc_s);
    atls_test_set(cl, 16, 0);
    atls_key_update(cl, 1);
    move(cl, sv);
    CHECK(atls_read_plain(sv, buf, sizeof buf, &got) == ATLS_ERR_DECODE, "KeyUpdate of value 2 refused");
    atls_conn_free(cl), atls_conn_free(sv);
    /* before the handshake: garbage, application data, a ClientHello to a client, early writes */
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    atls_feed_cipher(sv, "GET / HTTP/1.1\r\n\r\n", 18, &taken);
    CHECK(atls_handshake_step(sv) == ATLS_ERR_PROTOCOL && (atls_negotiated_info(sv, &is), is.alert_sent == 10),
          "HTTP sent to a TLS server refused at the record header: unknown content type, unexpected_message (RFC 8446 5)");
    CHECK(atls_write_plain(cl, "x", 1, &taken) == ATLS_ERR_STATE, "write before the handshake refused");
    atls_conn_free(sv);
    atls_conn_new_server(&sv, &sc);
    atls_feed_cipher(sv, "\x17\x03\x03\x00\x05hello", 10, &taken);
    CHECK(atls_handshake_step(sv) == ATLS_ERR_PROTOCOL, "application data before the handshake refused");
    atls_conn_free(sv);
    atls_conn_new_server(&sv, &sc);
    atls_handshake_step(cl);
    move(cl, sv);
    atls_handshake_step(sv);
    {
        atls_conn *cl2;
        atls_conn_new_client(&cl2, &cc, "localhost");
        atls_handshake_step(cl2);
        move(cl2, cl); /* a ClientHello to a client */
        CHECK(atls_handshake_step(cl) == ATLS_ERR_PROTOCOL, "ClientHello sent to a client refused");
        atls_conn_free(cl2);
    }
    atls_conn_free(cl), atls_conn_free(sv);
    CHECK(atls_conn_new_server(&sv, &cc) == ATLS_ERR_ARG, "server without an identity refused");
    test_r1_tls();
    test_r2_tls();
    {
        uint16_t bad = 0x1304;
        cc.ciphers = &bad, cc.n_ciphers = 1;
        CHECK(atls_conn_new_client(&cl, &cc, "localhost") == ATLS_ERR_UNSUPPORTED, "unknown cipher suite refused");
        cc.ciphers = NULL;
        CHECK(atls_conn_new_client(&cl, &cc, "bad host") == ATLS_ERR_ARG, "host with a space refused");
        CHECK(atls_conn_new_client(&cl, &cc, NULL) == ATLS_ERR_ARG, "no host name while verifying refused");
        cc.max_fragment = 63;
        CHECK(atls_conn_new_client(&cl, &cc, "localhost") == ATLS_ERR_ARG, "max_fragment under 64 refused");
        cc.max_fragment = 0, cc.verify = ATLS_VERIFY_NONE;
        CHECK(atls_conn_new_client(&cl, &cc, NULL) == ATLS_OK, "no host name without verification");
        atls_conn_free(cl);
    }
}

/* ------------------------------------------------------------------ allocation failures */

static void test_oom(void) {
    static char text[20000];
    size_t n, k_ok[4] = {0, 0, 0, 0};
    long k;
    int op;
    n = pem(text, "CERTIFICATE", P.leafc.der, P.leafc.len);
    n += pem(text + n, "CERTIFICATE", P.rootc.der, P.rootc.len);
    for (op = 0; op < 4; op++) {
        for (k = 0; k < 20000; k++) {
            int rc = 0;
            long a0 = n_alloc, f0 = n_free;
            inject(k);
            if (op == 0) {
                atls_cert **list;
                size_t cnt;
                rc = atls_x509_parse_pem(&list, &cnt, text, n);
                if (!rc) atls_x509_free_list(list, cnt);
            } else if (op == 1) {
                atls_trust *t = NULL;
                size_t added;
                rc = atls_trust_new(&t);
                if (!rc) rc = atls_trust_add_pem(t, text, n, &added);
                atls_trust_free(t);
            } else if (op == 2) {
                atls_identity *id;
                const uint8_t *d[1];
                size_t l[1];
                d[0] = P.leafc.der, l[0] = P.leafc.len;
                rc = atls_identity_new_raw(&id, d, l, 1, ATLS_KEY_P256, P.leaf.priv);
                if (!rc) atls_identity_free(id);
            } else {
                atls_loop_opts o;
                atls_loop_result r;
                memset(&o, 0, sizeof o);
                o.hrr = 1, o.key_update = 1, o.bytes = 3000, o.mutual = 1;
                rc = atls_loopback(&o, &r);
            }
            inject(-1);
            CHECK(n_alloc - a0 == n_free - f0, "allocation failure %ld in operation %d leaked %ld blocks", k, op, (n_alloc - a0) - (n_free - f0));
            if (rc == ATLS_OK) {
                k_ok[op] = (size_t)k;
                break;
            }
        }
    }
    printf("allocation failures: every allocation failed in turn: PEM parse %u points, trust store %u, identity %u, a whole TLS loopback "
           "(HelloRetryRequest, mutual authentication, key update) %u; no leak, no crash\n",
           (unsigned)k_ok[0], (unsigned)k_ok[1], (unsigned)k_ok[2], (unsigned)k_ok[3]);
}

/* ------------------------------------------------------------------ fuzzing */

static size_t mutate(uint8_t *p, size_t n, size_t cap) {
    int k = 1 + (int)(rnd() % 4);
    while (k--) {
        size_t at = n ? rnd() % n : 0, len;
        switch (rnd() % 7) {
        case 0: if (n) p[at] ^= (uint8_t)(1u << (rnd() & 7)); break;
        case 1: if (n) p[at] = (uint8_t)rnd(); break;
        case 2: if (n) p[at] = (uint8_t)(rnd() & 1 ? 0x80 : 0xff); break;
        case 3: n = at; break; /* truncate */
        case 4:
            len = 1 + rnd() % 8;
            if (at + len <= n) memmove(p + at, p + at + len, n - at - len), n -= len;
            break;
        case 5:
            len = 1 + rnd() % 8;
            if (n + len <= cap) {
                size_t j;
                memmove(p + at + len, p + at, n - at);
                for (j = 0; j < len; j++) p[at + j] = (uint8_t)rnd();
                n += len;
            }
            break;
        default:
            if (n > 4) p[at] = p[rnd() % n];
        }
    }
    return n;
}

static void test_fuzz(long iters) {
    static char text[20000];
    long i, okp = 0, okx = 0, okd = 0, okh = 0, okc = 0, okr = 0;
    size_t n, pl, chl = 0, fl = 0;
    static uint8_t ch[4000], flight[20000];
    atls_config cc, sc;
    atls_conn *cl, *sv;
    int rc_c, rc_s;
    long a0 = n_alloc, f0 = n_free;
    for (i = 0; i < iters; i++) { /* DER */
        atls_slice in, v;
        unsigned tag;
        memcpy(big, P.leafc.der, P.leafc.len);
        n = mutate(big, P.leafc.len, sizeof big);
        in.p = big, in.n = n;
        if (atls_der_check(big, n, 24) == ATLS_OK) okd++;
        while (in.n && atls_der_next(&in, &tag, &v) == ATLS_OK) {}
    }
    for (i = 0; i < iters; i++) { /* X.509 */
        atls_cert *c;
        const cert *src = i & 1 ? &P.leafc : &P.edc;
        memcpy(big, src->der, src->len);
        n = mutate(big, src->len, sizeof big);
        if (atls_x509_parse(&c, big, n) == ATLS_OK) {
            atls_x509_info info;
            char name[256];
            int type;
            okx++;
            atls_x509_get_info(c, &info);
            atls_x509_name(c, 0, name, sizeof name), atls_x509_name(c, 1, name, sizeof name);
            atls_x509_san(c, 0, &type, name, sizeof name);
            atls_x509_verify_chain(P.trust, &c, 1, "localhost", NOW, ATLS_PURPOSE_SERVER, NULL);
            atls_x509_free(c);
        }
    }
    pl = pem(text, "CERTIFICATE", P.leafc.der, P.leafc.len);
    pl += pem(text + pl, "CERTIFICATE", P.rootc.der, P.rootc.len);
    for (i = 0; i < iters; i++) { /* PEM */
        atls_cert **list;
        size_t cnt, added;
        atls_trust *t;
        memcpy(big2, text, pl);
        n = mutate(big2, pl, sizeof big2);
        if (atls_x509_parse_pem(&list, &cnt, (const char *)big2, n) == ATLS_OK) okp++, atls_x509_free_list(list, cnt);
        atls_trust_new(&t);
        atls_trust_add_pem(t, (const char *)big2, n, &added);
        atls_trust_free(t);
    }
    /* TLS records: a real ClientHello and a real server flight, mutated on the wire */
    cfgs(&cc, &sc);
    pair(&cl, &sv, &cc, &sc, "localhost");
    atls_handshake_step(cl);
    atls_drain_cipher(cl, ch, sizeof ch, &chl);
    atls_feed_cipher(sv, ch, chl, &n);
    atls_handshake_step(sv);
    atls_drain_cipher(sv, flight, sizeof flight, &fl);
    atls_conn_free(cl), atls_conn_free(sv);
    for (i = 0; i < iters; i++) {
        size_t t;
        memcpy(big3, i & 1 ? ch : flight, i & 1 ? chl : fl);
        n = mutate(big3, i & 1 ? chl : fl, sizeof big3);
        if (i & 1) {
            atls_conn_new_server(&sv, &sc);
            atls_feed_cipher(sv, big3, n, &t);
            if (atls_handshake_step(sv) >= 0) okc++;
            atls_conn_free(sv);
        } else {
            atls_conn_new_client(&cl, &cc, "localhost");
            atls_handshake_step(cl);
            atls_feed_cipher(cl, big3, n, &t);
            if (atls_handshake_step(cl) >= 0) okr++;
            atls_conn_free(cl);
        }
    }
    /* TLS handshake messages: every message of the server mutated before it is encrypted */
    for (i = 0; i < iters; i++) {
        static const uint16_t x[1] = {ATLS_GROUP_X25519};
        cfgs(&cc, &sc);
        cc.groups = x, cc.n_groups = 1, cc.verify = (i & 3) ? ATLS_VERIFY_NONE : ATLS_VERIFY_PEER;
        pair(&cl, &sv, &cc, &sc, "localhost");
        atls_test_set(i & 1 ? sv : cl, 8, (uint32_t)i * 2654435761u + 1);
        if (run(cl, sv, &rc_c, &rc_s) == 0) okh++;
        atls_conn_free(cl), atls_conn_free(sv);
    }
    CHECK(n_alloc - a0 == n_free - f0, "fuzz leaked %ld blocks", (n_alloc - a0) - (n_free - f0));
    printf("fuzz: %ld mutations each: DER %ld well-formed, X.509 %ld parsed, PEM %ld parsed, TLS records %ld/%ld accepted (ClientHello / "
           "server flight), TLS handshake messages %ld handshakes still completed; 0 crashes, 0 leaks\n",
           iters, okd, okx, okp, okc, okr, okh);
}

/* ------------------------------------------------------------------ certificates for test/cli_test.py */

static void put_file(const char *dir, const char *name, const void *data, size_t n) {
    char path[600];
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "wb");
    if (f) fwrite(data, 1, n, f), fclose(f);
}

static int write_pki(const char *dir) { /* public certificates only: no key leaves this program */
    static const char *const dns[] = {"localhost", "*.cli.test"};
    static const uint8_t ip[4] = {127, 0, 0, 1};
    static char text[20000];
    key r, i, l, o;
    cert rc, ic, lc, ec, oc;
    atls_certgen g;
    size_t n;
    mkkey(&r, ATLS_KEY_ED25519), mkkey(&i, ATLS_KEY_P256), mkkey(&l, ATLS_KEY_P256), mkkey(&o, ATLS_KEY_ED25519);
    g = G("CLI Test Root", &r, NULL, &r, 1), mk(&rc, &g);
    g = G("CLI Test Intermediate", &i, &rc, &r, 1), g.path_len = 0, mk(&ic, &g);
    g = G("localhost", &l, &ic, &i, 0), g.dns = dns, g.n_dns = 2, g.ip = ip, g.ip_len = 4, mk(&lc, &g);
    g.not_after = 1750000000, mk(&ec, &g);
    g = G("Other Root", &o, NULL, &o, 1), mk(&oc, &g);
    n = pem(text, "CERTIFICATE", rc.der, rc.len), put_file(dir, "root.pem", text, n);
    n = pem(text, "CERTIFICATE", lc.der, lc.len), n += pem(text + n, "CERTIFICATE", ic.der, ic.len), put_file(dir, "chain.pem", text, n);
    n = pem(text, "CERTIFICATE", ec.der, ec.len), n += pem(text + n, "CERTIFICATE", ic.der, ic.len), put_file(dir, "expired.pem", text, n);
    n = pem(text, "CERTIFICATE", oc.der, oc.len), put_file(dir, "other.pem", text, n);
    put_file(dir, "leaf.der", lc.der, lc.len);
    {
        static uint8_t der[600];
        size_t dl = unhex(R8448_CERT_DER, der);
        n = pem(text, "CERTIFICATE", der, dl), put_file(dir, "rsa1024.pem", text, n);
    }
    unmk(&rc), unmk(&ic), unmk(&lc), unmk(&ec), unmk(&oc);
    return fails ? 1 : 0;
}

/* ------------------------------------------------------------------ main */

int main(int argc, char **argv) {
    const char *dir = "test/vectors";
    long fuzz = 5000;
    int i, quick = 0;
    static char rep[8192];
    setvbuf(stdout, NULL, _IONBF, 0);
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--vectors") && i + 1 < argc) dir = argv[++i];
        else if (!strcmp(argv[i], "--fuzz") && i + 1 < argc) fuzz = atol(argv[++i]);
        else if (!strcmp(argv[i], "--quick")) quick = 1;
        else if (!strcmp(argv[i], "--write-pki") && i + 1 < argc) return write_pki(argv[++i]);
    }
    atls_set_allocator(t_alloc, t_free, NULL);
    {
        uint8_t r1[64], r2[64], z[64];
        memset(z, 0, sizeof z);
        CHECK(atls_random(r1, 64) == ATLS_OK && atls_random(r2, 64) == ATLS_OK && memcmp(r1, r2, 64) && memcmp(r1, z, 64), "OS entropy");
    }
    { /* the DRBG of atls_rng_seed (WebAssembly's entropy): pinned, forward, reseedable, resettable */
        uint8_t seed[32], a[48], b[48], c2[16], d[16];
        int i;
        for (i = 0; i < 32; i++) seed[i] = (uint8_t)i;
        atls_rng_seed(NULL, 0);
        CHECK(atls_drbg_bytes(a, 16) == ATLS_ERR_RNG, "DRBG before any seed: ATLS_ERR_RNG");
        CHECK(atls_rng_seed(seed, 31) == ATLS_ERR_ARG && atls_rng_seed(NULL, 8) == ATLS_ERR_ARG && atls_rng_seed(seed, 0) == ATLS_ERR_ARG,
              "DRBG first seed under 32 bytes refused");
        CHECK(atls_rng_seed(seed, 32) == ATLS_OK && atls_drbg_bytes(a, 48) == ATLS_OK && atls_drbg_bytes(c2, 16) == ATLS_OK, "DRBG seeded");
        CHECK(eqhex(a, 48, DRBG_OUT1) && eqhex(c2, 16, DRBG_OUT2), "DRBG known answers (SHAKE256 fast key erasure)");
        atls_rng_seed(NULL, 0);
        atls_rng_seed(seed, 32);
        atls_drbg_bytes(b, 48);
        CHECK(!memcmp(a, b, 48), "DRBG: the same seed, the same bytes");
        CHECK(atls_rng_seed("more", 4) == ATLS_OK && atls_drbg_bytes(d, 16) == ATLS_OK && memcmp(d, c2, 16), "DRBG: mixed entropy changes the stream");
        CHECK(atls_drbg_bytes(b, 48) == ATLS_OK && memcmp(a, b, 48), "DRBG: the state moves on");
        CHECK(atls_rng_seed(NULL, 0) == ATLS_OK && atls_drbg_bytes(a, 16) == ATLS_ERR_RNG, "DRBG reset: ATLS_ERR_RNG again");
        CHECK(atls_random(a, 16) == ATLS_OK, "atls_random still takes the OS source");
    }
    { /* a source that writes part of its output, then fails: nothing of it stays in a key */
        static uint8_t ek[ATLS_MLKEM768_EK], dk[ATLS_MLKEM768_DK], ct[ATLS_MLKEM768_CT];
        uint8_t sk[32], pk[65], ss[32];
        CHECK(atls_mlkem768_keygen(ek, dk) == ATLS_OK, "ML-KEM key pair");
        atls_set_rng(half_rng, NULL);
        memset(sk, 0x11, sizeof sk);
        CHECK(atls_p256_keygen(sk, pk) == ATLS_ERR_RNG && zeros(sk, sizeof sk), "P-256 keygen with a failing source: ATLS_ERR_RNG, priv all zero");
        CHECK(atls_mlkem768_keygen(ek, dk) == ATLS_ERR_RNG && atls_mlkem768_encaps(ct, ss, ek) == ATLS_ERR_RNG,
              "ML-KEM keygen and encaps with a failing source: ATLS_ERR_RNG");
        atls_set_rng(NULL, NULL);
    }
    { /* SHA-512's 128-bit length (FIPS 180-4 5.1.2) across 2^61 and 2^64 bytes, against blocks made by hand */
        int k, i;
        for (k = 0; k < 2; k++) {
            atls_sha512_ctx a, r;
            uint8_t blk[128], fin[128], da[64], dr[64];
            memset(&a, 0, sizeof a);
            atls_sha512_init(&a);
            a.len = k ? UINT64_MAX - 15 : ((uint64_t)1 << 61) - 16; /* 112 zero bytes in the buffer */
            atls_sha512_update(&a, "0123456789abcdef", 16);
            CHECK(a.len_hi == (uint64_t)k && a.len == (k ? 0 : (uint64_t)1 << 61), "SHA-512 length carry %d", k);
            atls_sha512_final(&a, da);
            memset(blk, 0, 112), memcpy(blk + 112, "0123456789abcdef", 16);
            memset(fin, 0, sizeof fin), fin[0] = 0x80, fin[119] = (uint8_t)(k ? 8 : 1); /* bits: 2^64 or 2^67, big-endian over 128 bits */
            atls_sha512_init(&r);
            atls_sha512_update(&r, blk, 128);
            atls_sha512_update(&r, fin, 128);
            for (i = 0; i < 64; i++) dr[i] = (uint8_t)(r.h[i / 8] >> (56 - 8 * (i % 8)));
            CHECK(!memcmp(da, dr, 64), "SHA-512 final block with the 128-bit length across 2^%d bytes", k ? 64 : 61);
        }
    }
    atls_set_rng(test_rng, NULL); /* from here on every run is the same, with every compiler */
    test_hashes();
    test_mac_kdf();
    test_aead();
    test_x25519();
    test_ed25519();
    test_ecdsa();
    test_rsa();
    test_mlkem(dir);
    test_der_pem();
    test_x509();
    test_rfc8448();
    pki_up();
    test_loopback(quick);
    test_tls_negative();
    test_oom();
    test_fuzz(fuzz);
    pki_down();
    atls_set_rng(NULL, NULL);
    CHECK(atls_selftest(rep, sizeof rep) == ATLS_OK, "atls_selftest:\n%s", rep);
    atls_set_allocator(NULL, NULL, NULL);
    CHECK(n_alloc == n_free && live == 0, "leaks: %ld allocations, %ld frees, %lu bytes live", n_alloc, n_free, (unsigned long)live);
    printf("test_tls: %d checks, %d failures; %ld allocations, all freed\n", checks, fails, n_alloc);
    return fails ? 1 : 0;
}
