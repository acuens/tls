/*
 * atls_sha3.c - Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202). Lanes are
 * read and written little-endian byte by byte: the same on every CPU.
 */
#include "atls_internal.h"

static const uint64_t RC[24] = {0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
                                0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
                                0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
                                0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
                                0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
                                0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull};
static const uint8_t ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const uint8_t PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

#define ROL64(x, n) ((x) << (n) | (x) >> (64 - (n)))

void atls_keccak_f1600(uint64_t st[25]) {
    uint64_t bc[5], t;
    int r, i, j;
    for (r = 0; r < 24; r++) {
        for (i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROL64(bc[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (i = 0; i < 24; i++) {
            j = PILN[i];
            bc[0] = st[j];
            st[j] = ROL64(t, ROTC[i]);
            t = bc[0];
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) bc[i] = st[j + i];
            for (i = 0; i < 5; i++) st[j + i] ^= ~bc[(i + 1) % 5] & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}

int atls_sha3_init(atls_sha3_ctx *c, int alg) {
    atls_zero(c, sizeof *c);
    switch (alg) {
    case ATLS_SHA3_256: c->rate = 136, c->outlen = 32, c->pad = 0x06; break;
    case ATLS_SHA3_512: c->rate = 72, c->outlen = 64, c->pad = 0x06; break;
    case ATLS_SHAKE128: c->rate = 168, c->pad = 0x1f; break;
    case ATLS_SHAKE256: c->rate = 136, c->pad = 0x1f; break;
    default: return ATLS_ERR_UNSUPPORTED;
    }
    return ATLS_OK;
}

static void xor_byte(atls_sha3_ctx *c, unsigned pos, uint8_t b) { c->st[pos >> 3] ^= (uint64_t)b << (8 * (pos & 7)); }

void atls_sha3_update(atls_sha3_ctx *c, const void *data, size_t n) {
    const uint8_t *p = (const uint8_t *)data;
    while (n--) {
        xor_byte(c, c->pos++, *p++);
        if (c->pos == c->rate) {
            atls_keccak_f1600(c->st);
            c->pos = 0;
        }
    }
}

void atls_shake_squeeze(atls_sha3_ctx *c, uint8_t *out, size_t n) {
    if (!c->squeezing) {
        xor_byte(c, c->pos, c->pad);
        xor_byte(c, c->rate - 1, 0x80);
        atls_keccak_f1600(c->st);
        c->pos = 0;
        c->squeezing = 1;
    }
    while (n--) {
        if (c->pos == c->rate) {
            atls_keccak_f1600(c->st);
            c->pos = 0;
        }
        *out++ = (uint8_t)(c->st[c->pos >> 3] >> (8 * (c->pos & 7)));
        c->pos++;
    }
}

void atls_sha3_final(atls_sha3_ctx *c, uint8_t *out) {
    atls_shake_squeeze(c, out, c->outlen);
    atls_wipe(c, sizeof *c);
}

void atls_shake_absorb2(atls_sha3_ctx *c, int alg, const uint8_t *a, size_t an, const uint8_t *b, size_t bn) {
    atls_sha3_init(c, alg);
    atls_sha3_update(c, a, an);
    atls_sha3_update(c, b, bn);
}

void atls_sha3_256(const void *data, size_t n, uint8_t out[32]) {
    atls_sha3_ctx c;
    atls_sha3_init(&c, ATLS_SHA3_256);
    atls_sha3_update(&c, data, n);
    atls_sha3_final(&c, out);
}

void atls_sha3_512(const void *data, size_t n, uint8_t out[64]) {
    atls_sha3_ctx c;
    atls_sha3_init(&c, ATLS_SHA3_512);
    atls_sha3_update(&c, data, n);
    atls_sha3_final(&c, out);
}

static void shake(int alg, const void *data, size_t n, uint8_t *out, size_t outlen) {
    atls_sha3_ctx c;
    atls_sha3_init(&c, alg);
    atls_sha3_update(&c, data, n);
    atls_shake_squeeze(&c, out, outlen);
    atls_wipe(&c, sizeof c);
}

void atls_shake128(const void *data, size_t n, uint8_t *out, size_t outlen) { shake(ATLS_SHAKE128, data, n, out, outlen); }
void atls_shake256(const void *data, size_t n, uint8_t *out, size_t outlen) { shake(ATLS_SHAKE256, data, n, out, outlen); }
