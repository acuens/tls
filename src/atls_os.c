/*
 * atls_os.c - the only platform code: entropy, clocks, the system's root certificates and, in
 * WebAssembly, the memory allocator.
 *
 *   Windows   BCryptGenRandom (BCRYPT.dll); roots from the "ROOT" store through crypt32.dll,
 *             loaded from System32 only when atls_trust_load_system is called
 *   Linux     getrandom (glibc 2.25+), /dev/urandom as the fallback; roots from the usual bundles
 *   macOS     getentropy; roots from /etc/ssl/cert.pem
 *   wasm32    no OS header at all: entropy from the host (atls_set_rng), no clock, no roots;
 *             a first-fit allocator over memory.grow
 */
#if !defined(_WIN32) && !defined(__wasm__)
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "atls_internal.h"

void *atls_os_malloc(size_t n);
void atls_os_free(void *p);

#if defined(__wasm__)

/* ------------------------------------------------------------------ WebAssembly */

extern unsigned char __heap_base;

typedef struct atls_blk {
    size_t size; /* bytes after the header */
    struct atls_blk *next;
} atls_blk;

#define BLK_HDR 16u
static uint8_t *heap_top, *heap_end;
static atls_blk *free_list;

void *atls_os_malloc(size_t n) {
    atls_blk **pp, *b;
    size_t need;
    if (!n || n > 0x7FFF0000u) return 0;
    n = (n + 15u) & ~(size_t)15u;
    for (pp = &free_list; *pp; pp = &(*pp)->next) {
        b = *pp;
        if (b->size < n) continue;
        if (b->size >= n + BLK_HDR + 32u) { /* split: the tail stays free */
            atls_blk *t = (atls_blk *)((uint8_t *)b + BLK_HDR + n);
            t->size = b->size - n - BLK_HDR;
            t->next = b->next;
            b->size = n;
            *pp = t;
        } else {
            *pp = b->next;
        }
        return (uint8_t *)b + BLK_HDR;
    }
    if (!heap_top) {
        heap_top = (uint8_t *)(((size_t)&__heap_base + 15u) & ~(size_t)15u);
        heap_end = (uint8_t *)((size_t)__builtin_wasm_memory_size(0) * 65536u);
    }
    need = n + BLK_HDR;
    if ((size_t)(heap_end - heap_top) < need) {
        size_t pages = (need - (size_t)(heap_end - heap_top) + 65535u) / 65536u;
        if (__builtin_wasm_memory_grow(0, pages) == (size_t)-1) return 0;
        heap_end += pages * 65536u;
    }
    b = (atls_blk *)heap_top;
    b->size = n;
    heap_top += need;
    return (uint8_t *)b + BLK_HDR;
}

void atls_os_free(void *p) { /* address-ordered free list, neighbours merged */
    atls_blk *b, **pp, *prev = 0;
    if (!p) return;
    b = (atls_blk *)((uint8_t *)p - BLK_HDR);
    for (pp = &free_list; *pp && *pp < b; pp = &(*pp)->next) prev = *pp;
    b->next = *pp;
    *pp = b;
    if (b->next && (uint8_t *)b + BLK_HDR + b->size == (uint8_t *)b->next) {
        b->size += BLK_HDR + b->next->size;
        b->next = b->next->next;
    }
    if (prev && (uint8_t *)prev + BLK_HDR + prev->size == (uint8_t *)b) {
        prev->size += BLK_HDR + b->size;
        prev->next = b->next;
    }
}

int atls_os_random(void *dst, size_t n) {
    (void)dst, (void)n;
    return ATLS_ERR_RNG; /* the host supplies entropy: atls_set_rng */
}

int64_t atls_os_time(void) { return -1; }
uint64_t atls_os_ticks_ns(void) { return 0; }

int atls_os_system_roots(atls_trust *t, size_t *added) {
    (void)t;
    if (added) *added = 0;
    return ATLS_ERR_UNSUPPORTED;
}

#else

#include <stdlib.h>

void *atls_os_malloc(size_t n) { return malloc(n); }
void atls_os_free(void *p) { free(p); }

#if defined(_WIN32)

/* ------------------------------------------------------------------ Windows */

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

int atls_os_random(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    while (n) {
        ULONG k = n > 0x40000000u ? 0x40000000u : (ULONG)n;
        if (BCryptGenRandom(NULL, p, k, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) return ATLS_ERR_RNG;
        p += k, n -= k;
    }
    return ATLS_OK;
}

int64_t atls_os_time(void) {
    FILETIME ft;
    uint64_t t;
    GetSystemTimeAsFileTime(&ft);
    t = (uint64_t)ft.dwHighDateTime << 32 | ft.dwLowDateTime;
    return (int64_t)((t - 116444736000000000ull) / 10000000u);
}

uint64_t atls_os_ticks_ns(void) {
    LARGE_INTEGER c, f;
    uint64_t q, r;
    if (!QueryPerformanceCounter(&c) || !QueryPerformanceFrequency(&f) || f.QuadPart <= 0) return 0;
    q = (uint64_t)c.QuadPart / (uint64_t)f.QuadPart;
    r = (uint64_t)c.QuadPart % (uint64_t)f.QuadPart;
    return q * 1000000000u + r * 1000000000u / (uint64_t)f.QuadPart;
}

typedef HCERTSTORE(WINAPI *atls_open_fn)(HCRYPTPROV_LEGACY, LPCWSTR);
typedef PCCERT_CONTEXT(WINAPI *atls_enum_fn)(HCERTSTORE, PCCERT_CONTEXT);
typedef BOOL(WINAPI *atls_close_fn)(HCERTSTORE, DWORD);

int atls_os_system_roots(atls_trust *t, size_t *added) {
    HMODULE m = LoadLibraryExW(L"crypt32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    atls_open_fn open_store;
    atls_enum_fn enum_certs;
    atls_close_fn close_store;
    HCERTSTORE st;
    PCCERT_CONTEXT ctx = NULL;
    size_t n = 0;
    int rc = ATLS_OK;
    if (added) *added = 0;
    if (!m) return ATLS_ERR_UNSUPPORTED;
    open_store = (atls_open_fn)(void (*)(void))GetProcAddress(m, "CertOpenSystemStoreW");
    enum_certs = (atls_enum_fn)(void (*)(void))GetProcAddress(m, "CertEnumCertificatesInStore");
    close_store = (atls_close_fn)(void (*)(void))GetProcAddress(m, "CertCloseStore");
    if (!open_store || !enum_certs || !close_store || !(st = open_store(0, L"ROOT"))) {
        FreeLibrary(m);
        return ATLS_ERR_UNSUPPORTED;
    }
    while ((ctx = enum_certs(st, ctx)) != NULL) {
        int r = atls_trust_add_der(t, ctx->pbCertEncoded, ctx->cbCertEncoded);
        if (r == ATLS_OK) n++;
        if (r == ATLS_ERR_NOMEM) {
            rc = r;
            break;
        }
    }
    if (ctx) {
        typedef BOOL(WINAPI * atls_freectx_fn)(PCCERT_CONTEXT);
        atls_freectx_fn fr = (atls_freectx_fn)(void (*)(void))GetProcAddress(m, "CertFreeCertificateContext");
        if (fr) fr(ctx);
    }
    close_store(st, 0);
    FreeLibrary(m);
    if (added) *added = n;
    return rc ? rc : n ? ATLS_OK : ATLS_ERR_UNSUPPORTED;
}

#else

/* ------------------------------------------------------------------ Linux, macOS, BSD */

#include <errno.h>
#include <stdio.h>
#include <time.h>
#if defined(__APPLE__) || defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__)
#include <sys/random.h>
#endif

#if !defined(__APPLE__) && !defined(__OpenBSD__) /* getentropy there: no /dev/urandom fallback to keep */
static int urandom(uint8_t *p, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    size_t k;
    if (!f) return ATLS_ERR_RNG;
    k = fread(p, 1, n, f);
    fclose(f);
    return k == n ? ATLS_OK : ATLS_ERR_RNG;
}
#endif

int atls_os_random(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
#if defined(__APPLE__) || defined(__OpenBSD__)
    while (n) {
        size_t k = n > 256 ? 256 : n;
        if (getentropy(p, k) != 0) return ATLS_ERR_RNG;
        p += k, n -= k;
    }
    return ATLS_OK;
#elif defined(__linux__) || defined(__FreeBSD__)
    while (n) {
        ssize_t k = getrandom(p, n > 0x2000000u ? 0x2000000u : n, 0);
        if (k < 0) {
            if (errno == EINTR) continue;
            if (errno == ENOSYS) return urandom(p, n);
            return ATLS_ERR_RNG;
        }
        p += k, n -= (size_t)k;
    }
    return ATLS_OK;
#else
    return urandom(p, n);
#endif
}

int64_t atls_os_time(void) {
    time_t t = time(NULL);
    return t == (time_t)-1 ? -1 : (int64_t)t;
}

uint64_t atls_os_ticks_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

int atls_os_system_roots(atls_trust *t, size_t *added) {
    static const char *const paths[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                                        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem",
                                        "/usr/local/share/certs/ca-root-nss.crt"};
    size_t i;
    if (added) *added = 0;
    for (i = 0; i < sizeof paths / sizeof *paths; i++) {
        FILE *f = fopen(paths[i], "rb");
        char *buf;
        size_t n = 0, cap = 1 << 20;
        int rc;
        if (!f) continue;
        buf = (char *)atls_alloc(cap);
        while (buf) {
            size_t k = fread(buf + n, 1, cap - n, f);
            n += k;
            if (k == 0 || n < cap) break;
            if (cap >= (16u << 20)) { /* 16 MiB: not a root bundle */
                atls_free(buf);
                buf = 0;
                break;
            } else {
                char *nb = (char *)atls_alloc(cap * 2);
                if (nb) atls_cpy(nb, buf, n);
                atls_free(buf);
                buf = nb, cap *= 2;
            }
        }
        fclose(f);
        if (!buf) return ATLS_ERR_NOMEM;
        rc = atls_trust_add_pem(t, buf, n, added);
        atls_free(buf);
        if (rc == ATLS_OK && (!added || *added)) return ATLS_OK;
        if (rc == ATLS_ERR_NOMEM) return rc;
    }
    return ATLS_ERR_UNSUPPORTED;
}

#endif
#endif
