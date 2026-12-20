/*
 * atls_self.c - the self-test (known answers from FIPS, NIST and RFC documents for every
 * primitive, then a TLS 1.3 handshake in memory over a three-certificate chain), the in-memory
 * client-server run behind the CLI's loopback, and the benchmark.
 */
#include "atls_internal.h"

/* RFC 8448 section 3: the server's self-signed RSA-1024 certificate (sha256WithRSAEncryption) */
static const char R8448_CERT[] =
"\x30\x82\x01\xac\x30\x82\x01\x15\xa0\x03\x02\x01\x02\x02\x01\x02\x30\x0d\x06\x09\x2a\x86\x48\x86"
    "\xf7\x0d\x01\x01\x0b\x05\x00\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x13\x03\x72\x73\x61\x30"
    "\x1e\x17\x0d\x31\x36\x30\x37\x33\x30\x30\x31\x32\x33\x35\x39\x5a\x17\x0d\x32\x36\x30\x37\x33\x30"
    "\x30\x31\x32\x33\x35\x39\x5a\x30\x0e\x31\x0c\x30\x0a\x06\x03\x55\x04\x03\x13\x03\x72\x73\x61\x30"
    "\x81\x9f\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x81\x8d\x00\x30\x81\x89"
    "\x02\x81\x81\x00\xb4\xbb\x49\x8f\x82\x79\x30\x3d\x98\x08\x36\x39\x9b\x36\xc6\x98\x8c\x0c\x68\xde"
    "\x55\xe1\xbd\xb8\x26\xd3\x90\x1a\x24\x61\xea\xfd\x2d\xe4\x9a\x91\xd0\x15\xab\xbc\x9a\x95\x13\x7a"
    "\xce\x6c\x1a\xf1\x9e\xaa\x6a\xf9\x8c\x7c\xed\x43\x12\x09\x98\xe1\x87\xa8\x0e\xe0\xcc\xb0\x52\x4b"
    "\x1b\x01\x8c\x3e\x0b\x63\x26\x4d\x44\x9a\x6d\x38\xe2\x2a\x5f\xda\x43\x08\x46\x74\x80\x30\x53\x0e"
    "\xf0\x46\x1c\x8c\xa9\xd9\xef\xbf\xae\x8e\xa6\xd1\xd0\x3e\x2b\xd1\x93\xef\xf0\xab\x9a\x80\x02\xc4"
    "\x74\x28\xa6\xd3\x5a\x8d\x88\xd7\x9f\x7f\x1e\x3f\x02\x03\x01\x00\x01\xa3\x1a\x30\x18\x30\x09\x06"
    "\x03\x55\x1d\x13\x04\x02\x30\x00\x30\x0b\x06\x03\x55\x1d\x0f\x04\x04\x03\x02\x05\xa0\x30\x0d\x06"
    "\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00\x03\x81\x81\x00\x85\xaa\xd2\xa0\xe5\xb9\x27\x6b"
    "\x90\x8c\x65\xf7\x3a\x72\x67\x17\x06\x18\xa5\x4c\x5f\x8a\x7b\x33\x7d\x2d\xf7\xa5\x94\x36\x54\x17"
    "\xf2\xea\xe8\xf8\xa5\x8c\x8f\x81\x72\xf9\x31\x9c\xf3\x6b\x7f\xd6\xc5\x5b\x80\xf2\x1a\x03\x01\x51"
    "\x56\x72\x60\x96\xfd\x33\x5e\x5e\x67\xf2\xdb\xf1\x02\x70\x2e\x60\x8c\xca\xe6\xbe\xc1\xfc\x63\xa4"
    "\x2a\x99\xbe\x5c\x3e\xb7\x10\x7c\x3c\x54\xe9\xb9\xeb\x2b\xd5\x20\x3b\x1c\x3b\x84\xe0\xa8\xb2\xf7"
    "\x59\x40\x9b\xa3\xea\xc9\xd9\x1d\x40\x2d\xcc\x0c\xc8\xf8\x96\x12\x29\xac\x91\x87\xb4\x2b\x4d\xe1";

typedef struct rep {
    char *b;
    size_t cap, at;
    int fails, checks;
} rep;

static void line(rep *r, int ok, const char *what) {
    r->checks++;
    if (!ok) r->fails++;
    r->at = atls_put_str(r->b, r->cap, r->at, ok ? "PASS " : "FAIL ");
    r->at = atls_put_str(r->b, r->cap, r->at, what);
    r->at = atls_put_str(r->b, r->cap, r->at, "\n");
}

static int hexeq(const uint8_t *p, const char *hex) {
    uint8_t want[64];
    size_t n = atls_strlen(hex) / 2;
    return n <= sizeof want && !atls_hex_decode(hex, want, n) && !atls_cmp(p, want, n);
}

static void unhex(const char *hex, uint8_t *out) { atls_hex_decode(hex, out, atls_strlen(hex) / 2); }

static void kat_hashes(rep *r) {
    uint8_t o[64], k[32], salt[13], info[10];
    int ok, i;
    atls_sha256("abc", 3, o);
    ok = hexeq(o, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    atls_sha384("abc", 3, o);
    ok &= hexeq(o, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    atls_sha512("abc", 3, o);
    ok &= hexeq(o, "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
    line(r, ok, "SHA-256, SHA-384, SHA-512 (FIPS 180-4 \"abc\")");
    atls_sha3_256("abc", 3, o);
    ok = hexeq(o, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    atls_sha3_512("abc", 3, o);
    ok &= hexeq(o, "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0");
    atls_shake128("", 0, o, 32);
    ok &= hexeq(o, "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    atls_shake256("", 0, o, 32);
    ok &= hexeq(o, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    line(r, ok, "SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202)");
    atls_hmac(ATLS_SHA256, "Jefe", 4, "what do ya want for nothing?", 28, o);
    ok = hexeq(o, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    atls_hmac(ATLS_SHA512, "Jefe", 4, "what do ya want for nothing?", 28, o);
    ok &= hexeq(o, "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
    for (i = 0; i < 22; i++) k[i] = 0x0b;
    for (i = 0; i < 13; i++) salt[i] = (uint8_t)i;
    for (i = 0; i < 10; i++) info[i] = (uint8_t)(0xf0 + i);
    atls_hkdf_extract(ATLS_SHA256, salt, 13, k, 22, o);
    ok &= hexeq(o, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
    atls_hkdf_expand(ATLS_SHA256, o, 32, info, 10, k, 32);
    ok &= hexeq(k, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    atls_pbkdf2_sha256("passwd", 6, "salt", 4, 1, o, 64);
    ok &= hexeq(o, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
    line(r, ok, "HMAC (RFC 4231), HKDF (RFC 5869), PBKDF2-HMAC-SHA256 (RFC 7914)");
}

static void kat_aead(rep *r) {
    static const char text[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint8_t key[32], iv[12], ct[128], tag[16], pt[128], aad[12];
    atls_aead a;
    int ok;
    atls_zero(key, 32), atls_zero(iv, 12), atls_zero(pt, 16);
    atls_aead_init(&a, ATLS_AES128_GCM, key, 16);
    ok = atls_aead_seal(&a, iv, "", 0, pt, 16, ct, tag) == ATLS_OK;
    ok &= hexeq(ct, "0388dace60b6a392f328c2b971b2fe78") && hexeq(tag, "ab6e47d42cec13bdf53a67b21257bddf");
    atls_aead_init(&a, ATLS_AES256_GCM, key, 32);
    ok &= atls_aead_seal(&a, iv, "", 0, pt, 16, ct, tag) == ATLS_OK;
    ok &= hexeq(ct, "cea7403d4d606b6e074ec5d3baf39d18") && hexeq(tag, "d0d1c8a799996bf0265b98b5d48ab919");
    ok &= atls_aead_open(&a, iv, "", 0, ct, 16, tag, pt) == ATLS_OK;
    tag[0] ^= 1;
    ok &= atls_aead_open(&a, iv, "", 0, ct, 16, tag, pt) == ATLS_ERR_VERIFY;
    line(r, ok, "AES-128-GCM, AES-256-GCM (SP 800-38D test cases 2 and 14), forged tag refused");
    unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f", key);
    unhex("070000004041424344454647", iv);
    unhex("50515253c0c1c2c3c4c5c6c7", aad);
    atls_aead_init(&a, ATLS_CHACHA20_POLY1305, key, 32);
    ok = atls_aead_seal(&a, iv, aad, 12, (const uint8_t *)text, 114, ct, tag) == ATLS_OK;
    ok &= hexeq(ct, "d31a8d34648e60db7b86afbc53ef7ec2") && hexeq(tag, "1ae10b594f09e26a7e902ecbd0600691");
    ok &= atls_aead_open(&a, iv, aad, 12, ct, 114, tag, pt) == ATLS_OK && !atls_cmp(pt, text, 114);
    line(r, ok, "ChaCha20-Poly1305 (RFC 8439 2.8.2)");
    atls_wipe(&a, sizeof a);
}

static void kat_public(rep *r) {
    uint8_t a[32], b[32], o[96], seed[32], pub[65], sig[96], h[32];
    int ok;
    unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a);
    unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", b);
    ok = atls_x25519(o, a, b) == ATLS_OK && hexeq(o, "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
    atls_zero(b, 32);
    ok &= atls_x25519(o, a, b) == ATLS_ERR_VERIFY;
    line(r, ok, "X25519 (RFC 7748 6.1), low-order point refused");
    unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed);
    atls_ed25519_public(pub, seed);
    atls_ed25519_sign(sig, "", 0, seed, pub);
    ok = hexeq(pub, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a") &&
         hexeq(sig, "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
    ok &= atls_ed25519_verify(sig, "", 0, pub) == ATLS_OK;
    sig[63] ^= 0x40;
    ok &= atls_ed25519_verify(sig, "", 0, pub) == ATLS_ERR_VERIFY;
    line(r, ok, "Ed25519 (RFC 8032 7.1 TEST 1), S >= L refused");
    unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", seed);
    atls_sha256("sample", 6, h);
    ok = atls_p256_public(pub, seed) == ATLS_OK && atls_ecdsa_sign(ATLS_P256, sig, h, 32, seed) == ATLS_OK;
    ok &= hexeq(sig, "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716") &&
          hexeq(sig + 32, "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8");
    ok &= atls_ecdsa_verify(ATLS_P256, pub, 65, h, 32, sig, 64) == ATLS_OK;
    h[0] ^= 1;
    ok &= atls_ecdsa_verify(ATLS_P256, pub, 65, h, 32, sig, 64) == ATLS_ERR_VERIFY;
    line(r, ok, "ECDSA P-256 SHA-256 (RFC 6979 A.2.5 \"sample\")");
    {
        atls_cert *c;
        int rc = atls_x509_parse(&c, (const uint8_t *)R8448_CERT, sizeof R8448_CERT - 1);
        ok = rc == ATLS_OK;
        if (ok) {
            atls_sha256(c->tbs.p, c->tbs.n, h);
            ok = c->key_type == ATLS_KEY_RSA && c->key_bits == 1024 && c->sig_alg == ATLS_SIG_RSA_PKCS1_SHA256;
            ok &= atls_rsa_verify_raw(0, ATLS_SHA256, c->rsa_n.p, c->rsa_n.n, c->rsa_e.p, c->rsa_e.n, h, c->sig.p, c->sig.n, -1) == ATLS_OK;
            ok &= atls_rsa_verify_pkcs1(ATLS_SHA256, c->rsa_n.p, c->rsa_n.n, c->rsa_e.p, c->rsa_e.n, h, c->sig.p, c->sig.n) == ATLS_ERR_CERT_WEAK;
            atls_x509_free(c);
        }
        line(r, ok, "X.509 and RSA PKCS #1 v1.5 (RFC 8448 certificate), RSA-1024 refused as weak");
    }
}

static void kat_kem(rep *r) {
    static uint8_t ek[ATLS_MLKEM768_EK], dk[ATLS_MLKEM768_DK], ct[ATLS_MLKEM768_CT];
    static uint8_t cs[ATLS_X25519MLKEM768_CLIENT], sec[ATLS_X25519MLKEM768_SECRET], ss2[ATLS_X25519MLKEM768_SERVER];
    uint8_t d[32], z[32], h[32], k1[64], k2[64];
    int ok;
    unhex("662f991d44c84d2580dd89393968ec2ddd33b905195c3596ec5293cd714f78cb", d);
    unhex("c843f5583d31b7593c28859da3a127764d124352b6a7cc5b87d74ffc22894e05", z);
    atls_mlkem768_keygen_internal(ek, dk, d, z);
    atls_sha3_256(ek, sizeof ek, h);
    ok = hexeq(h, "fc9cb40f71a8c3d42287012fa224bba234ce4ca619b72a9a5641e610ebb871e5");
    atls_sha3_256(dk, sizeof dk, h);
    ok &= hexeq(h, "9a9ad7b1d349aebd64272a4a9a7deca30d83b4be65ce0468f87295025bfb4def");
    ok &= atls_mlkem768_encaps_internal(ct, k1, ek, d) == ATLS_OK && atls_mlkem768_decaps(k2, ct, dk) == ATLS_OK && !atls_cmp(k1, k2, 32);
    ct[0] ^= 1; /* implicit rejection: a different key, no error */
    ok &= atls_mlkem768_decaps(k2, ct, dk) == ATLS_OK && atls_cmp(k1, k2, 32);
    line(r, ok, "ML-KEM-768 (NIST ACVP KeyGen tcId 26), encaps / decaps, implicit rejection");
    ok = atls_x25519mlkem768_keygen(cs, sec) == ATLS_OK && atls_x25519mlkem768_encaps(ss2, k1, cs) == ATLS_OK &&
         atls_x25519mlkem768_decaps(k2, ss2, sec) == ATLS_OK && !atls_cmp(k1, k2, 64);
    if (ok) { /* RFC 10024 order: ML-KEM first, X25519 second */
        uint8_t x[32];
        atls_x25519_base(x, sec + 2400);
        ok = !atls_cmp(cs, sec + 1152, 1184) && !atls_cmp(cs + 1184, x, 32) && atls_mlkem768_decaps(x, ss2, sec) == ATLS_OK && !atls_cmp(k2, x, 32);
    }
    line(r, ok, "X25519MLKEM768 (RFC 10024): shares and secret in ML-KEM, X25519 order");
    atls_wipe(dk, sizeof dk), atls_wipe(sec, sizeof sec), atls_wipe(k1, sizeof k1), atls_wipe(k2, sizeof k2);
}

/* ------------------------------------------------------------------ loopback */

static const uint16_t ALLG[3] = {ATLS_GROUP_X25519MLKEM768, ATLS_GROUP_X25519, ATLS_GROUP_SECP256R1};

static uint8_t pattern(uint64_t i) { return (uint8_t)(((uint32_t)i * 2654435761u ^ (uint32_t)(i >> 13) * 40503u) >> 13); }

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

typedef struct pki {
    uint8_t root_seed[32], root_pub[32], int_priv[32], int_pub[65], leaf_priv[32], leaf_pub[65], cli_seed[32], cli_pub[32];
    uint8_t *der[4];
    size_t len[4];
    atls_cert *root, *inter;
} pki;

static int make_pki(pki *k, int ed_leaf, int64_t now) {
    static const char *const dns[] = {"localhost", "loopback.acuens.test"};
    static const uint8_t ip[4] = {127, 0, 0, 1};
    atls_certgen g;
    int rc;
    if ((rc = atls_ed25519_keygen(k->root_pub, k->root_seed)) || (rc = atls_p256_keygen(k->int_priv, k->int_pub))) return rc;
    if ((rc = ed_leaf ? atls_ed25519_keygen(k->leaf_pub, k->leaf_priv) : atls_p256_keygen(k->leaf_priv, k->leaf_pub))) return rc;
    if ((rc = atls_ed25519_keygen(k->cli_pub, k->cli_seed))) return rc;
    atls_zero(&g, sizeof g);
    g.cn = "Acuens Loopback Root", g.not_before = now - 3600, g.not_after = now + 86400 * 365, g.ca = 1, g.path_len = 1;
    g.has_ku = 1, g.ku = ATLS_KU_KEY_CERT_SIGN | ATLS_KU_CRL_SIGN, g.key_type = ATLS_KEY_ED25519, g.pub = k->root_pub;
    g.signer_priv = k->root_seed, g.serial = 1;
    if ((rc = atls_certgen_make(&k->der[0], &k->len[0], &g)) || (rc = atls_x509_parse(&k->root, k->der[0], k->len[0]))) return rc;
    g.cn = "Acuens Loopback Intermediate", g.path_len = 0, g.key_type = ATLS_KEY_P256, g.pub = k->int_pub, g.issuer = k->root;
    g.signer_type = ATLS_KEY_ED25519, g.signer_priv = k->root_seed, g.signer_pub = k->root_pub, g.serial = 2;
    if ((rc = atls_certgen_make(&k->der[1], &k->len[1], &g)) || (rc = atls_x509_parse(&k->inter, k->der[1], k->len[1]))) return rc;
    atls_zero(&g, sizeof g);
    g.cn = "localhost", g.dns = dns, g.n_dns = 2, g.ip = ip, g.ip_len = 4, g.not_before = now - 3600, g.not_after = now + 86400 * 90;
    g.path_len = -1, g.has_ku = 1, g.ku = ATLS_KU_DIGITAL_SIGNATURE, g.eku = ATLS_EKU_SERVER, g.key_type = ed_leaf ? ATLS_KEY_ED25519 : ATLS_KEY_P256;
    g.pub = k->leaf_pub, g.issuer = k->inter, g.signer_type = ATLS_KEY_P256, g.signer_priv = k->int_priv, g.signer_pub = k->int_pub, g.serial = 3;
    if ((rc = atls_certgen_make(&k->der[2], &k->len[2], &g))) return rc;
    g.cn = "loopback client", g.n_dns = 0, g.ip_len = 0, g.eku = ATLS_EKU_CLIENT, g.key_type = ATLS_KEY_ED25519, g.pub = k->cli_pub, g.serial = 4;
    return atls_certgen_make(&k->der[3], &k->len[3], &g);
}

static void free_pki(pki *k) {
    int i;
    for (i = 0; i < 4; i++) atls_free(k->der[i]);
    atls_x509_free(k->root);
    atls_x509_free(k->inter);
    atls_wipe(k, sizeof *k);
}

static int stop(atls_loop_result *r, int rc, const char *what, const atls_conn *c) {
    size_t at;
    r->rc = rc;
    at = atls_put_str(r->error, sizeof r->error, 0, what);
    if (c && atls_conn_error(c)[0]) {
        at = atls_put_str(r->error, sizeof r->error, at, ": ");
        atls_put_str(r->error, sizeof r->error, at, atls_conn_error(c));
    }
    return rc;
}

int atls_loopback(const atls_loop_opts *o, atls_loop_result *r) {
    static const char *const alpn_c[] = {"h2", "http/1.1"};
    static const char *const alpn_s[] = {"http/1.1", "h2"};
    pki k;
    atls_trust *t = 0;
    atls_identity *sid = 0, *cid = 0;
    atls_conn *cl = 0, *sv = 0;
    atls_config cc, sc;
    uint16_t group = o->group ? o->group : ATLS_GROUP_X25519MLKEM768, cgroups[3], sgroups[1], suite[1];
    uint8_t buf[16384];
    int64_t now = atls_os_time();
    uint64_t t0, cs = 0, cr = 0, ss = 0, sr = 0, n = o->bytes;
    int rc = ATLS_OK, i, kud = 0;
    atls_zero(r, sizeof *r);
    atls_zero(&k, sizeof k);
    if (now < 0) now = 1798761600; /* no clock (WebAssembly): 2027-01-01 */
    if ((rc = make_pki(&k, o->ed25519_leaf, now)) != 0) {
        stop(r, rc, rc == ATLS_ERR_RNG ? "no entropy source" : "making the certificates failed", 0);
        goto out;
    }
    if ((rc = atls_trust_new(&t)) || (rc = atls_trust_add_der(t, k.der[0], k.len[0]))) {
        stop(r, rc, "trust store", 0);
        goto out;
    }
    {
        const uint8_t *ders[2];
        size_t lens[2];
        ders[0] = k.der[2], lens[0] = k.len[2], ders[1] = k.der[1], lens[1] = k.len[1];
        if ((rc = atls_identity_new_raw(&sid, ders, lens, 2, o->ed25519_leaf ? ATLS_KEY_ED25519 : ATLS_KEY_P256, k.leaf_priv))) {
            stop(r, rc, "server identity", 0);
            goto out;
        }
        ders[0] = k.der[3], lens[0] = k.len[3];
        if (o->mutual && (rc = atls_identity_new_raw(&cid, ders, lens, 2, ATLS_KEY_ED25519, k.cli_seed))) {
            stop(r, rc, "client identity", 0);
            goto out;
        }
    }
    r->chain_len = 3;
    atls_config_init(&cc), atls_config_init(&sc);
    cc.trust = t, cc.now = now, cc.alpn = alpn_c, cc.n_alpn = 2, cc.identity = cid;
    sc.identity = sid, sc.trust = t, sc.now = now, sc.alpn = alpn_s, sc.n_alpn = 2;
    if (o->mutual) sc.verify = ATLS_VERIFY_CLIENT;
    if (o->cipher) suite[0] = o->cipher, cc.ciphers = suite, cc.n_ciphers = 1;
    sgroups[0] = group, sc.groups = sgroups, sc.n_groups = 1;
    if (o->hrr) { /* the client's first share is for another group: the server asks again */
        int j = 0;
        for (i = 0; i < 3; i++)
            if (ALLG[i] != group) cgroups[j++] = ALLG[i];
        cgroups[2] = group;
        cc.groups = cgroups, cc.n_groups = 3, cc.key_shares = 1;
    } else {
        cgroups[0] = group, cc.groups = cgroups, cc.n_groups = 1;
    }
    if ((rc = atls_conn_new_client(&cl, &cc, "localhost")) || (rc = atls_conn_new_server(&sv, &sc))) {
        stop(r, rc, "new connection", 0);
        goto out;
    }
    t0 = atls_os_ticks_ns();
    for (i = 0; i < 64; i++) {
        int a = atls_handshake_step(cl), b;
        move(cl, sv);
        b = atls_handshake_step(sv);
        move(sv, cl);
        if (a < 0 || b < 0) {
            rc = a < 0 ? a : b;
            stop(r, rc, a < 0 ? "client handshake" : "server handshake", a < 0 ? cl : sv);
            goto out;
        }
        if (a == ATLS_OK && b == ATLS_OK && !atls_pending_cipher(cl) && !atls_pending_cipher(sv)) break;
    }
    r->hs_ns = atls_os_ticks_ns() - t0;
    if (i == 64) {
        stop(r, rc = ATLS_ERR_STATE, "handshake did not finish", 0);
        goto out;
    }
    t0 = atls_os_ticks_ns();
    while (cr < n || sr < n) { /* the client sends n bytes, the server echoes them */
        size_t got, tk, j;
        int progress = 0;
        if (cs < n) {
            size_t want = n - cs < sizeof buf ? (size_t)(n - cs) : sizeof buf;
            for (j = 0; j < want; j++) buf[j] = pattern(cs + j);
            if ((rc = atls_write_plain(cl, buf, want, &tk)) < 0) break;
            cs += tk, progress |= tk > 0;
            if (o->key_update && !kud && cs >= n / 2) {
                if ((rc = atls_key_update(cl, 1)) != 0 || (rc = atls_key_update(sv, 0)) != 0) break;
                kud = 1;
            }
        }
        progress |= move(cl, sv) > 0;
        while ((rc = atls_read_plain(sv, buf, sizeof buf, &got)) == ATLS_OK && got) {
            for (j = 0; j < got; j++)
                if (buf[j] != pattern(sr + j)) rc = ATLS_ERR_VERIFY;
            if (rc) break;
            sr += got, progress = 1;
        }
        if (rc < 0) break;
        while (ss < sr) {
            size_t want = sr - ss < sizeof buf ? (size_t)(sr - ss) : sizeof buf;
            for (j = 0; j < want; j++) buf[j] = pattern(ss + j);
            if ((rc = atls_write_plain(sv, buf, want, &tk)) < 0 || !tk) break;
            ss += tk, progress = 1;
        }
        if (rc < 0) break;
        progress |= move(sv, cl) > 0;
        while ((rc = atls_read_plain(cl, buf, sizeof buf, &got)) == ATLS_OK && got) {
            for (j = 0; j < got; j++)
                if (buf[j] != pattern(cr + j)) rc = ATLS_ERR_VERIFY;
            if (rc) break;
            cr += got, progress = 1;
        }
        if (rc < 0) break;
        progress |= move(cl, sv) > 0;
        if (!progress) {
            rc = ATLS_ERR_STATE;
            break;
        }
        rc = ATLS_OK;
    }
    r->xfer_ns = atls_os_ticks_ns() - t0;
    if (rc < 0) {
        stop(r, rc, rc == ATLS_ERR_VERIFY ? "data corrupted" : rc == ATLS_ERR_STATE ? "transfer stalled" : "transfer", 0);
        goto out;
    }
    { /* close_notify both ways */
        size_t got;
        if ((rc = atls_close_notify(cl)) != 0) goto out;
        move(cl, sv);
        if (atls_read_plain(sv, buf, sizeof buf, &got) != ATLS_CLOSED) {
            stop(r, rc = ATLS_ERR_PROTOCOL, "server did not see close_notify", sv);
            goto out;
        }
        atls_close_notify(sv);
        move(sv, cl);
        if (atls_read_plain(cl, buf, sizeof buf, &got) != ATLS_CLOSED) {
            stop(r, rc = ATLS_ERR_PROTOCOL, "client did not see close_notify", cl);
            goto out;
        }
        rc = ATLS_OK;
    }
out:
    if (cl) atls_negotiated_info(cl, &r->client);
    if (sv) atls_negotiated_info(sv, &r->server);
    if (!r->rc) r->rc = rc;
    if (rc && !r->error[0]) stop(r, rc, atls_strerror(rc), 0);
    atls_conn_free(cl), atls_conn_free(sv);
    atls_identity_free(sid), atls_identity_free(cid);
    atls_trust_free(t);
    free_pki(&k);
    return r->rc;
}

/* ------------------------------------------------------------------ self-test */

int atls_selftest(char *report, size_t cap) {
    rep r;
    atls_loop_opts o;
    atls_loop_result lr;
    r.b = report, r.cap = report ? cap : 0, r.at = 0, r.fails = 0, r.checks = 0;
    if (r.cap) report[0] = 0;
    kat_hashes(&r);
    kat_aead(&r);
    kat_public(&r);
    kat_kem(&r);
    atls_zero(&o, sizeof o);
    o.group = ATLS_GROUP_X25519MLKEM768, o.cipher = ATLS_TLS_AES_128_GCM_SHA256, o.hrr = 1, o.key_update = 1, o.bytes = 65536, o.mutual = 1;
    atls_loopback(&o, &lr);
    line(&r, lr.rc == ATLS_OK && lr.client.hrr && lr.client.peer_verified && lr.server.peer_verified && lr.client.key_updates_received == 2 &&
             lr.server.key_updates_received == 1 && lr.server.client_auth,
         lr.rc == ATLS_OK ? "TLS 1.3 in memory: X25519MLKEM768 after HelloRetryRequest, AES-128-GCM, a three-certificate chain both ways, KeyUpdate, 64 KiB each way, close_notify"
                          : lr.error);
    r.at = atls_put_str(r.b, r.cap, r.at, "selftest: ");
    r.at = atls_put_uint(r.b, r.cap, r.at, (uint64_t)r.checks);
    r.at = atls_put_str(r.b, r.cap, r.at, r.fails ? " checks, FAILED\n" : " checks, all PASS\n");
    return r.fails ? ATLS_ERR : ATLS_OK;
}

/* ------------------------------------------------------------------ bench */

static double secs(uint64_t t0) { return (double)(atls_os_ticks_ns() - t0) / 1e9; }

int atls_bench(char *report, size_t cap, double *v, size_t nv) {
    static uint8_t buf[1 << 16], ek[ATLS_MLKEM768_EK], dk[ATLS_MLKEM768_DK], ct[ATLS_MLKEM768_CT];
    uint8_t key[32], nonce[12], tag[16], ss[32], sig[64], pub[65], seed[32];
    atls_aead a;
    uint64_t t0;
    double x[12];
    int i, k, rc = ATLS_OK;
    size_t at = 0;
    static const char *const names[12] = {"sha256 MB/s", "aes128gcm MB/s", "aes256gcm MB/s", "chacha20poly1305 MB/s", "x25519 ops/s",
                                          "ed25519 sign/s", "ed25519 verify/s", "p256 ecdsa sign/s", "mlkem768 encaps+decaps/s",
                                          "tls handshakes/s", "tls MB/s", "p256 ecdsa verify/s"};
    atls_zero(buf, sizeof buf), atls_zero(key, 32), atls_zero(nonce, 12);
    if (!atls_os_ticks_ns()) return ATLS_ERR_UNSUPPORTED;
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.25; i++) atls_sha256(buf, sizeof buf, key);
    x[0] = i * (double)sizeof buf / 1e6 / secs(t0);
    for (k = 0; k < 3; k++) {
        static const int algs[3] = {ATLS_AES128_GCM, ATLS_AES256_GCM, ATLS_CHACHA20_POLY1305};
        atls_aead_init(&a, algs[k], key, algs[k] == ATLS_AES128_GCM ? 16 : 32);
        for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.25; i++) atls_aead_seal(&a, nonce, "", 0, buf, 16384, buf, tag);
        x[1 + k] = i * 16384.0 / 1e6 / secs(t0);
    }
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) atls_x25519_base(key, buf);
    x[4] = i / secs(t0);
    atls_ed25519_keygen(pub, seed);
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) atls_ed25519_sign(sig, buf, 64, seed, pub);
    x[5] = i / secs(t0);
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) atls_ed25519_verify(sig, buf, 64, pub);
    x[6] = i / secs(t0);
    atls_p256_keygen(seed, pub);
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) atls_ecdsa_sign(ATLS_P256, sig, key, 32, seed);
    x[7] = i / secs(t0);
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) atls_ecdsa_verify(ATLS_P256, pub, 65, key, 32, sig, 64);
    x[11] = i / secs(t0);
    atls_mlkem768_keygen(ek, dk);
    for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.2; i++) {
        atls_mlkem768_encaps(ct, ss, ek);
        atls_mlkem768_decaps(ss, ct, dk);
    }
    x[8] = i / secs(t0);
    {
        atls_loop_opts o;
        atls_loop_result lr;
        atls_zero(&o, sizeof o);
        uint64_t hs = 0;
        for (t0 = atls_os_ticks_ns(), i = 0; secs(t0) < 0.5 && !rc; i++) rc = atls_loopback(&o, &lr), hs += lr.hs_ns;
        x[9] = hs ? i / ((double)hs / 1e9) : 0;
        o.bytes = 8u << 20;
        if (!rc) rc = atls_loopback(&o, &lr);
        x[10] = lr.xfer_ns ? 2.0 * (double)o.bytes / 1e6 / ((double)lr.xfer_ns / 1e9) : 0;
    }
    for (i = 0; i < 12; i++) {
        char num[32];
        uint64_t w;
        if (!(x[i] >= 0 && x[i] < 1e12)) x[i] = 0;
        w = (uint64_t)(x[i] * 10 + 0.5);
        if ((size_t)i < nv) v[i] = (double)w / 10;
        at = atls_put_str(report, cap, at, names[i]);
        at = atls_put_str(report, cap, at, ": ");
        atls_put_uint(num, sizeof num, 0, w / 10);
        at = atls_put_str(report, cap, at, num);
        num[0] = '.', num[1] = (char)('0' + w % 10), num[2] = 0;
        at = atls_put_str(report, cap, at, num);
        at = atls_put_str(report, cap, at, "\n");
    }
    at = atls_put_str(report, cap, at, "(the TLS rows: in memory, X25519MLKEM768, AES-128-GCM, a three-certificate chain; MB/s counts both directions)\n");
    atls_wipe(&a, sizeof a), atls_wipe(dk, sizeof dk);
    return rc;
}
