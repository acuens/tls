/*
 * atls_x509.c - X.509 v3 certificates (RFC 5280): strict parsing, names as UTF-8 text, host
 * names (RFC 6125: one wildcard, the whole leftmost label) and IP addresses, name constraints
 * (DNS and IP), chain building from intermediates in any order with a bounded depth and a
 * bounded number of signature checks, trust stores, TLS 1.3 signature schemes, and the small
 * certificate maker of the self-test.
 */
#include "atls_internal.h"

#define OID_RSA "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
#define OID_RSA_MD2 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x02"
#define OID_RSA_MD5 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04"
#define OID_RSA_SHA1 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05"
#define OID_MGF1 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08"
#define OID_RSA_PSS "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a"
#define OID_RSA_SHA256 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"
#define OID_RSA_SHA384 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c"
#define OID_RSA_SHA512 "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d"
#define OID_EC_PUB "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01"
#define OID_ECDSA_SHA1 "\x06\x07\x2a\x86\x48\xce\x3d\x04\x01"
#define OID_ECDSA_SHA256 "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"
#define OID_ECDSA_SHA384 "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03"
#define OID_ECDSA_SHA512 "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x04"
#define OID_P256 "\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"
#define OID_P384 "\x06\x05\x2b\x81\x04\x00\x22"
#define OID_ED25519 "\x06\x03\x2b\x65\x70"
#define OID_SHA1 "\x06\x05\x2b\x0e\x03\x02\x1a"
#define OID_SHA256 "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"
#define OID_SHA384 "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02"
#define OID_SHA512 "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03"
#define OID_SKI "\x06\x03\x55\x1d\x0e"
#define OID_KU "\x06\x03\x55\x1d\x0f"
#define OID_SAN "\x06\x03\x55\x1d\x11"
#define OID_BC "\x06\x03\x55\x1d\x13"
#define OID_NC "\x06\x03\x55\x1d\x1e"
#define OID_POLICIES "\x06\x03\x55\x1d\x20"
#define OID_POLICY_MAP "\x06\x03\x55\x1d\x21"
#define OID_AKI "\x06\x03\x55\x1d\x23"
#define OID_POLICY_CONS "\x06\x03\x55\x1d\x24"
#define OID_EKU "\x06\x03\x55\x1d\x25"
#define OID_INHIBIT "\x06\x03\x55\x1d\x36"
#define OID_EKU_ANY "\x06\x04\x55\x1d\x25\x00"
#define OID_KP_SERVER "\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01"
#define OID_KP_CLIENT "\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02"
#define OID_CN "\x06\x03\x55\x04\x03"

#define SIG_WEAK (-1)

/* ------------------------------------------------------------------ time */

static int64_t days_from_civil(int y, int m, int d) {
    int64_t era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

int atls_time_to_unix(int y, int mo, int d, int h, int mi, int s, int64_t *out) {
    static const uint8_t mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] + (mo == 2 && leap) || h > 23 || mi > 59 || s > 59 || h < 0 ||
        mi < 0 || s < 0)
        return ATLS_ERR_DECODE;
    *out = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
    return ATLS_OK;
}

static int digits(const uint8_t *p, int n) {
    int v = 0, i;
    for (i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return -1;
        v = v * 10 + (p[i] - '0');
    }
    return v;
}

static int parse_time(atls_slice *in, int64_t *out) {
    atls_slice v;
    unsigned tag;
    int y, o;
    if (atls_der_next(in, &tag, &v)) return ATLS_ERR_DECODE;
    if (tag == 0x17 && v.n == 13) { /* UTCTime YYMMDDHHMMSSZ */
        y = digits(v.p, 2);
        if (y < 0) return ATLS_ERR_DECODE;
        y += y < 50 ? 2000 : 1900;
        o = 2;
    } else if (tag == 0x18 && v.n == 15) { /* GeneralizedTime YYYYMMDDHHMMSSZ */
        y = digits(v.p, 4);
        o = 4;
    } else {
        return ATLS_ERR_DECODE;
    }
    if (y < 0 || v.p[v.n - 1] != 'Z') return ATLS_ERR_DECODE;
    {
        int mo = digits(v.p + o, 2), d = digits(v.p + o + 2, 2), h = digits(v.p + o + 4, 2), mi = digits(v.p + o + 6, 2),
            s = digits(v.p + o + 8, 2);
        return atls_time_to_unix(y, mo, d, h, mi, s, out);
    }
}

/* ------------------------------------------------------------------ parsing */

static int alg_null_or_absent(atls_slice params) {
    atls_slice v;
    if (!params.n) return 1;
    return !atls_der_get(&params, 0x05, &v) && !v.n && !params.n;
}

static int hash_oid(atls_slice alg, int *hash) { /* AlgorithmIdentifier of SHA-1 / SHA-2, parameters NULL or absent */
    atls_slice oid;
    if (atls_der_get(&alg, 0x06, &oid) || !alg_null_or_absent(alg)) return ATLS_ERR_DECODE;
    if (atls_oid_is(oid, OID_SHA256)) *hash = ATLS_SHA256;
    else if (atls_oid_is(oid, OID_SHA384)) *hash = ATLS_SHA384;
    else if (atls_oid_is(oid, OID_SHA512)) *hash = ATLS_SHA512;
    else if (atls_oid_is(oid, OID_SHA1)) *hash = SIG_WEAK;
    else return ATLS_ERR_UNSUPPORTED;
    return ATLS_OK;
}

/* RSASSA-PSS-params: hash and MGF1 hash the same, trailer 1 */
static int pss_params(atls_slice p, int *hash, int *salt) {
    atls_slice seq, v, alg, oid, inner;
    int h = SIG_WEAK, mh = SIG_WEAK, r;
    long sl = 20, tr = 1;
    if (atls_der_get(&p, 0x30, &seq) || p.n) return ATLS_ERR_DECODE;
    if ((r = atls_der_opt(&seq, 0xa0, &v)) < 0) return r;
    if (r && (atls_der_get(&v, 0x30, &alg) || v.n || hash_oid(alg, &h))) return ATLS_ERR_DECODE;
    if ((r = atls_der_opt(&seq, 0xa1, &v)) < 0) return r;
    if (r) {
        if (atls_der_get(&v, 0x30, &alg) || v.n || atls_der_get(&alg, 0x06, &oid) || !atls_oid_is(oid, OID_MGF1) ||
            atls_der_get(&alg, 0x30, &inner) || alg.n || hash_oid(inner, &mh))
            return ATLS_ERR_DECODE;
    }
    if ((r = atls_der_opt(&seq, 0xa2, &v)) < 0) return r;
    if (r && (atls_der_get(&v, 0x02, &inner) || v.n || atls_der_small(inner, 1024, &sl))) return ATLS_ERR_DECODE;
    if ((r = atls_der_opt(&seq, 0xa3, &v)) < 0) return r;
    if (r && (atls_der_get(&v, 0x02, &inner) || v.n || atls_der_small(inner, 1, &tr) || tr != 1)) return ATLS_ERR_DECODE;
    if (seq.n) return ATLS_ERR_DECODE;
    if (h != mh) return ATLS_ERR_DECODE;
    *hash = h, *salt = (int)sl;
    return ATLS_OK;
}

static int sig_alg(atls_slice alg, int *id, int *hash, int *salt) {
    atls_slice oid;
    if (atls_der_get(&alg, 0x06, &oid)) return ATLS_ERR_DECODE;
    *salt = -1;
    if (atls_oid_is(oid, OID_RSA_SHA256)) *id = ATLS_SIG_RSA_PKCS1_SHA256, *hash = ATLS_SHA256;
    else if (atls_oid_is(oid, OID_RSA_SHA384)) *id = ATLS_SIG_RSA_PKCS1_SHA384, *hash = ATLS_SHA384;
    else if (atls_oid_is(oid, OID_RSA_SHA512)) *id = ATLS_SIG_RSA_PKCS1_SHA512, *hash = ATLS_SHA512;
    else if (atls_oid_is(oid, OID_ECDSA_SHA256)) *id = ATLS_SIG_ECDSA_SHA256, *hash = ATLS_SHA256;
    else if (atls_oid_is(oid, OID_ECDSA_SHA384)) *id = ATLS_SIG_ECDSA_SHA384, *hash = ATLS_SHA384;
    else if (atls_oid_is(oid, OID_ECDSA_SHA512)) *id = ATLS_SIG_ECDSA_SHA512, *hash = ATLS_SHA512;
    else if (atls_oid_is(oid, OID_ED25519)) *id = ATLS_SIG_ED25519, *hash = 0;
    else if (atls_oid_is(oid, OID_RSA_PSS)) {
        int h, r = pss_params(alg, &h, salt);
        if (r) return r;
        alg.n = 0;
        *id = h == ATLS_SHA256 ? ATLS_SIG_RSA_PSS_SHA256 : h == ATLS_SHA384 ? ATLS_SIG_RSA_PSS_SHA384 : h == ATLS_SHA512 ? ATLS_SIG_RSA_PSS_SHA512 : SIG_WEAK;
        *hash = h;
    } else if (atls_oid_is(oid, OID_RSA_SHA1) || atls_oid_is(oid, OID_RSA_MD5) || atls_oid_is(oid, OID_RSA_MD2) ||
               atls_oid_is(oid, OID_ECDSA_SHA1)) {
        *id = SIG_WEAK, *hash = 0;
    } else {
        *id = 0, *hash = 0; /* unknown: kept for inspection, never verified */
        return ATLS_OK;
    }
    if (*id >= ATLS_SIG_ECDSA_SHA256) return alg.n ? ATLS_ERR_DECODE : ATLS_OK; /* ECDSA, Ed25519: no parameters */
    return alg_null_or_absent(alg) ? ATLS_OK : ATLS_ERR_DECODE;
}

static int parse_spki(atls_cert *c, atls_slice spki) {
    atls_slice alg, oid, bits, key, n, e, s;
    if (atls_der_get(&spki, 0x30, &alg) || atls_der_get(&spki, 0x03, &bits) || spki.n) return ATLS_ERR_DECODE;
    if (atls_der_get(&alg, 0x06, &oid) || bits.n < 2 || bits.p[0]) return ATLS_ERR_DECODE;
    c->pub.p = bits.p + 1, c->pub.n = bits.n - 1;
    if (atls_oid_is(oid, OID_RSA)) {
        uint32_t x[ATLS_BN_MAX];
        if (!alg_null_or_absent(alg)) return ATLS_ERR_DECODE;
        key = c->pub;
        if (atls_der_get(&key, 0x30, &s) || key.n || atls_der_get(&s, 0x02, &n) || atls_der_get(&s, 0x02, &e) || s.n) return ATLS_ERR_DECODE;
        if (atls_der_uint(n, &c->rsa_n) || atls_der_uint(e, &c->rsa_e)) return ATLS_ERR_DECODE;
        if (c->rsa_n.n > 512 || c->rsa_e.n > 8 || !(c->rsa_n.p[c->rsa_n.n - 1] & 1)) return ATLS_ERR_UNSUPPORTED;
        atls_bn_decode(x, (c->rsa_n.n + 3) / 4, c->rsa_n.p, c->rsa_n.n);
        c->key_type = ATLS_KEY_RSA;
        c->key_bits = (int)atls_bn_bits(x, (c->rsa_n.n + 3) / 4);
        return ATLS_OK;
    }
    if (atls_oid_is(oid, OID_EC_PUB)) {
        atls_slice curve;
        int id;
        if (atls_der_get(&alg, 0x06, &curve) || alg.n) return ATLS_ERR_DECODE;
        if (atls_oid_is(curve, OID_P256)) id = ATLS_P256, c->key_type = ATLS_KEY_P256, c->key_bits = 256;
        else if (atls_oid_is(curve, OID_P384)) id = ATLS_P384, c->key_type = ATLS_KEY_P384, c->key_bits = 384;
        else return ATLS_ERR_UNSUPPORTED;
        return atls_ec_check_point(id, c->pub.p, c->pub.n) ? ATLS_ERR_DECODE : ATLS_OK;
    }
    if (atls_oid_is(oid, OID_ED25519)) {
        if (alg.n || c->pub.n != 32) return ATLS_ERR_DECODE;
        c->key_type = ATLS_KEY_ED25519, c->key_bits = 256;
        return ATLS_OK;
    }
    return ATLS_ERR_UNSUPPORTED;
}

static int named_bits(atls_slice v, unsigned *out) { /* a DER named BIT STRING (no trailing zero bit) */
    unsigned unused, last;
    if (v.n < 2 || v.n > 3 || v.p[0] > 7) return ATLS_ERR_DECODE;
    unused = v.p[0], last = v.p[v.n - 1];
    if ((last & ((1u << unused) - 1)) || !((last >> unused) & 1)) return ATLS_ERR_DECODE;
    *out = v.p[1] | (v.n > 2 ? (unsigned)v.p[2] << 8 : 0);
    return ATLS_OK;
}

static int name_ok(atls_slice v);

static int general_name_list(atls_slice s) { /* GeneralNames content (RFC 5280 4.2.1.6): one or more, each one of the nine CHOICEs */
    atls_slice g, y, z;
    unsigned tag;
    size_t i;
    if (!s.n) return ATLS_ERR_DECODE;
    while (s.n) {
        if (atls_der_next(&s, &tag, &g)) return ATLS_ERR_DECODE;
        y = g;
        if (tag == 0xa0 || tag == 0xa3 || tag == 0xa4 || tag == 0xa5) { /* otherName, x400Address, directoryName, ediPartyName */
            if (!g.n || atls_der_check(g.p, g.n, 8) || (tag == 0xa4 && (atls_der_get(&y, 0x30, &z) || y.n || name_ok(z))))
                return ATLS_ERR_DECODE; /* directoryName: EXPLICIT, exactly one Name */
        } else if (tag == 0x81 || tag == 0x82 || tag == 0x86) { /* rfc822Name, URI: IA5String; dNSName: visible, not empty */
            if (tag == 0x82 && !g.n) return ATLS_ERR_DECODE;
            for (i = 0; i < g.n; i++)
                if (g.p[i] > 0x7f || (tag == 0x82 && (g.p[i] < 0x21 || g.p[i] > 0x7e))) return ATLS_ERR_DECODE;
        } else if (tag == 0x87) { /* iPAddress */
            if (g.n != 4 && g.n != 16) return ATLS_ERR_DECODE;
        } else if (tag != 0x88 || !g.n || (g.p[g.n - 1] & 0x80)) {
            return ATLS_ERR_DECODE; /* registeredID: an OID; any other tag is no GeneralName */
        }
    }
    return ATLS_OK;
}

static int general_names(atls_slice v) { /* subjectAltName: SEQUENCE SIZE (1..MAX) OF GeneralName */
    atls_slice s;
    if (atls_der_get(&v, 0x30, &s) || v.n) return ATLS_ERR_DECODE;
    return general_name_list(s);
}

static int parse_ext(atls_cert *c, atls_slice oid, int critical, atls_slice v) {
    atls_slice s, x;
    int r;
    if (atls_oid_is(oid, OID_BC)) {
        if (atls_der_get(&v, 0x30, &s) || v.n) return ATLS_ERR_DECODE;
        c->has_bc = 1;
        if ((r = atls_der_opt(&s, 0x01, &x)) < 0) return r;
        if (r) {
            if (x.n != 1 || x.p[0] != 0xff) return ATLS_ERR_DECODE; /* DER: FALSE is the default, never written */
            c->is_ca = 1;
        }
        if ((r = atls_der_opt(&s, 0x02, &x)) < 0) return r;
        if (r) {
            long pl;
            if (atls_der_small(x, 255, &pl)) return ATLS_ERR_DECODE;
            c->path_len = (int)pl;
        }
        return s.n ? ATLS_ERR_DECODE : ATLS_OK;
    }
    if (atls_oid_is(oid, OID_KU)) {
        if (atls_der_get(&v, 0x03, &x) || v.n || named_bits(x, &c->ku)) return ATLS_ERR_DECODE;
        c->has_ku = 1;
        return ATLS_OK;
    }
    if (atls_oid_is(oid, OID_EKU)) {
        if (atls_der_get(&v, 0x30, &s) || v.n || !s.n) return ATLS_ERR_DECODE;
        while (s.n) {
            if (atls_der_get(&s, 0x06, &x) || !x.n) return ATLS_ERR_DECODE;
            c->eku |= atls_oid_is(x, OID_KP_SERVER) ? ATLS_EKU_SERVER
                      : atls_oid_is(x, OID_KP_CLIENT) ? ATLS_EKU_CLIENT
                      : atls_oid_is(x, OID_EKU_ANY)   ? ATLS_EKU_ANY
                                                      : ATLS_EKU_OTHER;
        }
        c->has_eku = 1;
        return ATLS_OK;
    }
    if (atls_oid_is(oid, OID_SAN)) {
        c->san = v;
        return general_names(v);
    }
    if (atls_oid_is(oid, OID_SKI)) {
        if (atls_der_get(&v, 0x04, &c->ski) || v.n || !c->ski.n) return ATLS_ERR_DECODE;
        return ATLS_OK;
    }
    if (atls_oid_is(oid, OID_AKI)) { /* RFC 5280 4.2.1.1: [0] keyIdentifier, [1] authorityCertIssuer, [2] serial; nothing else */
        int has1, has2;
        if (atls_der_get(&v, 0x30, &s) || v.n) return ATLS_ERR_DECODE;
        if ((r = atls_der_opt(&s, 0x80, &c->aki)) < 0) return r;
        if ((has1 = atls_der_opt(&s, 0xa1, &x)) < 0 || (has1 && general_name_list(x))) return ATLS_ERR_DECODE;
        if ((has2 = atls_der_opt(&s, 0x82, &x)) < 0 ||
            (has2 && (!x.n || (x.n > 1 && ((!x.p[0] && !(x.p[1] & 0x80)) || (x.p[0] == 0xff && (x.p[1] & 0x80)))))))
            return ATLS_ERR_DECODE; /* the serial: a minimal INTEGER */
        if (has1 != has2) return ATLS_ERR_DECODE; /* RFC 5280 A.2: the issuer and the serial together or not at all */
        return s.n ? ATLS_ERR_DECODE : ATLS_OK; /* the issuer name and serial forms are not used */
    }
    if (atls_oid_is(oid, OID_NC)) {
        if (atls_der_get(&v, 0x30, &s) || v.n) return ATLS_ERR_DECODE;
        c->nc = s;
        return ATLS_OK;
    }
    /* policies: checked as DER, never processed (no RFC 5280 6.1 policy tree), so a critical one is
       refused like any extension this library does not enforce (RFC 5280 4.2) */
    if ((atls_oid_is(oid, OID_POLICIES) || atls_oid_is(oid, OID_POLICY_MAP) || atls_oid_is(oid, OID_POLICY_CONS) ||
         atls_oid_is(oid, OID_INHIBIT)) &&
        (r = atls_der_check(v.p, v.n, 8)) != 0)
        return r;
    if (critical) c->unknown_critical = 1;
    return ATLS_OK;
}

static int parse_exts(atls_cert *c, atls_slice v) {
    atls_slice seq, ext, oid, val, crit, seen[24];
    size_t ns = 0, i;
    if (atls_der_get(&v, 0x30, &seq) || v.n || !seq.n) return ATLS_ERR_DECODE;
    while (seq.n) {
        int critical = 0, r;
        if (atls_der_get(&seq, 0x30, &ext) || atls_der_get(&ext, 0x06, &oid)) return ATLS_ERR_DECODE;
        if ((r = atls_der_opt(&ext, 0x01, &crit)) < 0) return r;
        if (r) {
            if (crit.n != 1 || crit.p[0] != 0xff) return ATLS_ERR_DECODE; /* DER: FALSE is the default */
            critical = 1;
        }
        if (atls_der_get(&ext, 0x04, &val) || ext.n) return ATLS_ERR_DECODE;
        for (i = 0; i < ns; i++)
            if (seen[i].n == oid.n && !atls_cmp(seen[i].p, oid.p, oid.n)) return ATLS_ERR_DECODE; /* twice */
        if (ns == sizeof seen / sizeof *seen) return ATLS_ERR_LIMIT;
        seen[ns++] = oid;
        if ((r = parse_ext(c, oid, critical, val)) != 0) return r;
    }
    return ATLS_OK;
}

static int name_ok(atls_slice v) { /* SEQUENCE OF SET OF SEQUENCE { OID, value } */
    atls_slice rdn, atv, oid, x;
    unsigned tag;
    while (v.n) {
        if (atls_der_get(&v, 0x31, &rdn) || !rdn.n) return ATLS_ERR_DECODE;
        while (rdn.n)
            if (atls_der_get(&rdn, 0x30, &atv) || atls_der_get(&atv, 0x06, &oid) || atls_der_next(&atv, &tag, &x) || atv.n)
                return ATLS_ERR_DECODE;
    }
    return ATLS_OK;
}

static int parse_cert(atls_cert *c) {
    atls_slice in, cert, tbs, alg2, sigbits, v, validity, x;
    unsigned tag;
    int r;
    long ver = 0;
    in.p = c->der, in.n = c->len;
    if (atls_der_check(c->der, c->len, 24)) return ATLS_ERR_DECODE;
    if (atls_der_get(&in, 0x30, &cert) || in.n) return ATLS_ERR_DECODE;
    c->tbs.p = cert.p;
    if (atls_der_get(&cert, 0x30, &tbs)) return ATLS_ERR_DECODE;
    c->tbs.n = (size_t)(cert.p - c->tbs.p);
    if (atls_der_get(&cert, 0x30, &alg2) || atls_der_get(&cert, 0x03, &sigbits) || cert.n) return ATLS_ERR_DECODE;
    if (sigbits.n < 2 || sigbits.p[0]) return ATLS_ERR_DECODE;
    c->sig.p = sigbits.p + 1, c->sig.n = sigbits.n - 1;
    if ((r = atls_der_opt(&tbs, 0xa0, &v)) < 0) return r;
    if (r) {
        if (atls_der_get(&v, 0x02, &x) || v.n || atls_der_small(x, 2, &ver) || ver != 2) return ATLS_ERR_DECODE; /* v1 is never written */
    }
    c->version = (int)ver + 1;
    if (atls_der_get(&tbs, 0x02, &x) || atls_der_uint(x, &c->serial) || c->serial.n > 20) return ATLS_ERR_DECODE;
    if (atls_der_get(&tbs, 0x30, &v)) return ATLS_ERR_DECODE;
    if (v.n != alg2.n || atls_cmp(v.p, alg2.p, v.n)) return ATLS_ERR_DECODE; /* the two algorithm fields differ */
    if ((r = sig_alg(v, &c->sig_alg, &c->sig_hash, &c->pss_salt)) != 0) return r;
    c->issuer.p = tbs.p;
    if (atls_der_get(&tbs, 0x30, &v) || name_ok(v)) return ATLS_ERR_DECODE;
    c->issuer.n = (size_t)(tbs.p - c->issuer.p);
    if (atls_der_get(&tbs, 0x30, &validity) || parse_time(&validity, &c->not_before) || parse_time(&validity, &c->not_after) || validity.n)
        return ATLS_ERR_DECODE;
    c->subject.p = tbs.p;
    if (atls_der_get(&tbs, 0x30, &v) || name_ok(v)) return ATLS_ERR_DECODE;
    c->subject.n = (size_t)(tbs.p - c->subject.p);
    c->spki.p = tbs.p;
    if (atls_der_get(&tbs, 0x30, &v)) return ATLS_ERR_DECODE;
    c->spki.n = (size_t)(tbs.p - c->spki.p);
    if ((r = parse_spki(c, v)) != 0) return r;
    if (c->version == 3) {
        if ((r = atls_der_opt(&tbs, 0x81, &x)) < 0 || (r = atls_der_opt(&tbs, 0x82, &x)) < 0) return ATLS_ERR_DECODE;
        if (tbs.n) {
            if (atls_der_next(&tbs, &tag, &v) || tag != 0xa3 || tbs.n) return ATLS_ERR_DECODE;
            if ((r = parse_exts(c, v)) != 0) return r;
        }
    } else if (tbs.n) {
        return ATLS_ERR_DECODE;
    }
    if (c->path_len >= 0 && !c->is_ca) return ATLS_ERR_DECODE;
    atls_sha256(c->der, c->len, c->fp);
    return ATLS_OK;
}

int atls_x509_parse(atls_cert **out, const uint8_t *der, size_t len) {
    atls_cert *c;
    int rc;
    *out = 0;
    if (!der || !len) return ATLS_ERR_ARG;
    if (len > 1u << 20) return ATLS_ERR_LIMIT;
    if (!(c = (atls_cert *)atls_zalloc(sizeof *c))) return ATLS_ERR_NOMEM;
    if (!(c->der = (uint8_t *)atls_alloc(len))) {
        atls_free(c);
        return ATLS_ERR_NOMEM;
    }
    atls_cpy(c->der, der, len);
    c->len = len;
    c->path_len = -1;
    if ((rc = parse_cert(c)) != 0) {
        atls_x509_free(c);
        return rc;
    }
    *out = c;
    return ATLS_OK;
}

void atls_x509_free(atls_cert *c) {
    if (!c) return;
    atls_free(c->der);
    atls_free(c);
}

void atls_x509_free_list(atls_cert **list, size_t n) {
    size_t i;
    if (!list) return;
    for (i = 0; i < n; i++) atls_x509_free(list[i]);
    atls_free(list);
}

int atls_x509_parse_pem(atls_cert ***out, size_t *n, const char *pem, size_t len) {
    atls_cert **list = 0, *c;
    size_t pos = 0, cnt = 0, cap = 0, dl;
    uint8_t *der;
    char label[80];
    int rc;
    *out = 0, *n = 0;
    while ((rc = atls_pem_next(pem, len, &pos, label, sizeof label, &der, &dl)) == ATLS_OK) {
        if (!atls_cmp(label, "CERTIFICATE", 12)) {
            rc = atls_x509_parse(&c, der, dl);
            atls_free(der);
            if (rc) break;
            if (cnt == cap) {
                atls_cert **nl = (atls_cert **)atls_alloc((cap ? cap * 2 : 4) * sizeof *nl);
                if (!nl) {
                    atls_x509_free(c);
                    rc = ATLS_ERR_NOMEM;
                    break;
                }
                atls_cpy(nl, list, cnt * sizeof *nl);
                atls_free(list);
                list = nl, cap = cap ? cap * 2 : 4;
            }
            list[cnt++] = c;
        } else {
            atls_free_wipe(der, dl);
        }
    }
    if (rc == ATLS_CLOSED && !cnt) rc = ATLS_ERR_DECODE;
    if (rc != ATLS_CLOSED) {
        atls_x509_free_list(list, cnt);
        return rc;
    }
    *out = list, *n = cnt;
    return ATLS_OK;
}

void atls_x509_get_info(const atls_cert *c, atls_x509_info *i) {
    atls_zero(i, sizeof *i);
    i->version = c->version;
    i->serial = c->serial.p, i->serial_len = c->serial.n;
    i->not_before = c->not_before, i->not_after = c->not_after;
    i->key_type = c->key_type, i->key_bits = c->key_bits, i->sig_alg = c->sig_alg < 0 || c->sig_hash < 0 ? 0 : c->sig_alg;
    i->sig_weak = c->sig_alg == SIG_WEAK || c->sig_hash == SIG_WEAK;
    i->is_ca = c->is_ca, i->path_len = c->path_len;
    i->has_key_usage = c->has_ku, i->key_usage = c->ku;
    i->has_ext_key_usage = c->has_eku, i->ext_key_usage = c->eku;
    i->ski = c->ski.n ? c->ski.p : 0, i->ski_len = c->ski.n;
    i->aki = c->aki.n ? c->aki.p : 0, i->aki_len = c->aki.n;
    while (atls_x509_san(c, i->n_san, 0, 0, 0) == ATLS_OK) i->n_san++;
    i->self_issued = c->issuer.n == c->subject.n && !atls_cmp(c->issuer.p, c->subject.p, c->issuer.n);
    i->der = c->der, i->der_len = c->len;
    i->pubkey = c->pub.p, i->pubkey_len = c->pub.n;
    atls_cpy(i->sha256, c->fp, 32);
}

/* ------------------------------------------------------------------ text */

typedef struct tbuf {
    char *b;
    size_t cap, n;
    int full;
} tbuf;

static void tput(tbuf *t, const char *s, size_t n) { /* whole or nothing: never half a character */
    if (t->full || !t->cap) return;
    if (t->n + n + 1 > t->cap) {
        t->full = 1;
        return;
    }
    atls_cpy(t->b + t->n, s, n);
    t->n += n;
    t->b[t->n] = 0;
}

static void tcp(tbuf *t, uint32_t cp) { /* a code point as UTF-8; controls, surrogates and junk as '?' */
    char u[4];
    if (cp < 0x20 || cp == 0x7f || (cp >= 0x80 && cp < 0xa0) || (cp >= 0xd800 && cp < 0xe000) || cp > 0x10ffff) cp = '?';
    if (cp < 0x80) {
        u[0] = (char)cp;
        tput(t, u, 1);
    } else if (cp < 0x800) {
        u[0] = (char)(0xc0 | cp >> 6), u[1] = (char)(0x80 | (cp & 63));
        tput(t, u, 2);
    } else if (cp < 0x10000) {
        u[0] = (char)(0xe0 | cp >> 12), u[1] = (char)(0x80 | ((cp >> 6) & 63)), u[2] = (char)(0x80 | (cp & 63));
        tput(t, u, 3);
    } else {
        u[0] = (char)(0xf0 | cp >> 18), u[1] = (char)(0x80 | ((cp >> 12) & 63)), u[2] = (char)(0x80 | ((cp >> 6) & 63)),
        u[3] = (char)(0x80 | (cp & 63));
        tput(t, u, 4);
    }
}

static size_t utf8_next(const uint8_t *p, size_t n, uint32_t *cp) { /* strict UTF-8; 0 for a bad sequence */
    uint32_t c = p[0], min;
    size_t k, i;
    if (c < 0x80) return *cp = c, 1;
    if (c >= 0xc2 && c <= 0xdf) k = 2, c &= 0x1f, min = 0x80;
    else if (c >= 0xe0 && c <= 0xef) k = 3, c &= 0x0f, min = 0x800;
    else if (c >= 0xf0 && c <= 0xf4) k = 4, c &= 0x07, min = 0x10000;
    else return 0;
    if (n < k) return 0;
    for (i = 1; i < k; i++) {
        if ((p[i] & 0xc0) != 0x80) return 0;
        c = c << 6 | (p[i] & 0x3f);
    }
    if (c < min || c > 0x10ffff || (c >= 0xd800 && c < 0xe000)) return 0;
    return *cp = c, k;
}

static void tstring(tbuf *t, unsigned tag, atls_slice v, int esc) {
    size_t i = 0;
    while (i < v.n) {
        uint32_t cp;
        size_t k = 1;
        if (tag == 0x0c) { /* UTF8String */
            if (!(k = utf8_next(v.p + i, v.n - i, &cp))) cp = '?', k = 1;
        } else if (tag == 0x1e) { /* BMPString */
            if (v.n - i < 2) break;
            cp = (uint32_t)v.p[i] << 8 | v.p[i + 1], k = 2;
        } else if (tag == 0x1c) { /* UniversalString */
            if (v.n - i < 4) break;
            cp = atls_be32(v.p + i), k = 4;
        } else if (tag == 0x14) { /* T61String, read as Latin-1 */
            cp = v.p[i];
        } else { /* Printable, IA5, Visible, Numeric */
            cp = v.p[i] < 0x80 ? v.p[i] : '?';
        }
        if (esc && (cp == ',' || cp == '+' || cp == '"' || cp == '\\' || cp == '<' || cp == '>' || cp == ';' || cp == '=')) tput(t, "\\", 1);
        tcp(t, cp);
        i += k;
    }
}

static void toid(tbuf *t, atls_slice oid) {
    static const struct {
        const char *der, *name;
    } names[] = {{"\x06\x03\x55\x04\x03", "CN"},
                 {"\x06\x03\x55\x04\x06", "C"},
                 {"\x06\x03\x55\x04\x07", "L"},
                 {"\x06\x03\x55\x04\x08", "ST"},
                 {"\x06\x03\x55\x04\x09", "STREET"},
                 {"\x06\x03\x55\x04\x0a", "O"},
                 {"\x06\x03\x55\x04\x0b", "OU"},
                 {"\x06\x03\x55\x04\x05", "serialNumber"},
                 {"\x06\x03\x55\x04\x0c", "title"},
                 {"\x06\x03\x55\x04\x2a", "GN"},
                 {"\x06\x03\x55\x04\x04", "SN"},
                 {"\x06\x03\x55\x04\x61", "organizationIdentifier"},
                 {"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01", "emailAddress"},
                 {"\x06\x0a\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x19", "DC"},
                 {"\x06\x0a\x09\x92\x26\x89\x93\xf2\x2c\x64\x01\x01", "UID"}};
    char num[16];
    size_t i;
    uint32_t v = 0;
    int first = 1;
    for (i = 0; i < sizeof names / sizeof *names; i++)
        if (atls_oid_is(oid, names[i].der)) {
            tput(t, names[i].name, atls_strlen(names[i].name));
            return;
        }
    for (i = 0; i < oid.n; i++) { /* dotted decimal */
        v = v << 7 | (oid.p[i] & 0x7f);
        if (oid.p[i] & 0x80) {
            if (v > 0x1ffffff) return;
            continue;
        }
        if (first) {
            uint32_t a = v < 80 ? v / 40 : 2;
            atls_put_uint(num, sizeof num, 0, a);
            tput(t, num, atls_strlen(num));
            v -= a * 40;
            first = 0;
        }
        tput(t, ".", 1);
        atls_put_uint(num, sizeof num, 0, v);
        tput(t, num, atls_strlen(num));
        v = 0;
    }
}

int atls_x509_name(const atls_cert *c, int issuer, char *buf, size_t cap) {
    atls_slice v = issuer ? c->issuer : c->subject, seq, rdn, atv, oid, val;
    tbuf t;
    unsigned tag;
    int first = 1;
    t.b = buf, t.cap = cap, t.n = 0, t.full = 0;
    if (cap) buf[0] = 0;
    if (atls_der_get(&v, 0x30, &seq)) return ATLS_ERR_DECODE;
    while (seq.n && !atls_der_get(&seq, 0x31, &rdn)) {
        int plus = 0;
        while (rdn.n && !atls_der_get(&rdn, 0x30, &atv)) {
            if (atls_der_get(&atv, 0x06, &oid) || atls_der_next(&atv, &tag, &val)) return ATLS_ERR_DECODE;
            if (!first) tput(&t, plus ? " + " : ", ", plus ? 3 : 2);
            toid(&t, oid);
            tput(&t, "=", 1);
            if (tag == 0x0c || tag == 0x13 || tag == 0x16 || tag == 0x1a || tag == 0x12 || tag == 0x14 || tag == 0x1e || tag == 0x1c) {
                tstring(&t, tag, val, 1);
            } else {
                char hx[3];
                size_t i;
                tput(&t, "#", 1);
                for (i = 0; i < val.n; i++) {
                    atls_put_hex(hx, sizeof hx, 0, val.p + i, 1);
                    tput(&t, hx, 2);
                }
            }
            first = 0, plus = 1;
        }
    }
    return t.full ? ATLS_ERR_LIMIT : ATLS_OK;
}

static void fmt_ip(tbuf *t, const uint8_t *ip, size_t n) {
    char num[8];
    size_t i;
    if (n == 4) {
        for (i = 0; i < 4; i++) {
            if (i) tput(t, ".", 1);
            atls_put_uint(num, sizeof num, 0, ip[i]);
            tput(t, num, atls_strlen(num));
        }
        return;
    }
    {
        int best = -1, bl = 0, run = 0, j;
        for (j = 0; j < 8; j++) { /* RFC 5952: the longest run of two or more zero groups becomes "::" */
            if (!ip[2 * j] && !ip[2 * j + 1]) {
                if (++run > bl && run >= 2) bl = run, best = j - run + 1;
            } else {
                run = 0;
            }
        }
        for (j = 0; j < 8; j++) {
            static const char hx[] = "0123456789abcdef";
            unsigned g = (unsigned)ip[2 * j] << 8 | ip[2 * j + 1];
            int k, started = 0;
            if (j == best) {
                tput(t, "::", 2);
                j += bl - 1;
                continue;
            }
            if (j && j != best + bl) tput(t, ":", 1);
            for (k = 12; k >= 0; k -= 4)
                if (((g >> k) & 15) || started || !k) {
                    tput(t, &hx[(g >> k) & 15], 1);
                    started = 1;
                }
        }
    }
}

int atls_x509_san(const atls_cert *c, size_t i, int *type, char *buf, size_t cap) {
    atls_slice v = c->san, s, g;
    unsigned tag;
    size_t k = 0;
    if (!v.n || atls_der_get(&v, 0x30, &s)) return ATLS_CLOSED;
    while (s.n && !atls_der_next(&s, &tag, &g)) {
        if (tag != 0x82 && tag != 0x87) continue;
        if (k++ != i) continue;
        if (type) *type = tag == 0x82 ? ATLS_SAN_DNS : ATLS_SAN_IP;
        if (buf && cap) {
            tbuf t;
            t.b = buf, t.cap = cap, t.n = 0, t.full = 0;
            buf[0] = 0;
            if (tag == 0x82)
                tstring(&t, 0x16, g, 0);
            else
                fmt_ip(&t, g.p, g.n);
            return t.full ? ATLS_ERR_LIMIT : ATLS_OK;
        }
        return ATLS_OK;
    }
    return ATLS_CLOSED;
}

/* ------------------------------------------------------------------ host names and addresses */

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

static int parse_v4(const char *s, size_t n, uint8_t *ip) {
    size_t i = 0;
    int part;
    for (part = 0; part < 4; part++) {
        unsigned v = 0, nd = 0;
        if (part) {
            if (i >= n || s[i] != '.') return 0;
            i++;
        }
        while (i < n && s[i] >= '0' && s[i] <= '9' && nd < 4) v = v * 10 + (unsigned)(s[i++] - '0'), nd++;
        if (!nd || nd > 3 || v > 255 || (nd > 1 && s[i - nd] == '0')) return 0;
        ip[part] = (uint8_t)v;
    }
    return i == n;
}

static int parse_v6(const char *s, size_t n, uint8_t *ip) {
    uint16_t g[8];
    int ng = 0, gap = -1, k;
    size_t i = 0;
    if (n >= 2 && s[0] == ':' && s[1] == ':') gap = 0, i = 2;
    else if (n && s[0] == ':') return 0;
    while (i < n) {
        unsigned v = 0, nd = 0;
        size_t st = i;
        if (ng == 8) return 0;
        while (i < n && nd < 5) {
            int c = lower((unsigned char)s[i]), d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (d < 0) break;
            v = v << 4 | (unsigned)d, nd++, i++;
        }
        if (i < n && s[i] == '.') { /* an IPv4 tail */
            uint8_t v4[4];
            if (ng > 6 || !parse_v4(s + st, n - st, v4)) return 0;
            g[ng++] = (uint16_t)(v4[0] << 8 | v4[1]);
            g[ng++] = (uint16_t)(v4[2] << 8 | v4[3]);
            i = n;
            break;
        }
        if (!nd || nd > 4) return 0;
        g[ng++] = (uint16_t)v;
        if (i == n) break;
        if (s[i] != ':') return 0;
        i++;
        if (i < n && s[i] == ':') {
            if (gap >= 0) return 0;
            gap = ng, i++;
        } else if (i == n) {
            return 0;
        }
    }
    if (gap < 0 ? ng != 8 : ng > 7) return 0;
    for (k = 0; k < 16; k++) ip[k] = 0;
    for (k = 0; k < ng; k++) {
        int at = gap >= 0 && k >= gap ? 8 - (ng - k) : k;
        ip[2 * at] = (uint8_t)(g[k] >> 8), ip[2 * at + 1] = (uint8_t)g[k];
    }
    return 1;
}

int atls_x509_parse_ip(const char *s, uint8_t ip[16], size_t *len) {
    size_t n = atls_strlen(s);
    if (n >= 2 && s[0] == '[' && s[n - 1] == ']') s++, n -= 2;
    if (parse_v4(s, n, ip)) return *len = 4, 1;
    if (parse_v6(s, n, ip)) return *len = 16, 1;
    return 0;
}

/* RFC 6125: a "*" label only on the left, matching exactly one label, at least two labels after it */
static int dns_match(const uint8_t *pat, size_t pn, const char *host) {
    size_t hn = atls_strlen(host), i;
    if (pn && pat[pn - 1] == '.') pn--;
    if (hn && host[hn - 1] == '.') hn--;
    if (!pn || !hn) return 0;
    if (pn >= 2 && pat[0] == '*' && pat[1] == '.') {
        const uint8_t *rest = pat + 1; /* ".example.com" */
        size_t rn = pn - 1, dots = 0;
        const char *dot;
        for (i = 1; i < rn; i++) {
            if (rest[i] == '*') return 0;
            dots += rest[i] == '.';
        }
        if (dots < 1 || rn < 4) return 0;
        for (dot = host; dot < host + hn && *dot != '.'; dot++) {}
        if (dot == host || dot >= host + hn) return 0; /* an empty first label, or one label only */
        if ((size_t)(host + hn - dot) != rn) return 0;
        for (i = 0; i < rn; i++)
            if (lower((unsigned char)dot[i]) != lower(rest[i])) return 0;
        return 1;
    }
    for (i = 0; i < pn; i++)
        if (pat[i] == '*') return 0;
    if (hn != pn) return 0;
    for (i = 0; i < pn; i++)
        if (lower((unsigned char)host[i]) != lower(pat[i])) return 0;
    return 1;
}

int atls_x509_match_host(const atls_cert *c, const char *host) {
    atls_slice v = c->san, s, g;
    uint8_t ip[16];
    size_t iplen = 0;
    unsigned tag;
    int isip;
    if (!host || !*host) return ATLS_ERR_ARG;
    isip = atls_x509_parse_ip(host, ip, &iplen);
    if (!v.n || atls_der_get(&v, 0x30, &s)) return ATLS_ERR_CERT_NAME; /* no subjectAltName: the CN is not used */
    while (s.n && !atls_der_next(&s, &tag, &g)) {
        if (isip && tag == 0x87 && g.n == iplen && !atls_cmp(g.p, ip, iplen)) return ATLS_OK;
        if (!isip && tag == 0x82 && dns_match(g.p, g.n, host)) return ATLS_OK;
    }
    return ATLS_ERR_CERT_NAME;
}

/* ------------------------------------------------------------------ name constraints */

static int dns_within(const uint8_t *name, size_t n, const uint8_t *base, size_t bn) { /* RFC 5280 4.2.1.10 */
    size_t i;
    if (!bn) return 1; /* an empty base: every name */
    if (bn == 1 && base[0] == '.') return 0; /* "." is no subtree, and never every name */
    if (base[bn - 1] == '.') bn--;           /* "example.com." as "example.com" */
    if (n && name[n - 1] == '.') n--;
    if (base[0] == '.') { /* subdomains only */
        if (n <= bn) return 0;
    } else if (n > bn) {
        if (name[n - bn - 1] != '.') return 0;
    } else if (n < bn) {
        return 0;
    }
    for (i = 0; i < bn; i++)
        if (lower(name[n - bn + i]) != lower(base[i])) return 0;
    return 1;
}

/* a wildcard name "*.rest" may stand for a name inside base: base lies under ".rest" */
static int wild_may_hit(const uint8_t *name, size_t n, const uint8_t *base, size_t bn) {
    size_t i;
    if (n && name[n - 1] == '.') n--; /* "*.example.com." as "*.example.com" */
    if (bn == 1 && base[0] == '.') return 0;
    if (bn && base[bn - 1] == '.') bn--;
    if (n < 3 || name[0] != '*' || name[1] != '.') return 0;
    name++, n--; /* ".rest" */
    if (bn && base[0] == '.') base++, bn--;
    if (bn <= n) return 0;
    for (i = 0; i < n; i++)
        if (lower(base[bn - n + i]) != lower(name[i])) return 0;
    return 1;
}

static int ip_within(const uint8_t *ip, size_t n, const uint8_t *base, size_t bn) {
    size_t i;
    if (bn != 2 * n) return 0;
    for (i = 0; i < n; i++)
        if ((ip[i] & base[n + i]) != (base[i] & base[n + i])) return 0;
    return 1;
}

/* the names of sub (DNS and IP) against ca's permitted and excluded subtrees; budget bounds the
 * comparisons over a whole verification (huge SAN lists against huge constraint lists) */
static int nc_check(const atls_cert *ca, const atls_cert *sub, unsigned long *budget) {
    atls_slice trees, s, gs, base, san, names, g;
    unsigned tag, btag, gtag;
    int pass;
    if (!ca->nc.n) return ATLS_OK;
    /* the structure first, whatever names sub has: [0] permitted and [1] excluded only; DNS and IP
       subtrees (an IP base is address and mask: 8 or 32 bytes); no minimum or maximum (RFC 5280
       4.2.1.10); subtrees of other types (directoryName, e-mail, URI) cannot be enforced: refused */
    trees = ca->nc;
    while (trees.n) {
        if (atls_der_next(&trees, &tag, &s) || (tag != 0xa0 && tag != 0xa1)) return ATLS_ERR_CERT_USAGE;
        while (s.n) {
            if (atls_der_get(&s, 0x30, &gs) || atls_der_next(&gs, &btag, &base) || gs.n) return ATLS_ERR_CERT_USAGE;
            if (btag == 0x87 && base.n != 8 && base.n != 32) return ATLS_ERR_CERT_USAGE;
            if (btag != 0x82 && btag != 0x87) return ATLS_ERR_CERT_CRITICAL;
        }
    }
    for (pass = 0; pass < 2; pass++) { /* [0] permitted, [1] excluded */
        atls_slice all = ca->nc;
        int r;
        while (all.n) {
            if (atls_der_next(&all, &tag, &trees)) return ATLS_ERR_CERT_USAGE;
            if (tag != (pass ? 0xa1u : 0xa0u)) continue;
            /* each DNS / IP name of sub of a type the trees name */
            san = sub->san;
            names.n = 0;
            if (san.n && atls_der_get(&san, 0x30, &names)) return ATLS_ERR_CERT_USAGE;
            while (names.n) {
                int seen = 0, inside = 0;
                if (atls_der_next(&names, &gtag, &g)) return ATLS_ERR_CERT_USAGE;
                if (gtag != 0x82 && gtag != 0x87) continue;
                s = trees;
                while (s.n) {
                    if (atls_der_get(&s, 0x30, &gs) || atls_der_next(&gs, &btag, &base) || gs.n) return ATLS_ERR_CERT_USAGE;
                    if (!*budget) return ATLS_ERR_LIMIT;
                    --*budget;
                    if (btag != gtag) continue;
                    seen = 1;
                    r = gtag == 0x82 ? dns_within(g.p, g.n, base.p, base.n) : ip_within(g.p, g.n, base.p, base.n);
                    if (pass && gtag == 0x82) r |= wild_may_hit(g.p, g.n, base.p, base.n); /* excluded: any expansion counts */
                    inside |= r;
                }
                if (!pass && seen && !inside) return ATLS_ERR_CERT_USAGE;
                if (pass && inside) return ATLS_ERR_CERT_USAGE;
            }
        }
    }
    return ATLS_OK;
}

/* ------------------------------------------------------------------ signatures */

static int verify_by(const atls_cert *key, int alg, int hash, int salt, const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen, int min_rsa) {
    uint8_t h[64], rs[96];
    int rc;
    if (alg == SIG_WEAK || hash == SIG_WEAK) return ATLS_ERR_CERT_WEAK;
    if (!alg) return ATLS_ERR_UNSUPPORTED;
    if (alg == ATLS_SIG_ED25519) {
        if (key->key_type != ATLS_KEY_ED25519 || slen != 64) return ATLS_ERR_VERIFY;
        return atls_ed25519_verify(sig, msg, mlen, key->pub.p) ? ATLS_ERR_VERIFY : ATLS_OK;
    }
    atls_hash(hash, msg, mlen, h);
    if (alg >= ATLS_SIG_ECDSA_SHA256) {
        int curve = key->key_type == ATLS_KEY_P256 ? ATLS_P256 : key->key_type == ATLS_KEY_P384 ? ATLS_P384 : 0;
        if (!curve || atls_ecdsa_sig_from_der(curve, sig, slen, rs)) return ATLS_ERR_VERIFY;
        return atls_ecdsa_verify(curve, key->pub.p, key->pub.n, h, atls_hash_len(hash), rs, 2 * (size_t)atls_ec_size(curve)) ? ATLS_ERR_VERIFY
                                                                                                                          : ATLS_OK;
    }
    if (key->key_type != ATLS_KEY_RSA) return ATLS_ERR_VERIFY;
    if (key->key_bits < min_rsa) return ATLS_ERR_CERT_WEAK;
    rc = atls_rsa_verify_raw(alg >= ATLS_SIG_RSA_PSS_SHA256, hash, key->rsa_n.p, key->rsa_n.n, key->rsa_e.p, key->rsa_e.n, h, sig, slen,
                             alg >= ATLS_SIG_RSA_PSS_SHA256 ? salt : -1);
    return rc == ATLS_OK ? ATLS_OK : rc == ATLS_ERR_UNSUPPORTED ? rc : ATLS_ERR_VERIFY;
}

static int cert_sig_ok(const atls_cert *sub, const atls_cert *iss) {
    int rc = verify_by(iss, sub->sig_alg, sub->sig_hash, sub->pss_salt, sub->tbs.p, sub->tbs.n, sub->sig.p, sub->sig.n, 2048);
    return rc == ATLS_OK ? ATLS_OK : rc == ATLS_ERR_CERT_WEAK ? rc : ATLS_ERR_CERT_SIGNATURE;
}

int atls_x509_verify_scheme(const atls_cert *c, unsigned scheme, const uint8_t *msg, size_t mlen, const uint8_t *sig, size_t slen, int min_rsa) {
    int alg, hash;
    switch (scheme) {
    case 0x0403: alg = ATLS_SIG_ECDSA_SHA256, hash = ATLS_SHA256; if (c->key_type != ATLS_KEY_P256) return ATLS_ERR_VERIFY; break;
    case 0x0503: alg = ATLS_SIG_ECDSA_SHA384, hash = ATLS_SHA384; if (c->key_type != ATLS_KEY_P384) return ATLS_ERR_VERIFY; break;
    case 0x0804: alg = ATLS_SIG_RSA_PSS_SHA256, hash = ATLS_SHA256; break;
    case 0x0805: alg = ATLS_SIG_RSA_PSS_SHA384, hash = ATLS_SHA384; break;
    case 0x0806: alg = ATLS_SIG_RSA_PSS_SHA512, hash = ATLS_SHA512; break;
    case 0x0807: alg = ATLS_SIG_ED25519, hash = 0; break;
    default: return ATLS_ERR_UNSUPPORTED;
    }
    return verify_by(c, alg, hash, (int)atls_hash_len(hash), msg, mlen, sig, slen, min_rsa);
}

/* ------------------------------------------------------------------ chains */

typedef struct vctx {
    const atls_trust *t;
    atls_cert *const *chain;
    size_t n, path[16];
    int64_t now;
    int purpose, err, err_idx;
    unsigned budget;
    unsigned long nc_budget;
    const atls_cert *anchor;
    size_t depth;
} vctx;

static int same_name(atls_slice a, atls_slice b) { return a.n == b.n && !atls_cmp(a.p, b.p, a.n); }

static void note(vctx *v, int err, int idx) {
    if (v->err == ATLS_ERR_CERT_UNTRUSTED || !v->err) v->err = err, v->err_idx = idx;
}

static int time_ok(const atls_cert *c, int64_t now) { return now >= c->not_before && now <= c->not_after; }

static int issuer_fits(const atls_cert *sub, const atls_cert *iss) {
    if (!same_name(sub->issuer, iss->subject)) return 0;
    if (sub->aki.n && iss->ski.n && (sub->aki.n != iss->ski.n || atls_cmp(sub->aki.p, iss->ski.p, sub->aki.n))) return 0;
    return 1;
}

/* ca may sign a path below it holding inter_below non-self-issued intermediates */
static int ca_ok(const vctx *v, const atls_cert *ca, size_t inter_below, int anchor) {
    unsigned want = v->purpose == ATLS_PURPOSE_SERVER ? ATLS_EKU_SERVER : v->purpose == ATLS_PURPOSE_CLIENT ? ATLS_EKU_CLIENT : 0;
    if (ca->unknown_critical) return ATLS_ERR_CERT_CRITICAL;
    if (ca->key_type == ATLS_KEY_RSA && ca->key_bits < 2048) return ATLS_ERR_CERT_WEAK;
    if (!(anchor && ca->version == 1) && (!ca->has_bc || !ca->is_ca)) return ATLS_ERR_CERT_USAGE;
    if (ca->has_ku && !(ca->ku & ATLS_KU_KEY_CERT_SIGN)) return ATLS_ERR_CERT_USAGE;
    if (ca->path_len >= 0 && inter_below > (size_t)ca->path_len) return ATLS_ERR_CERT_USAGE;
    if (want && ca->has_eku && !(ca->eku & (want | ATLS_EKU_ANY))) return ATLS_ERR_CERT_USAGE;
    if (!time_ok(ca, v->now)) return ATLS_ERR_CERT_EXPIRED;
    return ATLS_OK;
}

static int names_ok(vctx *v, const atls_cert *ca, size_t depth) { /* ca's name constraints over the path below it */
    size_t i;
    int rc;
    if (!ca->nc.n) return ATLS_OK;
    for (i = 0; i <= depth; i++) {
        const atls_cert *sub = v->chain[v->path[i]];
        if (i && same_name(sub->issuer, sub->subject)) continue; /* RFC 5280 4.2.1.10: self-issued intermediates are exempt, the leaf never */
        if ((rc = nc_check(ca, sub, &v->nc_budget)) != 0) return rc;
    }
    return ATLS_OK;
}

static int dfs(vctx *v, const atls_cert *cur, size_t depth, uint32_t used, size_t inter_below) {
    size_t i;
    int rc;
    if (depth + 2 > sizeof v->path / sizeof *v->path) return ATLS_ERR_CERT_UNTRUSTED;
    for (i = 0; v->t && i < v->t->n; i++) {
        const atls_cert *a = v->t->c[i];
        if (!issuer_fits(cur, a)) continue;
        if (!v->budget--) return ATLS_ERR_LIMIT;
        if ((rc = cert_sig_ok(cur, a)) != 0 || (rc = ca_ok(v, a, inter_below, 1)) != 0 || (rc = names_ok(v, a, depth)) != 0) {
            if (rc == ATLS_ERR_LIMIT) return rc;
            note(v, rc, -1);
            continue;
        }
        v->anchor = a;
        v->depth = depth + 1;
        return ATLS_OK;
    }
    for (i = 1; i < v->n && i < 32; i++) {
        const atls_cert *c = v->chain[i];
        if ((used >> i) & 1 || !issuer_fits(cur, c)) continue;
        if (!v->budget--) return ATLS_ERR_LIMIT;
        if ((rc = cert_sig_ok(cur, c)) != 0 || (rc = ca_ok(v, c, inter_below, 0)) != 0 || (rc = names_ok(v, c, depth)) != 0) {
            if (rc == ATLS_ERR_LIMIT) return rc;
            note(v, rc, (int)i);
            continue;
        }
        v->path[depth + 1] = i;
        rc = dfs(v, c, depth + 1, used | (uint32_t)1 << i, inter_below + !same_name(c->issuer, c->subject));
        if (rc == ATLS_OK || rc == ATLS_ERR_LIMIT) return rc;
    }
    return ATLS_ERR_CERT_UNTRUSTED;
}

int atls_x509_verify_chain(const atls_trust *t, atls_cert *const *chain, size_t n, const char *host, int64_t now, int purpose,
                           atls_verify_result *res) {
    const atls_cert *leaf;
    vctx v;
    size_t i;
    int rc;
    unsigned want = purpose == ATLS_PURPOSE_SERVER ? ATLS_EKU_SERVER : purpose == ATLS_PURPOSE_CLIENT ? ATLS_EKU_CLIENT : 0;
    if (res) atls_zero(res, sizeof *res), res->error_index = -1;
    if (!chain || !n || !chain[0]) return ATLS_ERR_ARG;
    if (n > ATLS_MAX_CHAIN) return ATLS_ERR_LIMIT;
    leaf = chain[0];
    atls_zero(&v, sizeof v);
    v.t = t, v.chain = chain, v.n = n, v.now = now, v.purpose = purpose, v.budget = 64, v.nc_budget = 250000;
    v.err = 0, v.err_idx = 0;
    if (leaf->unknown_critical) rc = ATLS_ERR_CERT_CRITICAL;
    else if (want && leaf->has_eku && !(leaf->eku & (want | ATLS_EKU_ANY))) rc = ATLS_ERR_CERT_USAGE;
    else if (purpose && leaf->has_ku && !(leaf->ku & ATLS_KU_DIGITAL_SIGNATURE)) rc = ATLS_ERR_CERT_USAGE;
    else if (leaf->key_type == ATLS_KEY_RSA && leaf->key_bits < 2048) rc = ATLS_ERR_CERT_WEAK; /* trusted directly or not */
    else if (!time_ok(leaf, now)) rc = ATLS_ERR_CERT_EXPIRED;
    else if (host && (rc = atls_x509_match_host(leaf, host)) != 0) rc = ATLS_ERR_CERT_NAME;
    else rc = ATLS_OK;
    if (rc) {
        if (res) res->error_index = 0;
        return rc;
    }
    for (i = 0; t && i < t->n; i++) /* the leaf itself is trusted */
        if (t->c[i]->len == leaf->len && !atls_cmp(t->c[i]->der, leaf->der, leaf->len)) {
            if (res) res->depth = 1, res->path[0] = (size_t)-1, res->anchor = t->c[i];
            return ATLS_OK;
        }
    v.path[0] = 0;
    rc = dfs(&v, leaf, 0, 1, 0);
    if (rc == ATLS_OK) {
        if (res) {
            for (i = 0; i < v.depth; i++) res->path[i] = v.path[i];
            res->path[v.depth] = (size_t)-1;
            res->depth = v.depth + 1;
            res->anchor = v.anchor;
        }
        return ATLS_OK;
    }
    if (rc == ATLS_ERR_CERT_UNTRUSTED && v.err) rc = v.err;
    if (res) res->error_index = rc == ATLS_ERR_CERT_UNTRUSTED ? 0 : v.err_idx;
    return rc;
}

/* ------------------------------------------------------------------ trust stores */

int atls_trust_new(atls_trust **out) {
    *out = (atls_trust *)atls_zalloc(sizeof **out);
    return *out ? ATLS_OK : ATLS_ERR_NOMEM;
}

static int trust_put(atls_trust *t, atls_cert *c) {
    size_t i;
    for (i = 0; i < t->n; i++)
        if (!atls_cmp(t->c[i]->fp, c->fp, 32)) { /* already there */
            atls_x509_free(c);
            return ATLS_OK;
        }
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2 : 16;
        atls_cert **nc = (atls_cert **)atls_alloc(cap * sizeof *nc);
        if (!nc) {
            atls_x509_free(c);
            return ATLS_ERR_NOMEM;
        }
        atls_cpy(nc, t->c, t->n * sizeof *nc);
        atls_free(t->c);
        t->c = nc, t->cap = cap;
    }
    t->c[t->n++] = c;
    return ATLS_OK;
}

int atls_trust_add_der(atls_trust *t, const uint8_t *der, size_t len) {
    atls_cert *c;
    int rc;
    if (!t) return ATLS_ERR_ARG;
    if ((rc = atls_x509_parse(&c, der, len)) != 0) return rc;
    return trust_put(t, c);
}

int atls_trust_add_pem(atls_trust *t, const char *pem, size_t len, size_t *added) {
    size_t pos = 0, dl, n = 0;
    uint8_t *der;
    char label[80];
    int rc, first = 0;
    if (added) *added = 0;
    if (!t || !pem) return ATLS_ERR_ARG;
    while ((rc = atls_pem_next(pem, len, &pos, label, sizeof label, &der, &dl)) == ATLS_OK) {
        if (!atls_cmp(label, "CERTIFICATE", 12)) {
            int r = atls_trust_add_der(t, der, dl);
            if (r == ATLS_OK) n++;
            else if (r == ATLS_ERR_NOMEM) rc = r;
            else if (!first) first = r; /* a certificate this library cannot use is skipped */
        }
        atls_free(der);
        if (rc) break;
    }
    if (added) *added = n;
    if (rc != ATLS_CLOSED) return rc;
    return n ? ATLS_OK : first ? first : ATLS_ERR_DECODE;
}

int atls_trust_load_system(atls_trust *t, size_t *added) {
    if (!t) return ATLS_ERR_ARG;
    return atls_os_system_roots(t, added);
}

size_t atls_trust_count(const atls_trust *t) { return t ? t->n : 0; }

void atls_trust_free(atls_trust *t) {
    size_t i;
    if (!t) return;
    for (i = 0; i < t->n; i++) atls_x509_free(t->c[i]);
    atls_free(t->c);
    atls_free(t);
}

/* ------------------------------------------------------------------ private keys and identities */

static int ec_private(atls_slice v, uint8_t *priv) { /* SEC 1 ECPrivateKey for P-256 */
    atls_slice s, x;
    long ver;
    int r;
    if (atls_der_get(&v, 0x30, &s) || v.n || atls_der_get(&s, 0x02, &x) || atls_der_small(x, 1, &ver) || ver != 1) return ATLS_ERR_DECODE;
    if (atls_der_get(&s, 0x04, &x) || x.n != 32) return ATLS_ERR_DECODE;
    atls_cpy(priv, x.p, 32);
    if ((r = atls_der_opt(&s, 0xa0, &x)) > 0) {
        atls_slice oid;
        r = atls_der_get(&x, 0x06, &oid) || x.n || !atls_oid_is(oid, OID_P256) ? ATLS_ERR_UNSUPPORTED : 0;
    }
    if (r >= 0) r = atls_der_opt(&s, 0xa1, &x);
    if (r >= 0) r = s.n ? ATLS_ERR_DECODE : ATLS_OK;
    if (r) atls_wipe(priv, 32); /* no key copy left behind on an error */
    return r;
}

static int parse_key(const uint8_t *der, size_t len, int *type, uint8_t *priv) {
    atls_slice in, s, x, alg, oid, inner;
    long ver;
    int r;
    in.p = der, in.n = len;
    if (atls_der_get(&in, 0x30, &s) || in.n || atls_der_get(&s, 0x02, &x) || atls_der_small(x, 1, &ver)) return ATLS_ERR_DECODE;
    if (ver == 1 && s.n && s.p[0] == 0x04) { /* SEC 1 */
        *type = ATLS_KEY_P256;
        in.p = der, in.n = len;
        return ec_private(in, priv);
    }
    if (atls_der_get(&s, 0x30, &alg) || atls_der_get(&alg, 0x06, &oid) || atls_der_get(&s, 0x04, &inner)) return ATLS_ERR_DECODE;
    /* RFC 5208 5 / RFC 5958 2: version 0 or 1, [0] attributes, then (version 1) [1] publicKey; nothing more */
    if ((r = atls_der_opt(&s, 0xa0, &x)) < 0 || (r && atls_der_check(x.p, x.n, 8))) return ATLS_ERR_DECODE;
    if (ver == 1 && (r = atls_der_opt(&s, 0x81, &x)) != 0 &&
        (r < 0 || x.n < 2 || x.p[0] > 7 || (x.p[0] && (x.p[x.n - 1] & ((1u << x.p[0]) - 1u)))))
        return ATLS_ERR_DECODE; /* publicKey: a BIT STRING of at least one byte, its unused bits zero (X.690 11.2.1) */
    if (s.n) return ATLS_ERR_DECODE;
    if (atls_oid_is(oid, OID_ED25519)) {
        if (alg.n || atls_der_get(&inner, 0x04, &x) || inner.n || x.n != 32) return ATLS_ERR_DECODE;
        *type = ATLS_KEY_ED25519;
        atls_cpy(priv, x.p, 32);
        return ATLS_OK;
    }
    if (atls_oid_is(oid, OID_EC_PUB)) {
        atls_slice curve;
        if (atls_der_get(&alg, 0x06, &curve) || alg.n) return ATLS_ERR_DECODE;
        if (!atls_oid_is(curve, OID_P256)) return ATLS_ERR_UNSUPPORTED;
        *type = ATLS_KEY_P256;
        return ec_private(inner, priv);
    }
    return ATLS_ERR_UNSUPPORTED;
}

static int identity_finish(atls_identity *id) {
    const atls_cert *leaf = id->chain[0];
    int rc;
    if (id->key_type == ATLS_KEY_ED25519) {
        atls_ed25519_public(id->pub, id->priv);
        if (leaf->key_type != ATLS_KEY_ED25519 || atls_cmp(leaf->pub.p, id->pub, 32)) return ATLS_ERR_ARG;
    } else {
        if ((rc = atls_p256_public(id->pub, id->priv)) != 0) return ATLS_ERR_DECODE;
        if (leaf->key_type != ATLS_KEY_P256 || leaf->pub.n != 65 || atls_cmp(leaf->pub.p, id->pub, 65)) return ATLS_ERR_ARG;
    }
    return ATLS_OK;
}

void atls_identity_free(atls_identity *id) {
    size_t i;
    if (!id) return;
    for (i = 0; i < id->n; i++) atls_x509_free(id->chain[i]);
    atls_free_wipe(id, sizeof *id);
}

int atls_identity_new_raw(atls_identity **out, const uint8_t *const *certs, const size_t *lens, size_t n, int key_type, const uint8_t *priv) {
    atls_identity *id;
    size_t i;
    int rc = ATLS_OK;
    *out = 0;
    if (!n || n > ATLS_MAX_CHAIN || (key_type != ATLS_KEY_ED25519 && key_type != ATLS_KEY_P256)) return ATLS_ERR_ARG;
    if (!(id = (atls_identity *)atls_zalloc(sizeof *id))) return ATLS_ERR_NOMEM;
    for (i = 0; i < n && !rc; i++)
        if ((rc = atls_x509_parse(&id->chain[i], certs[i], lens[i])) == 0) id->n++;
    id->key_type = key_type;
    atls_cpy(id->priv, priv, 32);
    if (!rc) rc = identity_finish(id);
    if (rc) {
        atls_identity_free(id);
        return rc;
    }
    *out = id;
    return ATLS_OK;
}

int atls_identity_new_der(atls_identity **out, const uint8_t *const *certs, const size_t *lens, size_t n, const uint8_t *key, size_t klen) {
    uint8_t priv[32];
    int type, rc;
    *out = 0;
    if (!certs || !lens || !key) return ATLS_ERR_ARG;
    if ((rc = parse_key(key, klen, &type, priv)) == 0) rc = atls_identity_new_raw(out, certs, lens, n, type, priv);
    atls_wipe(priv, sizeof priv); /* on every path */
    return rc;
}

int atls_identity_new_pem(atls_identity **out, const char *chain, size_t clen, const char *key, size_t klen) {
    atls_cert **list = 0;
    const uint8_t *ders[ATLS_MAX_CHAIN];
    size_t lens[ATLS_MAX_CHAIN], n = 0, pos = 0, dl = 0, i;
    uint8_t *kd = 0;
    char label[80];
    int rc;
    *out = 0;
    if (!chain || !key) return ATLS_ERR_ARG;
    if ((rc = atls_x509_parse_pem(&list, &n, chain, clen)) != 0) return rc;
    if (n > ATLS_MAX_CHAIN) {
        atls_x509_free_list(list, n);
        return ATLS_ERR_LIMIT;
    }
    while ((rc = atls_pem_next(key, klen, &pos, label, sizeof label, &kd, &dl)) == ATLS_OK) {
        if (!atls_cmp(label, "PRIVATE KEY", 12) || !atls_cmp(label, "EC PRIVATE KEY", 15)) break;
        atls_free_wipe(kd, dl);
        kd = 0;
    }
    if (rc == ATLS_OK) {
        for (i = 0; i < n; i++) ders[i] = list[i]->der, lens[i] = list[i]->len;
        rc = atls_identity_new_der(out, ders, lens, n, kd, dl);
    } else if (rc == ATLS_CLOSED) {
        rc = ATLS_ERR_DECODE;
    }
    atls_free_wipe(kd, dl);
    atls_x509_free_list(list, n);
    return rc;
}

/* ------------------------------------------------------------------ the certificate maker */

static void w_time(atls_buf *b, int64_t t) {
    char s[16];
    int64_t days = t / 86400, sec = t % 86400, z, era, doe, yoe, y, doy, mp, d, m;
    size_t at = 0;
    int i;
    if (sec < 0) sec += 86400, days--;
    z = days + 719468; /* civil from days */
    era = (z >= 0 ? z : z - 146096) / 146097;
    doe = z - era * 146097;
    yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    y = yoe + era * 400;
    doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    mp = (5 * doy + 2) / 153;
    d = doy - (153 * mp + 2) / 5 + 1;
    m = mp < 10 ? mp + 3 : mp - 9;
    y += m <= 2;
    {
        int64_t parts[6];
        parts[0] = y, parts[1] = m, parts[2] = d, parts[3] = sec / 3600, parts[4] = sec / 60 % 60, parts[5] = sec % 60;
        if (y >= 2050) {
            s[at++] = (char)('0' + y / 1000 % 10), s[at++] = (char)('0' + y / 100 % 10);
        }
        for (i = 0; i < 6; i++) s[at++] = (char)('0' + parts[i] / 10 % 10), s[at++] = (char)('0' + parts[i] % 10);
        s[at++] = 'Z';
        atls_derw_put(b, y >= 2050 ? 0x18 : 0x17, s, at);
    }
}

static void w_name(atls_buf *b, const char *cn) {
    size_t seq = atls_derw_begin(b, 0x30), set = atls_derw_begin(b, 0x31), atv = atls_derw_begin(b, 0x30);
    atls_buf_put(b, OID_CN, 5);
    atls_derw_put(b, 0x0c, cn, atls_strlen(cn));
    atls_derw_end(b, atv), atls_derw_end(b, set), atls_derw_end(b, seq);
}

static void w_spki(atls_buf *b, int type, const uint8_t *pub) {
    size_t s = atls_derw_begin(b, 0x30), a = atls_derw_begin(b, 0x30), bs;
    if (type == ATLS_KEY_ED25519) {
        atls_buf_put(b, OID_ED25519, 5);
    } else {
        atls_buf_put(b, OID_EC_PUB, 9);
        atls_buf_put(b, OID_P256, 10);
    }
    atls_derw_end(b, a);
    bs = atls_derw_begin(b, 0x03);
    atls_buf_u8(b, 0);
    atls_buf_put(b, pub, type == ATLS_KEY_ED25519 ? 32 : 65);
    atls_derw_end(b, bs);
    atls_derw_end(b, s);
}

static void w_ext(atls_buf *b, const char *oid, int critical, const atls_buf *val) {
    size_t e = atls_derw_begin(b, 0x30);
    atls_buf_put(b, oid, (size_t)(uint8_t)oid[1] + 2);
    if (critical) atls_buf_put(b, "\x01\x01\xff", 3);
    atls_derw_put(b, 0x04, val->p, val->n);
    atls_derw_end(b, e);
}

static void w_sigalg(atls_buf *b, int signer, int sha1) {
    size_t a = atls_derw_begin(b, 0x30);
    if (signer == ATLS_KEY_ED25519 && !sha1)
        atls_buf_put(b, OID_ED25519, 5);
    else if (sha1)
        atls_buf_put(b, OID_ECDSA_SHA1, 9);
    else
        atls_buf_put(b, OID_ECDSA_SHA256, 10);
    atls_derw_end(b, a);
}

int atls_certgen_make(uint8_t **der, size_t *len, const atls_certgen *g) {
    atls_buf b, v, tbs;
    uint8_t ski[32], ser[5], sig[80];
    size_t cert, t, ver, ext, s, i;
    int signer = g->issuer ? g->signer_type : g->key_type, rc = ATLS_OK;
    const uint8_t *spriv = g->signer_priv, *spub = g->issuer ? g->signer_pub : g->pub;
    atls_zero(&b, sizeof b), atls_zero(&v, sizeof v), atls_zero(&tbs, sizeof tbs);
    *der = 0, *len = 0;
    atls_sha256(g->pub, g->key_type == ATLS_KEY_ED25519 ? 32 : 65, ski);
    t = atls_derw_begin(&tbs, 0x30);
    ver = atls_derw_begin(&tbs, 0xa0);
    atls_buf_put(&tbs, "\x02\x01\x02", 3);
    atls_derw_end(&tbs, ver);
    ser[0] = 0, atls_put_be32(ser + 1, g->serial ? g->serial : 1);
    for (i = 0; i < 4 && !ser[i] && !(ser[i + 1] & 0x80); i++) {}
    atls_derw_put(&tbs, 0x02, ser + i, 5 - i);
    w_sigalg(&tbs, signer, g->sha1);
    if (g->issuer)
        atls_buf_put(&tbs, g->issuer->subject.p, g->issuer->subject.n);
    else
        w_name(&tbs, g->cn);
    s = atls_derw_begin(&tbs, 0x30);
    w_time(&tbs, g->not_before);
    w_time(&tbs, g->not_after);
    atls_derw_end(&tbs, s);
    w_name(&tbs, g->cn);
    w_spki(&tbs, g->key_type, g->pub);
    ver = atls_derw_begin(&tbs, 0xa3);
    ext = atls_derw_begin(&tbs, 0x30);
    if (g->ca) {
        v.n = 0;
        s = atls_derw_begin(&v, 0x30);
        atls_buf_put(&v, "\x01\x01\xff", 3);
        if (g->path_len >= 0) atls_buf_u8(&v, 2), atls_buf_u8(&v, 1), atls_buf_u8(&v, (unsigned)g->path_len);
        atls_derw_end(&v, s);
        w_ext(&tbs, OID_BC, 1, &v);
    }
    if (g->has_ku) {
        uint8_t ku[3];
        unsigned unused = 0;
        while (unused < 7 && !((g->ku >> unused) & 1)) unused++;
        ku[0] = 0x03, ku[1] = 0x02, ku[2] = (uint8_t)unused;
        v.n = 0;
        atls_buf_put(&v, ku, 3);
        atls_buf_u8(&v, g->ku & 0xff);
        w_ext(&tbs, OID_KU, 1, &v);
    }
    if (g->eku) {
        v.n = 0;
        s = atls_derw_begin(&v, 0x30);
        if (g->eku & ATLS_EKU_SERVER) atls_buf_put(&v, OID_KP_SERVER, 10);
        if (g->eku & ATLS_EKU_CLIENT) atls_buf_put(&v, OID_KP_CLIENT, 10);
        if (g->eku & ATLS_EKU_ANY) atls_buf_put(&v, OID_EKU_ANY, 6);
        if (g->eku & ATLS_EKU_OTHER) atls_buf_put(&v, "\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x03", 10); /* codeSigning */
        atls_derw_end(&v, s);
        w_ext(&tbs, OID_EKU, 0, &v);
    }
    if (g->n_dns || g->ip_len) {
        v.n = 0;
        s = atls_derw_begin(&v, 0x30);
        for (i = 0; i < g->n_dns; i++) atls_derw_put(&v, 0x82, g->dns[i], atls_strlen(g->dns[i]));
        if (g->ip_len) atls_derw_put(&v, 0x87, g->ip, g->ip_len);
        atls_derw_end(&v, s);
        w_ext(&tbs, OID_SAN, 0, &v);
    }
    v.n = 0;
    atls_derw_put(&v, 0x04, ski, 20);
    w_ext(&tbs, OID_SKI, 0, &v);
    if (g->issuer && g->issuer->ski.n) {
        v.n = 0;
        s = atls_derw_begin(&v, 0x30);
        atls_derw_put(&v, 0x80, g->issuer->ski.p, g->issuer->ski.n);
        atls_derw_end(&v, s);
        w_ext(&tbs, OID_AKI, 0, &v);
    }
    if (g->dup_ski) {
        v.n = 0;
        atls_derw_put(&v, 0x04, ski, 20);
        w_ext(&tbs, OID_SKI, 0, &v);
    }
    if (g->nc_dns) {
        size_t a, t2;
        v.n = 0;
        s = atls_derw_begin(&v, 0x30);
        a = atls_derw_begin(&v, g->nc_exclude ? 0xa1 : 0xa0);
        t2 = atls_derw_begin(&v, 0x30);
        atls_derw_put(&v, 0x82, g->nc_dns, atls_strlen(g->nc_dns));
        if (g->nc_minimum) atls_buf_put(&v, "\x80\x01\x01", 3);
        atls_derw_end(&v, t2), atls_derw_end(&v, a), atls_derw_end(&v, s);
        w_ext(&tbs, OID_NC, 1, &v);
    }
    if (g->ext_len) atls_buf_put(&tbs, g->ext, g->ext_len);
    if (g->critical_unknown) {
        v.n = 0;
        atls_buf_put(&v, "\x05\x00", 2);
        w_ext(&tbs, "\x06\x0a\x2b\x06\x01\x04\x01\x83\xb2\x23\x01\x01", 1, &v);
    }
    atls_derw_end(&tbs, ext);
    atls_derw_end(&tbs, ver);
    atls_derw_end(&tbs, t);
    if (tbs.oom || v.oom) {
        rc = ATLS_ERR_NOMEM;
        goto out;
    }
    cert = atls_derw_begin(&b, 0x30);
    atls_buf_put(&b, tbs.p, tbs.n);
    w_sigalg(&b, signer, g->sha1);
    if (signer == ATLS_KEY_ED25519) {
        atls_ed25519_sign(sig, tbs.p, tbs.n, spriv, spub);
        s = 64;
    } else {
        uint8_t h[32], rs[64];
        atls_sha256(tbs.p, tbs.n, h);
        if ((rc = atls_ecdsa_sign(ATLS_P256, rs, h, 32, spriv)) != 0) goto out;
        s = atls_ecdsa_sig_to_der(rs, 32, sig);
    }
    ext = atls_derw_begin(&b, 0x03);
    atls_buf_u8(&b, 0);
    atls_buf_put(&b, sig, s);
    atls_derw_end(&b, ext);
    atls_derw_end(&b, cert);
    if (b.oom) {
        rc = ATLS_ERR_NOMEM;
        goto out;
    }
    *der = b.p, *len = b.n;
    b.p = 0;
out:
    atls_buf_free(&b), atls_buf_free(&v), atls_buf_free(&tbs);
    return rc;
}

int atls_pkcs8_make(atls_buf *out, int key_type, const uint8_t *priv) {
    size_t s = atls_derw_begin(out, 0x30), a, o, e;
    atls_buf_put(out, "\x02\x01\x00", 3);
    a = atls_derw_begin(out, 0x30);
    if (key_type == ATLS_KEY_ED25519) {
        atls_buf_put(out, OID_ED25519, 5);
        atls_derw_end(out, a);
        o = atls_derw_begin(out, 0x04);
        atls_derw_put(out, 0x04, priv, 32);
        atls_derw_end(out, o);
    } else {
        uint8_t pub[65];
        int rc = atls_p256_public(pub, priv);
        if (rc) return rc;
        atls_buf_put(out, OID_EC_PUB, 9);
        atls_buf_put(out, OID_P256, 10);
        atls_derw_end(out, a);
        o = atls_derw_begin(out, 0x04);
        e = atls_derw_begin(out, 0x30);
        atls_buf_put(out, "\x02\x01\x01", 3);
        atls_derw_put(out, 0x04, priv, 32);
        a = atls_derw_begin(out, 0xa1);
        {
            size_t bs = atls_derw_begin(out, 0x03);
            atls_buf_u8(out, 0);
            atls_buf_put(out, pub, 65);
            atls_derw_end(out, bs);
        }
        atls_derw_end(out, a);
        atls_derw_end(out, e);
        atls_derw_end(out, o);
    }
    atls_derw_end(out, s);
    return out->oom ? ATLS_ERR_NOMEM : ATLS_OK;
}
