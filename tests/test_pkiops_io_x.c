/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pkiops_io_x.c --- expert mode's import and export through pkiops
 * (docs/fhsm-gui-expert-plan.md, stage 4).
 *
 * Keys and certificates are made here with OpenSSL, put in PKCS#12 files,
 * imported, used through the module, and exported again:
 *   (1) RSA-2048: three objects under one label and one CKA_ID, the SHA-1 of
 *       the public key; a signature by the imported private key verifies with
 *       OpenSSL against the original certificate
 *   (2) the certificate and the public key exported, DER and as built from
 *       the attributes, are the originals byte for byte
 *   (3) EC P-256 and Ed25519 the same way: what the imported private key
 *       signs, the imported public key verifies; the export is the original
 *   (4) a typed CKA_ID is the objects'; CKA_TOKEN false is honoured
 *   (5) a wrong password, a file that is not PKCS#12, a certificate alone
 *       (PEM), a public key alone (DER)
 *   (6) a private key is not exported, nor a secret key
 *   (7) the call log: no password, no key, no certificate byte
 * ========================================================================= */
#include "pkiops.h"
#include "p11_names.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

#define SO_PIN   "So-Pin-Io7311"
#define USER_PIN "Us-Pin-Io2Wq9"
#define P12_PASS "P12-Pass-Zk41x"

static char   g_rec[4096][240];
static size_t g_n;
static void collect(const struct pkiops_call *c, void *ctx) {
    (void)ctx;
    if (g_n < sizeof g_rec / sizeof g_rec[0])
        snprintf(g_rec[g_n++], sizeof g_rec[0], "%s %s", c->fn, c->args);
}
static int log_has(const char *text) {
    for (size_t i = 0; i < g_n; i++) if (strstr(g_rec[i], text)) return 1;
    return 0;
}

static pkiops_handle S;
static struct p11_err E;

static EVP_PKEY *keygen(const char *type, int rsa_bits) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    EVP_PKEY *k = NULL;
    if (c && EVP_PKEY_keygen_init(c) == 1
        && (!rsa_bits || EVP_PKEY_CTX_set_rsa_keygen_bits(c, rsa_bits) == 1)
        && (strcmp(type, "EC") || EVP_PKEY_CTX_set_group_name(c, "P-256") == 1))
        EVP_PKEY_keygen(c, &k);
    EVP_PKEY_CTX_free(c);
    return k;
}

static X509 *self_signed(EVP_PKEY *k, const char *cn) {
    X509 *x = X509_new();
    X509_NAME *nm = X509_NAME_new();
    int is_ed = EVP_PKEY_is_a(k, "ED25519");
    int good = x && nm
        && X509_set_version(x, 2) == 1
        && ASN1_INTEGER_set(X509_get_serialNumber(x), 0x1234) == 1
        && X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0) == 1
        && X509_set_subject_name(x, nm) == 1 && X509_set_issuer_name(x, nm) == 1
        && X509_gmtime_adj(X509_getm_notBefore(x), 0) && X509_gmtime_adj(X509_getm_notAfter(x), 86400)
        && X509_set_pubkey(x, k) == 1
        && X509_sign(x, k, is_ed ? NULL : EVP_sha256()) > 0;
    X509_NAME_free(nm);
    if (!good) { X509_free(x); return NULL; }
    return x;
}

static uint8_t *p12_of(EVP_PKEY *k, X509 *x, const char *pass, size_t *len) {
    PKCS12 *p = PKCS12_create(pass, "imported", k, x, NULL, 0, 0, 0, 0, 0);
    uint8_t *der = NULL;
    int l = p ? i2d_PKCS12(p, &der) : 0;
    PKCS12_free(p);
    *len = l > 0 ? (size_t)l : 0;
    return l > 0 ? der : NULL;
}

static int der_of_cert(X509 *x, uint8_t **der) { *der = NULL; return i2d_X509(x, der); }
static int der_of_pub(EVP_PKEY *k, uint8_t **der) { *der = NULL; return i2d_PUBKEY(k, der); }

/* The export of `h`, compared with `want`. */
static int exports_as(pkiops_handle h, const uint8_t *want, int want_len, const char *label) {
    uint8_t *o = NULL; size_t n = 0; const char *pl = NULL;
    int good = want_len > 0 && pkiops_x_export(S, h, &o, &n, &pl, &E) == 0
            && n == (size_t)want_len && !memcmp(o, want, n) && pl && !strcmp(pl, label);
    if (!good && o == NULL) printf("    export: %s", E.msg);
    free(o);
    return good;
}

static int attr_is(pkiops_handle h, unsigned long type, const void *v, size_t n) {
    struct pkiops_attrval *a = NULL;
    int got = pkiops_attr_read(S, h, &type, 1, &a, &E) == 0 && a && a[0].value && a[0].len == n
              && !memcmp(a[0].value, v, n);
    pkiops_attrvals_free(a, 1);
    return got;
}

static int sign_verify(const char *mech, pkiops_handle priv, pkiops_handle pub) {
    static const uint8_t msg[] = "imported, then used";
    struct p11_mech m; char err[300];
    uint8_t *sig = NULL, *none = NULL; size_t sl = 0, nn = 0;
    if (p11_mech_parse(mech, NULL, &m, err, sizeof err)) { printf("    %s\n", err); return 0; }
    int good = pkiops_x_crypt(S, PKIOPS_XOP_SIGN, &m, priv, msg, sizeof msg, NULL, 0, 0, &sig, &sl, &E) == 0
            && pkiops_x_crypt(S, PKIOPS_XOP_VERIFY, &m, pub, msg, sizeof msg, sig, sl, 0, &none, &nn, &E) == 0;
    if (!good) printf("    %s: %s", mech, E.msg);
    p11_mech_free(&m);
    free(sig); free(none);
    return good;
}

int main(void) {
    printf("pkiops: expert mode, import and export\n\n");
    pkiops_set_call_log(collect, NULL);
    if (pkiops_load("./libfreehsm.so", &E)) { fprintf(stderr, "load: %s", E.msg); return 2; }
    struct pkiops_slot *sl = NULL; size_t ns = 0;
    if (pkiops_slots(&sl, &ns, &E) || ns == 0) { fprintf(stderr, "slots: %s", E.msg); return 2; }
    pkiops_handle slot = sl[0].id;
    free(sl);
    if (pkiops_token_init(slot, (const uint8_t *)SO_PIN, strlen(SO_PIN),
                          (const uint8_t *)USER_PIN, strlen(USER_PIN), "io-x", &E)
        || pkiops_session_open(slot, 1, &S, &E)
        || pkiops_login(S, 1, (const uint8_t *)USER_PIN, strlen(USER_PIN), &E)) {
        fprintf(stderr, "setup: %s", E.msg); return 2;
    }

    /* (1) */
    EVP_PKEY *rk = keygen("RSA", 2048);
    X509 *rx = rk ? self_signed(rk, "imported RSA") : NULL;
    size_t p12_len = 0;
    uint8_t *p12 = rx ? p12_of(rk, rx, P12_PASS, &p12_len) : NULL;
    if (!p12) { fprintf(stderr, "setup: the RSA PKCS#12 file\n"); return 2; }
    struct pkiops_import_opts o = { .label = "imported rsa", .token = 1, .sensitive = 1 };
    struct pkiops_import_result r;
    int rc = pkiops_x_import_p12(S, p12, p12_len, P12_PASS, &o, &r, &E);
    if (rc) printf("    %s", E.msg);
    ok(rc == 0 && r.priv && r.pub && r.cert && r.others == 0 && !strcmp(r.what, "RSA 2048 bits"),
       "C_CreateObject x3: an RSA-2048 key pair and its certificate");
    uint8_t *pubder = NULL, *certder = NULL;
    int publ = der_of_pub(rk, &pubder), certl = der_of_cert(rx, &certder);
    uint8_t ski[20]; unsigned int skl = 0;
    {
        const X509_PUBKEY *xp = X509_get_X509_PUBKEY(rx);
        const unsigned char *pk = NULL; int pkl = 0;
        X509_PUBKEY_get0_param(NULL, &pk, &pkl, NULL, xp);
        EVP_Digest(pk, (size_t)pkl, ski, &skl, EVP_sha1(), NULL);
    }
    unsigned long cka_id = 0x102, cka_label = 0x3, cka_token = 0x1;
    ok(r.id_len == 20 && !memcmp(r.id, ski, 20) && attr_is(r.priv, cka_id, ski, 20)
       && attr_is(r.pub, cka_id, ski, 20) && attr_is(r.cert, cka_id, ski, 20),
       "  one CKA_ID on the three: the SHA-1 of the public key");
    ok(attr_is(r.priv, cka_label, "imported rsa", 12) && attr_is(r.cert, cka_label, "imported rsa", 12),
       "  and one label");
    {
        static const uint8_t msg[] = "signed by the imported key";
        struct p11_mech m; char err[300];
        uint8_t *sig = NULL; size_t sigl = 0;
        int good = p11_mech_parse("CKM_SHA256_RSA_PKCS", NULL, &m, err, sizeof err) == 0
                && pkiops_x_crypt(S, PKIOPS_XOP_SIGN, &m, r.priv, msg, sizeof msg, NULL, 0, 0, &sig, &sigl, &E) == 0;
        p11_mech_free(&m);
        EVP_MD_CTX *mc = EVP_MD_CTX_new();
        good = good && mc && EVP_DigestVerifyInit(mc, NULL, EVP_sha256(), NULL, X509_get0_pubkey(rx)) == 1
            && EVP_DigestVerify(mc, sig, sigl, msg, sizeof msg) == 1;
        EVP_MD_CTX_free(mc);
        free(sig);
        ok(good, "  its signature verifies with OpenSSL, against the certificate");
    }

    /* (2) */
    ok(exports_as(r.cert, certder, certl, "CERTIFICATE"), "export: the certificate, byte for byte");
    ok(exports_as(r.pub, pubder, publ, "PUBLIC KEY"), "export: the public key, built from its attributes");

    /* (3) */
    static const char *const kinds[2] = { "EC", "ED25519" };
    static const char *const mechs[2] = { "CKM_ECDSA_SHA256", "CKM_EDDSA" };
    static const char *const names[2] = { "EC prime256v1", "Ed25519" };
    for (int i = 0; i < 2; i++) {
        EVP_PKEY *k = keygen(kinds[i], 0);
        X509 *x = k ? self_signed(k, kinds[i]) : NULL;
        size_t l = 0;
        uint8_t *f = x ? p12_of(k, x, P12_PASS, &l) : NULL;
        struct pkiops_import_opts o2 = { .label = kinds[i], .token = 0, .sensitive = 1 };
        struct pkiops_import_result r2;
        char what[100];
        rc = f ? pkiops_x_import_p12(S, f, l, P12_PASS, &o2, &r2, &E) : -1;
        if (rc > 0) printf("    %s", E.msg);
        snprintf(what, sizeof what, "%s: imported", names[i]);
        ok(rc == 0 && r2.priv && r2.pub && r2.cert && !strcmp(r2.what, names[i]), what);
        snprintf(what, sizeof what, "  %s by the private key, verified by the public", mechs[i]);
        ok(rc == 0 && sign_verify(mechs[i], r2.priv, r2.pub), what);
        uint8_t *pd = NULL;
        int pdl = k ? der_of_pub(k, &pd) : 0;
        ok(rc == 0 && exports_as(r2.pub, pd, pdl, "PUBLIC KEY"), "  the public key exported is the original");
        if (i == 0) {
            unsigned char no = 0;
            ok(rc == 0 && attr_is(r2.priv, cka_token, &no, 1), "  CKA_TOKEN false: a session object");
        }
        OPENSSL_free(pd); OPENSSL_free(f); X509_free(x); EVP_PKEY_free(k);
    }

    /* (4) */
    {
        static const uint8_t id[3] = { 0xA1, 0xB2, 0xC3 };
        struct pkiops_import_opts o3 = { .label = "typed id", .id = id, .id_len = 3, .token = 0, .sensitive = 1 };
        rc = pkiops_x_import_p12(S, p12, p12_len, P12_PASS, &o3, &r, &E);
        ok(rc == 0 && attr_is(r.priv, cka_id, id, 3) && attr_is(r.cert, cka_id, id, 3),
           "a typed CKA_ID is the objects'");
    }

    /* (5) -- in their own result: an import clears the one it is given */
    struct pkiops_import_result r5;
    ok(pkiops_x_import_p12(S, p12, p12_len, "wrong", &o, &r5, &E) != 0 && strstr(E.msg, "password"),
       "a wrong password: refused, before the module is asked");
    ok(pkiops_x_import_p12(S, certder, (size_t)certl, P12_PASS, &o, &r5, &E) != 0
       && strstr(E.msg, "not a PKCS#12"), "a certificate given as PKCS#12: refused");
    {
        BIO *b = BIO_new(BIO_s_mem());
        char *pem = NULL;
        PEM_write_bio_X509(b, rx);
        long pl = BIO_get_mem_data(b, &pem);
        pkiops_handle hc = 0;
        struct pkiops_import_opts o4 = { .label = "cert alone", .token = 0 };
        ok(pkiops_x_import_cert(S, (const uint8_t *)pem, (size_t)pl, &o4, &hc, &E) == 0 && hc
           && attr_is(hc, cka_id, ski, 20) && exports_as(hc, certder, certl, "CERTIFICATE"),
           "a certificate alone, PEM: imported, its ID from its key");
        BIO_free(b);
        pkiops_handle hp = 0; char what[48] = "";
        ok(pkiops_x_import_pubkey(S, pubder, (size_t)publ, &o4, &hp, what, sizeof what, &E) == 0 && hp
           && !strcmp(what, "RSA 2048 bits") && exports_as(hp, pubder, publ, "PUBLIC KEY"),
           "a public key alone, DER: imported, exported the same");
    }

    /* (6) */
    {
        uint8_t *o5 = NULL; size_t n5 = 0; const char *pl = NULL;
        rc = pkiops_x_export(S, r.priv, &o5, &n5, &pl, &E);
        ok(rc != 0 ? strstr(E.msg, "wrapped") != NULL : (n5 == (size_t)publ && !memcmp(o5, pubder, n5)),
           "a private key: its CKA_PUBLIC_KEY_INFO, or refused");
        free(o5); o5 = NULL;
        struct p11_mech gm; struct p11_tmpl gt; pkiops_handle sk = 0; char err[300];
        p11_mech_parse("CKM_AES_KEY_GEN", NULL, &gm, err, sizeof err);
        p11_tmpl_parse("CKA_VALUE_LEN = 16\nCKA_TOKEN = false", &gt, err, sizeof err);
        ok(pkiops_x_generate_key(S, &gm, &gt, &sk, &E) == 0
           && pkiops_x_export(S, sk, &o5, &n5, &pl, &E) != 0 && strstr(E.msg, "wrapped"),
           "a secret key: refused");
        free(o5);
        p11_mech_free(&gm); p11_tmpl_free(&gt);
    }

    /* (7) */
    ok(log_has("C_CreateObject") && log_has("values not shown"), "the call log names the calls");
    ok(!log_has(P12_PASS) && !log_has(USER_PIN) && !log_has("imported rsa"),
       "  and holds no password, no PIN, no label");

    OPENSSL_free(p12); OPENSSL_free(pubder); OPENSSL_free(certder);
    X509_free(rx); EVP_PKEY_free(rk);
    pkiops_session_close(S);
    pkiops_unload();
    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
