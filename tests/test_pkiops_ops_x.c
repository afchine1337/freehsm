/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pkiops_ops_x.c --- expert mode's operations through pkiops, with the
 * mechanism, its parameter and the templates typed as a person types them
 * (docs/fhsm-gui-expert-plan.md, stage 3).
 *
 * Known answers, from their sources, checked again with OpenSSL:
 *   (1) C_Digest, SHA-256 of "abc" (FIPS 180-2 B.1), single-part and in
 *       parts of one byte
 *   (2) AES-128-CBC and AES-128-CTR, SP 800-38A F.2.1 and F.5.1; CBC in parts
 *       of 5 bytes gives the same; decryption gives the plaintext back
 *   (3) AES-128-GCM, test case 4 of the GCM specification, through
 *       CK_GCM_PARAMS: ciphertext and tag; a changed tag is refused
 *   (4) HMAC-SHA-256, RFC 4231 test case 1: C_Sign; C_Verify, and its
 *       CKR_SIGNATURE_INVALID for another MAC
 *   (5) AES key wrap, RFC 3394 4.1: C_WrapKey; C_UnwrapKey with a template
 *       gives a key that encrypts as the original
 * And, where the answer is not fixed:
 *   (6) C_GenerateKeyPair from two templates, ECDSA P-256: sign, verify, in
 *       parts and whole
 *   (7) RSA-PSS with CK_RSA_PKCS_PSS_PARAMS from the mechanism's name; a
 *       verification with another salt length fails
 *   (8) C_DeriveKey, ECDH P-256 both ways, the peer's CKA_EC_POINT as typed:
 *       the two derived keys give the same HMAC
 *   (9) C_SignRecover and C_VerifyRecover with CKM_RSA_PKCS, when the module
 *       offers it; its refusal, when it does not
 *  (10) C_GenerateKey from a template; C_GenerateRandom
 *  (11) the call log: the calls, byte counts -- no plaintext, no key, no MAC
 * ========================================================================= */
#include "pkiops.h"
#include "p11_names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

#define SO_PIN   "So-Pin-Op5150"
#define USER_PIN "Us-Pin-Op8Rk2"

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

static void hex(const uint8_t *p, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) sprintf(out + 2 * i, "%02x", p[i]);
    out[2 * n] = '\0';
}

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) { unsigned v; sscanf(h, "%2x", &v); out[n++] = (uint8_t)v; }
    return n;
}

/* One operation; the output as hex in `res` (empty on failure, with E). */
static int run(enum pkiops_xop op, const char *mech, const char *params, pkiops_handle key,
               const uint8_t *in, size_t in_len, const uint8_t *sig, size_t sig_len,
               size_t chunk, uint8_t **out, size_t *out_len) {
    struct p11_mech m;
    char err[300];
    *out = NULL; *out_len = 0;
    if (p11_mech_parse(mech, params, &m, err, sizeof err)) { printf("    %s\n", err); return -1; }
    int rc = pkiops_x_crypt(S, op, &m, key, in, in_len, sig, sig_len, chunk, out, out_len, &E);
    p11_mech_free(&m);
    return rc;
}

static int run_hex(enum pkiops_xop op, const char *mech, const char *params, pkiops_handle key,
                   const uint8_t *in, size_t in_len, size_t chunk, char *res) {
    uint8_t *o = NULL; size_t n = 0;
    res[0] = '\0';
    int rc = run(op, mech, params, key, in, in_len, NULL, 0, chunk, &o, &n);
    if (rc) printf("    %s: %s", mech, E.msg);
    else hex(o, n, res);
    free(o);
    return rc;
}

static int tmpl(const char *text, struct p11_tmpl *t) {
    char err[300];
    if (p11_tmpl_parse(text, t, err, sizeof err)) { printf("    %s\n", err); return -1; }
    return 0;
}

static pkiops_handle create(const char *text) {
    struct p11_tmpl t;
    pkiops_handle h = 0;
    if (tmpl(text, &t)) return 0;
    if (pkiops_create(S, &t, &h, &E)) { printf("    create: %s", E.msg); h = 0; }
    p11_tmpl_free(&t);
    return h;
}

static int pair(const char *mech, const char *pub_text, const char *priv_text,
                pkiops_handle *pub, pkiops_handle *priv) {
    struct p11_mech m; struct p11_tmpl a, b; char err[300];
    if (p11_mech_parse(mech, NULL, &m, err, sizeof err) || tmpl(pub_text, &a)) return -1;
    if (tmpl(priv_text, &b)) { p11_tmpl_free(&a); return -1; }
    int rc = pkiops_x_generate_pair(S, &m, &a, &b, pub, priv, &E);
    if (rc) printf("    %s: %s", mech, E.msg);
    p11_mech_free(&m); p11_tmpl_free(&a); p11_tmpl_free(&b);
    return rc;
}

static int offered(pkiops_handle slot, unsigned long type) {
    struct pkiops_mechanism *rows = NULL; size_t n = 0;
    int found = 0;
    if (pkiops_mechanisms(slot, &rows, &n, &E) == 0)
        for (size_t i = 0; i < n; i++) if (rows[i].type == type) found = 1;
    free(rows);
    return found;
}

int main(void) {
    printf("pkiops: expert mode, operations\n\n");
    pkiops_set_call_log(collect, NULL);
    if (pkiops_load("./libfreehsm.so", &E)) { fprintf(stderr, "load: %s", E.msg); return 2; }
    struct pkiops_slot *sl = NULL; size_t ns = 0;
    if (pkiops_slots(&sl, &ns, &E) || ns == 0) { fprintf(stderr, "slots: %s", E.msg); return 2; }
    pkiops_handle slot = sl[0].id;
    free(sl);
    if (pkiops_token_init(slot, (const uint8_t *)SO_PIN, strlen(SO_PIN),
                          (const uint8_t *)USER_PIN, strlen(USER_PIN), "ops-x", &E)
        || pkiops_session_open(slot, 1, &S, &E)
        || pkiops_login(S, 1, (const uint8_t *)USER_PIN, strlen(USER_PIN), &E)) {
        fprintf(stderr, "setup: %s", E.msg); return 2;
    }
    char res[1024];
    uint8_t buf[256], *o = NULL, *o2 = NULL;
    size_t n, n2;

    /* (1) */
    const char *sha_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    ok(run_hex(PKIOPS_XOP_DIGEST, "CKM_SHA256", NULL, 0, (const uint8_t *)"abc", 3, 0, res) == 0
       && !strcmp(res, sha_abc), "C_Digest: SHA-256 of \"abc\"");
    ok(run_hex(PKIOPS_XOP_DIGEST, "SHA256", "", 0, (const uint8_t *)"abc", 3, 1, res) == 0
       && !strcmp(res, sha_abc), "  C_DigestUpdate by the byte, C_DigestFinal: the same");

    /* (2) */
    pkiops_handle aes = create("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_AES\nCKA_TOKEN = false\n"
                               "CKA_ENCRYPT = true\nCKA_DECRYPT = true\n"
                               "CKA_VALUE = 2b7e151628aed2a6abf7158809cf4f3c");
    ok(aes != 0, "the SP 800-38A key, created from a template");
    size_t pl = unhex("6bc1bee22e409f96e93d7e117393172a", buf);
    ok(run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_CBC", "iv = 000102030405060708090a0b0c0d0e0f", aes, buf, pl, 0, res) == 0
       && !strcmp(res, "7649abac8119b246cee98e9b12e9197d"), "AES-128-CBC: F.2.1");
    ok(run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_CBC", "iv = 000102030405060708090a0b0c0d0e0f", aes, buf, pl, 5, res) == 0
       && !strcmp(res, "7649abac8119b246cee98e9b12e9197d"), "  C_EncryptUpdate in parts of 5, C_EncryptFinal: the same");
    uint8_t ct[64]; size_t cl = unhex("7649abac8119b246cee98e9b12e9197d", ct);
    ok(run_hex(PKIOPS_XOP_DECRYPT, "CKM_AES_CBC", "iv = 000102030405060708090a0b0c0d0e0f", aes, ct, cl, 0, res) == 0
       && !strcmp(res, "6bc1bee22e409f96e93d7e117393172a"), "  C_Decrypt: the plaintext back");
    ok(run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_CTR", "cb = f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff", aes, buf, pl, 0, res) == 0
       && !strcmp(res, "874d6191b620e3261bef6864990db6ce"), "AES-128-CTR, CK_AES_CTR_PARAMS: F.5.1");

    /* (3) */
    pkiops_handle gk = create("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_AES\nCKA_TOKEN = false\n"
                              "CKA_ENCRYPT = true\nCKA_DECRYPT = true\n"
                              "CKA_VALUE = feffe9928665731c6d6a8f9467308308");
    const char *gcm_p = "iv = cafebabefacedbaddecaf888\naad = feedfacedeadbeeffeedfacedeadbeefabaddad2";
    uint8_t gp[128];
    size_t gpl = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39", gp);
    const char *gcm_ct = "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                         "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
                         "5bc94fbc3221a5db94fae95ae7121a47";
    ok(gk && run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_GCM", gcm_p, gk, gp, gpl, 0, res) == 0
       && !strcmp(res, gcm_ct), "AES-128-GCM, CK_GCM_PARAMS: test case 4, ciphertext and tag");
    uint8_t gc[128]; size_t gcl = unhex(gcm_ct, gc);
    char want[256]; hex(gp, gpl, want);
    ok(run_hex(PKIOPS_XOP_DECRYPT, "CKM_AES_GCM", gcm_p, gk, gc, gcl, 0, res) == 0 && !strcmp(res, want),
       "  decrypted, the plaintext back");
    gc[gcl - 1] ^= 1;
    ok(run(PKIOPS_XOP_DECRYPT, "CKM_AES_GCM", gcm_p, gk, gc, gcl, NULL, 0, 0, &o, &n) != 0 && !o,
       "  a changed tag is refused, and nothing comes out");

    /* (4) */
    pkiops_handle hk = create("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_GENERIC_SECRET\n"
                              "CKA_TOKEN = false\nCKA_SIGN = true\nCKA_VERIFY = true\n"
                              "CKA_VALUE = 0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    const char *mac = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    ok(hk && run_hex(PKIOPS_XOP_SIGN, "CKM_SHA256_HMAC", NULL, hk, (const uint8_t *)"Hi There", 8, 0, res) == 0
       && !strcmp(res, mac), "HMAC-SHA-256, C_Sign: RFC 4231 case 1");
    uint8_t mb[32]; unhex(mac, mb);
    ok(run(PKIOPS_XOP_VERIFY, "CKM_SHA256_HMAC", NULL, hk, (const uint8_t *)"Hi There", 8, mb, 32, 0, &o, &n) == 0,
       "  C_Verify: valid");
    mb[0] ^= 1;
    ok(run(PKIOPS_XOP_VERIFY, "CKM_SHA256_HMAC", NULL, hk, (const uint8_t *)"Hi There", 8, mb, 32, 0, &o, &n) != 0
       && strstr(E.msg, "C_Verify failed: CKR_SIGNATURE_INVALID"), "  another MAC: C_Verify's CKR_SIGNATURE_INVALID");
    mb[0] ^= 1;
    ok(run(PKIOPS_XOP_VERIFY, "CKM_SHA256_HMAC", NULL, hk, (const uint8_t *)"Hi There", 8, mb, 32, 3, &o, &n) == 0,
       "  C_VerifyUpdate in parts, C_VerifyFinal: valid");

    /* (5) */
    pkiops_handle kek = create("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_AES\nCKA_TOKEN = false\n"
                               "CKA_WRAP = true\nCKA_UNWRAP = true\n"
                               "CKA_VALUE = 000102030405060708090a0b0c0d0e0f");
    pkiops_handle kd = create("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_AES\nCKA_TOKEN = false\n"
                              "CKA_ENCRYPT = true\nCKA_EXTRACTABLE = true\n"
                              "CKA_VALUE = 00112233445566778899aabbccddeeff");
    struct p11_mech kw;
    char err[300];
    int wrc = p11_mech_parse("CKM_AES_KEY_WRAP", "", &kw, err, sizeof err);
    ok(kek && kd && wrc == 0 && pkiops_x_wrap(S, &kw, kek, kd, &o, &n, &E) == 0
       && (hex(o, n, res), !strcmp(res, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5")),
       "C_WrapKey, CKM_AES_KEY_WRAP: RFC 3394 4.1");
    struct p11_tmpl ut;
    pkiops_handle uk = 0;
    ok(o && tmpl("CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_AES\nCKA_TOKEN = false\nCKA_ENCRYPT = true", &ut) == 0
       && pkiops_x_unwrap(S, &kw, kek, o, n, &ut, &uk, &E) == 0 && uk != 0,
       "  C_UnwrapKey with a template");
    p11_tmpl_free(&ut);
    free(o); o = NULL;
    char r1[256], r2[256];          /* an HMAC-SHA-256 is 64 hex digits and a NUL */
    ok(uk && run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_ECB", NULL, kd, buf, 16, 0, r1) == 0
       && run_hex(PKIOPS_XOP_ENCRYPT, "CKM_AES_ECB", NULL, uk, buf, 16, 0, r2) == 0 && !strcmp(r1, r2),
       "  the unwrapped key encrypts as the original");
    p11_mech_free(&kw);

    /* (6) */
    pkiops_handle ep = 0, ev = 0;
    ok(pair("CKM_EC_KEY_PAIR_GEN", "CKA_EC_PARAMS = P-256\nCKA_VERIFY = true\nCKA_TOKEN = false",
            "CKA_SIGN = true\nCKA_TOKEN = false", &ep, &ev) == 0, "C_GenerateKeyPair from two templates: P-256");
    const uint8_t *msg = (const uint8_t *)"the quick brown fox";
    ok(run(PKIOPS_XOP_SIGN, "CKM_ECDSA_SHA256", NULL, ev, msg, 19, NULL, 0, 4, &o, &n) == 0 && n == 64
       && run(PKIOPS_XOP_VERIFY, "CKM_ECDSA_SHA256", NULL, ep, msg, 19, o, n, 0, &o2, &n2) == 0,
       "  signed in parts, verified whole");
    free(o); o = NULL;

    /* (7) */
    pkiops_handle rp = 0, rv_ = 0;
    ok(pair("CKM_RSA_PKCS_KEY_PAIR_GEN",
            "CKA_MODULUS_BITS = 2048\nCKA_PUBLIC_EXPONENT = 010001\nCKA_VERIFY = true\n"
            "CKA_VERIFY_RECOVER = true\nCKA_TOKEN = false",
            "CKA_SIGN = true\nCKA_SIGN_RECOVER = true\nCKA_TOKEN = false", &rp, &rv_) == 0,
       "  and RSA-2048");
    ok(run(PKIOPS_XOP_SIGN, "CKM_SHA256_RSA_PKCS_PSS", NULL, rv_, msg, 19, NULL, 0, 0, &o, &n) == 0 && n == 256
       && run(PKIOPS_XOP_VERIFY, "CKM_SHA256_RSA_PKCS_PSS", NULL, rp, msg, 19, o, n, 0, &o2, &n2) == 0,
       "RSA-PSS, CK_RSA_PKCS_PSS_PARAMS from the name: signed, verified");
    ok(o && run(PKIOPS_XOP_VERIFY, "CKM_SHA256_RSA_PKCS_PSS", "salt_len = 0", rp, msg, 19, o, n, 0, &o2, &n2) != 0
       && strstr(E.msg, "CKR_SIGNATURE_INVALID"), "  verified with another salt length: invalid");
    free(o); o = NULL;

    /* (8) */
    pkiops_handle ap = 0, av = 0, bp = 0, bv = 0;
    ok(pair("CKM_EC_KEY_PAIR_GEN", "CKA_EC_PARAMS = P-256\nCKA_TOKEN = false", "CKA_DERIVE = true\nCKA_TOKEN = false", &ap, &av) == 0
       && pair("CKM_EC_KEY_PAIR_GEN", "CKA_EC_PARAMS = P-256\nCKA_TOKEN = false", "CKA_DERIVE = true\nCKA_TOKEN = false", &bp, &bv) == 0,
       "two P-256 pairs, for C_DeriveKey");
    unsigned long point_type = 0x181;   /* CKA_EC_POINT */
    struct pkiops_attrval *pa = NULL, *pb = NULL;
    pkiops_handle ka = 0, kb = 0;
    if (pkiops_attr_read(S, ap, &point_type, 1, &pa, &E) == 0 && pkiops_attr_read(S, bp, &point_type, 1, &pb, &E) == 0
        && pa[0].len && pb[0].len) {
        const char *dt = "CKA_CLASS = CKO_SECRET_KEY\nCKA_KEY_TYPE = CKK_GENERIC_SECRET\nCKA_VALUE_LEN = 32\n"
                         "CKA_SIGN = true\nCKA_TOKEN = false";
        char params[600], ph[300];
        struct p11_tmpl t;
        struct p11_mech m;
        for (int side = 0; side < 2; side++) {
            const struct pkiops_attrval *peer = side ? pa : pb;
            hex(peer->value, peer->len, ph);
            snprintf(params, sizeof params, "public = hex:%s\nkdf = CKD_NULL", ph);
            if (p11_mech_parse("CKM_ECDH1_DERIVE", params, &m, err, sizeof err) || tmpl(dt, &t)) continue;
            if (pkiops_x_derive(S, &m, side ? bv : av, &t, side ? &kb : &ka, &E)) printf("    derive: %s", E.msg);
            p11_mech_free(&m);
            p11_tmpl_free(&t);
        }
    }
    pkiops_attrvals_free(pa, 1); pkiops_attrvals_free(pb, 1);
    ok(ka && kb && run_hex(PKIOPS_XOP_SIGN, "CKM_SHA256_HMAC", NULL, ka, msg, 19, 0, r1) == 0
       && run_hex(PKIOPS_XOP_SIGN, "CKM_SHA256_HMAC", NULL, kb, msg, 19, 0, r2) == 0 && !strcmp(r1, r2),
       "C_DeriveKey, ECDH both ways from the typed points: the same secret");

    /* (9) */
    if (offered(slot, 0x1UL /* CKM_RSA_PKCS */)) {
        int good = run(PKIOPS_XOP_SIGN_RECOVER, "CKM_RSA_PKCS", NULL, rv_, msg, 19, NULL, 0, 0, &o, &n) == 0
                && n == 256
                && run(PKIOPS_XOP_VERIFY_RECOVER, "CKM_RSA_PKCS", NULL, rp, NULL, 0, o, n, 0, &o2, &n2) == 0
                && n2 == 19 && !memcmp(o2, msg, 19);
        ok(good, "C_SignRecover, C_VerifyRecover: the data back");
        free(o); free(o2); o = o2 = NULL;
    } else {
        ok(run(PKIOPS_XOP_SIGN_RECOVER, "CKM_RSA_PKCS", NULL, rv_, msg, 19, NULL, 0, 0, &o, &n) != 0
           && strstr(E.msg, "C_SignRecoverInit failed"), "C_SignRecoverInit refused, CKM_RSA_PKCS not offered here");
    }
    ok(run(PKIOPS_XOP_SIGN_RECOVER, "CKM_RSA_PKCS", NULL, rv_, msg, 19, NULL, 0, 4, &o, &n) != 0
       && strstr(E.msg, "no multi-part form"), "  recovery in parts is refused before the module is asked");

    /* (10) */
    struct p11_mech gm; struct p11_tmpl gt; pkiops_handle nk = 0;
    ok(p11_mech_parse("CKM_AES_KEY_GEN", NULL, &gm, err, sizeof err) == 0
       && tmpl("CKA_VALUE_LEN = 32\nCKA_ENCRYPT = true\nCKA_DECRYPT = true\nCKA_TOKEN = false", &gt) == 0
       && pkiops_x_generate_key(S, &gm, &gt, &nk, &E) == 0 && nk != 0, "C_GenerateKey from a template: AES-256");
    p11_mech_free(&gm); p11_tmpl_free(&gt);
    ok(nk && run(PKIOPS_XOP_ENCRYPT, "CKM_AES_GCM", "iv = 000102030405060708090a0b", nk, msg, 19, NULL, 0, 0, &o, &n) == 0
       && n == 35 && run(PKIOPS_XOP_DECRYPT, "CKM_AES_GCM", "iv = 000102030405060708090a0b", nk, o, n, NULL, 0, 0, &o2, &n2) == 0
       && n2 == 19 && !memcmp(o2, msg, 19), "  and it encrypts and decrypts");
    free(o); free(o2); o = o2 = NULL;
    ok(pkiops_x_random(S, 32, &o, &E) == 0 && pkiops_x_random(S, 32, &o2, &E) == 0 && memcmp(o, o2, 32),
       "C_GenerateRandom: 32 bytes, twice, not the same");
    free(o); free(o2); o = o2 = NULL;

    /* (11) */
    ok(log_has("C_DigestUpdate") && log_has("C_EncryptUpdate") && log_has("C_EncryptFinal")
       && log_has("C_Verify ") && log_has("C_VerifyUpdate") && log_has("C_WrapKey") && log_has("C_UnwrapKey")
       && log_has("C_DeriveKey") && log_has("C_GenerateRandom"), "the call log names the calls");
    ok(!log_has("6bc1bee2") && !log_has("7649abac") && !log_has("2b7e1516") && !log_has("Hi There")
       && !log_has("b0344c61") && !log_has("1fa68b0a") && !log_has("00112233") && !log_has("cafebabe")
       && !log_has(USER_PIN), "  and holds no plaintext, ciphertext, key, MAC, IV or PIN");

    pkiops_session_close(S);
    pkiops_unload();
    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
