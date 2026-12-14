/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pkiops_objects_x.c --- expert mode's object calls through pkiops,
 * with templates as a person types them (docs/fhsm-gui-expert-plan.md,
 * stage 2).
 *
 *   (1) C_CreateObject from a typed template: a certificate, its DER given
 *       as hex
 *   (2) pkiops_find: by class, by label, every object, and up to a limit
 *   (3) pkiops_attr_read_all on the certificate: class and subject decoded,
 *       its value read (a certificate's value is not a secret), and an
 *       attribute it does not have marked CKR_ATTRIBUTE_TYPE_INVALID
 *   (4) on a sensitive AES key: CKA_VALUE not asked for unless secrets are
 *       wanted, and refused by the module when they are
 *   (5) C_SetAttributeValue renames the certificate; C_CopyObject copies the
 *       key under another label; C_DestroyObject removes the copy
 *   (6) C_GetObjectSize answers for the certificate
 *   (7) a handle that is gone is refused by name, CKR_OBJECT_HANDLE_INVALID
 *   (8) the call log names the calls and the attribute types, and holds no
 *       value: not the new label, not a byte of the certificate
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

#define SO_PIN   "So-Pin-Ob4422"
#define USER_PIN "Us-Pin-Ob7Mq1"

static char   g_rec[1024][200];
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

static const struct pkiops_attrval *attr(const struct pkiops_attrval *v, size_t n,
                                         unsigned long type) {
    for (size_t i = 0; i < n; i++) if (v[i].type == type) return &v[i];
    return NULL;
}

static size_t found(pkiops_handle s, const char *tmpl_text, size_t max) {
    struct p11_tmpl t;
    char err[200];
    struct p11_err e;
    if (p11_tmpl_parse(tmpl_text, &t, err, sizeof err)) { printf("    %s\n", err); return 9999; }
    pkiops_handle *h = NULL; size_t n = 0;
    int rc = pkiops_find(s, &t, max, &h, &n, &e);
    p11_tmpl_free(&t);
    free(h);
    return rc ? 9998 : n;
}

static int parse(const char *text, struct p11_tmpl *t) {
    char err[200];
    if (p11_tmpl_parse(text, t, err, sizeof err)) { printf("    %s\n", err); return -1; }
    return 0;
}

#define CKA_CLASS_   0x000UL
#define CKA_LABEL_   0x003UL
#define CKA_VALUE_   0x011UL
#define CKA_SUBJECT_ 0x101UL
#define CKA_SENSITIVE_ 0x103UL
#define CKA_MODULUS_ 0x120UL
#define CKR_ATTRIBUTE_SENSITIVE_    0x011UL
#define CKR_ATTRIBUTE_TYPE_INVALID_ 0x012UL

int main(void) {
    struct p11_err e;
    printf("pkiops: expert mode, objects\n\n");

    pkiops_set_call_log(collect, NULL);
    if (pkiops_load("./libfreehsm.so", &e)) { fprintf(stderr, "load: %s", e.msg); return 2; }
    struct pkiops_slot *sl = NULL; size_t ns = 0;
    if (pkiops_slots(&sl, &ns, &e) || ns == 0) { fprintf(stderr, "slots: %s", e.msg); return 2; }
    pkiops_handle slot = sl[0].id;
    free(sl);
    if (pkiops_token_init(slot, (const uint8_t *)SO_PIN, strlen(SO_PIN),
                          (const uint8_t *)USER_PIN, strlen(USER_PIN), "objects-x", &e)) {
        fprintf(stderr, "token init: %s", e.msg); return 2;
    }
    pkiops_handle s = 0;
    if (pkiops_session_open(slot, 1, &s, &e)
        || pkiops_login(s, 1, (const uint8_t *)USER_PIN, strlen(USER_PIN), &e)) {
        fprintf(stderr, "login: %s", e.msg); return 2;
    }
    pkiops_handle pub = 0, priv = 0, aes = 0;
    static uint8_t der[8192]; size_t dl = sizeof der;
    if (pkiops_keygen_alg(s, "pair-x", PKIOPS_ALG_ECDSA_P256, &pub, &priv, &e)
        || pkiops_root(s, "pair-x", "/CN=expert objects", 1, 30, der, &dl, &e)
        || pkiops_keygen_secret(s, "aes-x", PKIOPS_SKEY_AES256, &aes, &e)) {
        fprintf(stderr, "setup: %s", e.msg); return 2;
    }

    /* What the token holds before: the module may keep objects of its own. */
    size_t before = found(s, "", 0);

    /* (1) */
    size_t cap = 200 + 2 * dl;
    char *text = malloc(cap);
    if (!text) return 2;
    int w = snprintf(text, cap, "CKA_CLASS = CKO_CERTIFICATE\nCKA_CERTIFICATE_TYPE = CKC_X_509\n"
                     "CKA_TOKEN = true\nCKA_LABEL = cert-x\nCKA_ID = a1b2c3\nCKA_VALUE = hex:");
    for (size_t i = 0; i < dl && w > 0; i++) w += snprintf(text + w, cap - (size_t)w, "%02x", der[i]);
    struct p11_tmpl t;
    pkiops_handle cert = 0;
    ok(parse(text, &t) == 0 && pkiops_create(s, &t, &cert, &e) == 0 && cert != 0,
       "C_CreateObject: a certificate from a typed template");
    p11_tmpl_free(&t);
    free(text);

    /* (2) */
    ok(found(s, "CKA_CLASS = CKO_CERTIFICATE", 0) == 1, "found by class: the one certificate");
    ok(found(s, "CKA_LABEL = pair-x", 0) == 2, "found by label: both halves of the pair");
    ok(before >= 3 && before < 9000 && found(s, "", 0) == before + 1,
       "an empty template finds every object, the new one included");
    ok(found(s, "", 1) == 1, "and a limit stops the search");
    ok(found(s, "CKA_LABEL = nothing here", 0) == 0, "a template nothing matches finds nothing");

    /* (3) */
    struct pkiops_attrval *v = NULL; size_t nv = 0;
    ok(pkiops_attr_read_all(s, cert, 0, &v, &nv, &e) == 0 && nv > 50,
       "every attribute of the certificate, one by one");
    char shown[512];
    const struct pkiops_attrval *a = attr(v, nv, CKA_CLASS_);
    ok(a && a->rv == 0 && !strcmp(p11_attr_text(a->type, a->value, a->len, shown, sizeof shown),
                                  "CKO_CERTIFICATE"), "  CKA_CLASS: CKO_CERTIFICATE");
    a = attr(v, nv, CKA_SUBJECT_);
    ok(a && a->rv == 0 && strstr(p11_attr_text(a->type, a->value, a->len, shown, sizeof shown),
                                 "CN=expert objects"), "  CKA_SUBJECT, decoded");
    a = attr(v, nv, CKA_VALUE_);
    ok(a && a->rv == 0 && a->len == dl && !memcmp(a->value, der, dl),
       "  CKA_VALUE, read: a certificate's value is not a secret");
    a = attr(v, nv, CKA_MODULUS_);
    ok(a && a->rv == CKR_ATTRIBUTE_TYPE_INVALID_, "  CKA_MODULUS: CKR_ATTRIBUTE_TYPE_INVALID");
    pkiops_attrvals_free(v, nv);

    /* (4) */
    ok(pkiops_attr_read_all(s, aes, 0, &v, &nv, &e) == 0
       && (a = attr(v, nv, CKA_VALUE_)) && a->rv == PKIOPS_ATTR_NOT_READ,
       "a key's CKA_VALUE is not asked for unless secrets are wanted");
    a = attr(v, nv, CKA_SENSITIVE_);
    ok(a && a->rv == 0 && a->len == 1 && a->value[0] == 1, "  and it is CKA_SENSITIVE");
    pkiops_attrvals_free(v, nv);
    ok(pkiops_attr_read_all(s, aes, 1, &v, &nv, &e) == 0
       && (a = attr(v, nv, CKA_VALUE_)) && a->rv == CKR_ATTRIBUTE_SENSITIVE_ && !a->value,
       "asked for, the module refuses it: CKR_ATTRIBUTE_SENSITIVE");
    pkiops_attrvals_free(v, nv);

    /* (5) */
    ok(parse("CKA_LABEL = renamed-x", &t) == 0 && pkiops_attr_set(s, cert, &t, &e) == 0,
       "C_SetAttributeValue: the certificate renamed");
    p11_tmpl_free(&t);
    unsigned long lt = CKA_LABEL_;
    ok(pkiops_attr_read(s, cert, &lt, 1, &v, &e) == 0 && v[0].rv == 0
       && v[0].len == 9 && !memcmp(v[0].value, "renamed-x", 9), "  and it reads back renamed");
    pkiops_attrvals_free(v, 1);
    pkiops_handle copy = 0;
    ok(parse("CKA_LABEL = aes-copy", &t) == 0 && pkiops_copy(s, aes, &t, &copy, &e) == 0
       && copy != aes, "C_CopyObject: the key copied under another label");
    p11_tmpl_free(&t);
    ok(found(s, "CKA_LABEL = aes-copy", 0) == 1 && found(s, "CKA_LABEL = aes-x", 0) == 1,
       "  the copy and the original, each under its label");
    ok(pkiops_destroy(s, copy, &e) == 0 && found(s, "CKA_LABEL = aes-copy", 0) == 0,
       "C_DestroyObject: the copy is gone");

    /* (6) */
    unsigned long size = 0;
    int src = pkiops_object_size(s, cert, &size, &e);
    if (src) printf("    %s", e.msg);
    ok(src == 0 && size > 0, "C_GetObjectSize answers for the certificate");

    /* (7) */
    ok(pkiops_attr_read(s, copy, &lt, 1, &v, &e) != 0 && strstr(e.msg, "CKR_OBJECT_HANDLE_INVALID"),
       "a destroyed handle is refused by name");

    /* (8) */
    ok(log_has("C_CreateObject") && log_has("C_SetAttributeValue") && log_has("C_CopyObject")
       && log_has("C_GetObjectSize") && log_has("CKA_CERTIFICATE_TYPE"),
       "the call log names the calls and the attribute types");
    char head[16];
    snprintf(head, sizeof head, "%02x%02x%02x%02x", der[0], der[1], der[2], der[3]);
    ok(!log_has("renamed-x") && !log_has("aes-copy") && !log_has("a1b2c3") && !log_has(head)
       && !log_has(USER_PIN) && !log_has(SO_PIN),
       "  and no value: no label, no ID, no certificate byte, no PIN");

    pkiops_session_close(s);
    pkiops_unload();
    printf("\n%s: %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
