/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_unique_id.c --- CKA_UNIQUE_ID, and CKA_PUBLIC_KEY_INFO of a certificate.
 *
 * Both answered CKR_ATTRIBUTE_TYPE_INVALID.
 *
 *   (U) every object has a CKA_UNIQUE_ID, whichever call made it; no two have
 *       the same, a copy included; a search by it finds its object alone;
 *   (O) a caller can neither choose it nor change it: CKR_ATTRIBUTE_READ_ONLY;
 *   (L) public token objects made without a login keep theirs through the
 *       login that takes them into the store, also two that are identical,
 *       of which the login kept one;
 *   (R) it is the same after C_Finalize and C_Initialize, and it stays the
 *       same when the object is changed;
 *   (P) CKA_PUBLIC_KEY_INFO is the certificate's own SubjectPublicKeyInfo,
 *       given at creation or not; another value is refused.
 * tests/test_v4_fixture.c covers the objects of an older file.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                       0x000UL
#define CKR_ATTRIBUTE_READ_ONLY      0x010UL
#define CKR_ATTRIBUTE_TYPE_INVALID   0x012UL
#define CKR_ATTRIBUTE_VALUE_INVALID  0x013UL
#define CKR_BUFFER_TOO_SMALL         0x150UL
#define CKF_RW                       6UL
#define CKA_CLASS                    0x000UL
#define CKA_TOKEN                    0x001UL
#define CKA_PRIVATE                  0x002UL
#define CKA_LABEL                    0x003UL
#define CKA_UNIQUE_ID                0x004UL
#define CKA_VALUE                    0x011UL
#define CKA_CERTIFICATE_TYPE         0x080UL
#define CKA_PUBLIC_KEY_INFO          0x129UL
#define CKA_VALUE_LEN                0x161UL
#define CKA_EC_PARAMS                0x180UL
#define CKM_EC_KEY_PAIR_GEN          0x1040UL
#define CKM_AES_KEY_GEN              0x1080UL

/* Test PINs, for a token this program makes in a throwaway directory. */
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG,
                             CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE*, CK_ULONG, CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                              CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                  CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-72s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_BYTE val[4] = { 1, 2, 3, 4 };

/* CKA_UNIQUE_ID of h into out, as a string; 0 when it cannot be read, is
 * empty, or is not printable. */
static int uid(CK_OBJECT_HANDLE h, char out[128]) {
    CK_ATTRIBUTE q = { CKA_UNIQUE_ID, out, 127 };
    memset(out, 0, 128);
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK || q.ulValueLen == 0 || q.ulValueLen > 127)
        return 0;
    for (CK_ULONG i = 0; i < q.ulValueLen; ++i)
        if (out[i] < 0x21 || out[i] > 0x7e) return 0;
    out[q.ulValueLen] = '\0';
    return 1;
}

/* How many objects have this CKA_UNIQUE_ID; *first is the first. */
static CK_ULONG find_uid(const char *id, CK_OBJECT_HANDLE *first) {
    char b[128];
    CK_OBJECT_HANDLE h[8] = { 0 }; CK_ULONG n = 0;
    snprintf(b, sizeof b, "%s", id);
    CK_ATTRIBUTE f = { CKA_UNIQUE_ID, b, strlen(b) };
    if (C_FindObjectsInit(s, &f, 1) != CKR_OK) return (CK_ULONG)-1;
    (void)C_FindObjects(s, h, 8, &n);
    (void)C_FindObjectsFinal(s);
    if (first) *first = n ? h[0] : 0;
    return n;
}

static CK_RV make_data(const char *label, CK_BYTE *token, CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = 0 /* CKO_DATA */;
    char l[32];
    snprintf(l, sizeof l, "%s", label);
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_TOKEN, token, 1 },
                         { CKA_PRIVATE, &no, 1 }, { CKA_LABEL, l, strlen(l) },
                         { CKA_VALUE, val, sizeof val } };
    *h = 0;
    return C_CreateObject(s, t, 5, h);
}

static CK_RV make_cert(CK_BYTE *der, CK_ULONG len, CK_BYTE *spki, CK_ULONG sl,
                       CK_OBJECT_HANDLE *h) {
    CK_ULONG cls = 1 /* CKO_CERTIFICATE */, x509 = 0;
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_TOKEN, &no, 1 },
                         { CKA_CERTIFICATE_TYPE, &x509, sizeof x509 },
                         { CKA_VALUE, der, len }, { CKA_PUBLIC_KEY_INFO, spki, sl } };
    *h = 0;
    return C_CreateObject(s, t, spki ? 5 : 4, h);
}

/* A self-signed P-256 certificate, and its SubjectPublicKeyInfo. */
static int cert_of(unsigned char **der, int *dl, unsigned char **spki, int *sl) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509 *x = X509_new();
    /* A name of its own: OpenSSL 4 gives out the certificate's as const. */
    X509_NAME *nm = X509_NAME_new();
    int good = 0;
    *der = *spki = NULL;
    if (k && x && nm && ASN1_INTEGER_set(X509_get_serialNumber(x), 7)
        && X509_gmtime_adj(X509_getm_notBefore(x), 0)
        && X509_gmtime_adj(X509_getm_notAfter(x), 86400)
        && X509_set_pubkey(x, k)
        && X509_NAME_add_entry_by_txt(nm, "CN", MBSTRING_ASC,
                                      (const unsigned char *)"unique", -1, -1, 0)
        && X509_set_subject_name(x, nm)
        && X509_set_issuer_name(x, nm)
        && X509_sign(x, k, EVP_sha256())) {
        *dl = i2d_X509(x, der);
        *sl = i2d_PUBKEY(k, spki);
        good = *dl > 0 && *sl > 0;
    }
    X509_NAME_free(nm);
    X509_free(x);
    EVP_PKEY_free(k);
    return good;
}

/* CKA_PUBLIC_KEY_INFO of h is exactly these bytes. */
static int spki_is(CK_OBJECT_HANDLE h, const unsigned char *want, int wl) {
    CK_BYTE b[512];
    CK_ATTRIBUTE q = { CKA_PUBLIC_KEY_INFO, NULL, 0 };
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK || q.ulValueLen != (CK_ULONG)wl) return 0;
    q.pValue = b; q.ulValueLen = sizeof b;
    return C_GetAttributeValue(s, h, &q, 1) == CKR_OK && q.ulValueLen == (CK_ULONG)wl
        && (wl == 0 || memcmp(b, want, (size_t)wl) == 0);
}

static int open_rw(void) { return C_OpenSession(0, CKF_RW, NULL, NULL, &s) == CKR_OK; }
static int login(void) {
    return C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) == CKR_OK;
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib,#n); \
                        if (!n) { fprintf(stderr, "no " #n "\n"); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_CopyObject);
    SYM(C_GetAttributeValue); SYM(C_SetAttributeValue); SYM(C_FindObjectsInit);
    SYM(C_FindObjects); SYM(C_FindObjectsFinal); SYM(C_GenerateKey); SYM(C_GenerateKeyPair);

    printf("CKA_UNIQUE_ID, and a certificate's CKA_PUBLIC_KEY_INFO\n\n");

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "uniqueid", 8);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || !open_rw() || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) || C_Logout(s) || !login()) {
        fprintf(stderr, "setup\n"); return 2;
    }

    unsigned char *der = NULL, *spki = NULL, *der2 = NULL, *spki2 = NULL;
    int dl = 0, sl = 0, dl2 = 0, sl2 = 0;
    if (!cert_of(&der, &dl, &spki, &sl) || !cert_of(&der2, &dl2, &spki2, &sl2)) {
        fprintf(stderr, "certificate\n"); return 2;
    }

    /* 0 token key, 1 session key, 2-3 pair, 4 token data, 5 session data,
     * 6 certificate, 7 copy of 0 */
    CK_OBJECT_HANDLE o[8] = { 0 }, h = 0;
    char id[8][128], b[128];
    CK_ULONG len32 = 32;
    CK_MECHANISM aes = { CKM_AES_KEY_GEN, NULL, 0 }, ec = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };
    CK_RV rv;

    printf("(U) every object has one\n");
    {
        CK_ATTRIBUTE kt[] = { { CKA_VALUE_LEN, &len32, sizeof len32 }, { CKA_TOKEN, &yes, 1 } };
        CK_ATTRIBUTE ks[] = { { CKA_VALUE_LEN, &len32, sizeof len32 }, { CKA_TOKEN, &no, 1 } };
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_EC_PARAMS, p256, sizeof p256 } };
        CK_ATTRIBUTE vt[] = { { CKA_TOKEN, &no, 1 } };
        if (C_GenerateKey(s, &aes, kt, 2, &o[0]) || C_GenerateKey(s, &aes, ks, 2, &o[1])
            || C_GenerateKeyPair(s, &ec, pt, 2, vt, 1, &o[2], &o[3])
            || make_data("token-data", &yes, &o[4]) || make_data("session-data", &no, &o[5])
            || make_cert(der, (CK_ULONG)dl, NULL, 0, &o[6])
            || C_CopyObject(s, o[0], NULL, 0, &o[7])) {
            fprintf(stderr, "objects\n"); return 2;
        }
        int all = 1, distinct = 1, alone = 1;
        for (int i = 0; i < 8; ++i) all = uid(o[i], id[i]) && all;
        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < i; ++j) if (!strcmp(id[i], id[j])) distinct = 0;
            if (find_uid(id[i], &h) != 1 || h != o[i]) alone = 0;
        }
        printf("    for example %s\n", id[0]);
        ok(all, "generated, a pair, created, copied: each has one, printable");
        ok(distinct, "no two are the same, the copy's and its source's included");
        ok(alone, "C_FindObjects by each finds that object and no other");
        ok(find_uid("no-such-object", NULL) == 0, "and by another value finds nothing");
    }
    {
        CK_ATTRIBUTE q = { CKA_UNIQUE_ID, NULL, 0 };
        rv = C_GetAttributeValue(s, o[0], &q, 1);
        ok(rv == CKR_OK && q.ulValueLen == strlen(id[0]), "a size query gives its length");
        q.pValue = b; q.ulValueLen = 3;
        ok(C_GetAttributeValue(s, o[0], &q, 1) == CKR_BUFFER_TOO_SMALL,
           "a buffer too small: CKR_BUFFER_TOO_SMALL");
    }

    printf("\n(O) the caller does not choose it\n");
    {
        CK_ULONG cls = 0;
        CK_ATTRIBUTE mine = { CKA_UNIQUE_ID, (void*)"mine", 4 };
        CK_ATTRIBUTE ct[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_TOKEN, &no, 1 },
                              { CKA_VALUE, val, sizeof val }, mine };
        CK_ATTRIBUTE gt[] = { { CKA_VALUE_LEN, &len32, sizeof len32 }, { CKA_TOKEN, &no, 1 }, mine };
        ok(C_CreateObject(s, ct, 4, &h) == CKR_ATTRIBUTE_READ_ONLY, "C_CreateObject: READ_ONLY");
        ok(C_GenerateKey(s, &aes, gt, 3, &h) == CKR_ATTRIBUTE_READ_ONLY, "C_GenerateKey: READ_ONLY");
        ok(C_CopyObject(s, o[1], &mine, 1, &h) == CKR_ATTRIBUTE_READ_ONLY, "C_CopyObject: READ_ONLY");
        ok(C_SetAttributeValue(s, o[1], &mine, 1) == CKR_ATTRIBUTE_READ_ONLY
           && uid(o[1], b) && !strcmp(b, id[1]),
           "C_SetAttributeValue: READ_ONLY, and it stays");
        ok(find_uid("mine", NULL) == 0, "no object was made with it");
    }

    printf("\n(P) CKA_PUBLIC_KEY_INFO of a certificate\n");
    {
        ok(spki_is(o[6], spki, sl), "made without it: the certificate's own");
        rv = make_cert(der, (CK_ULONG)dl, spki, (CK_ULONG)sl, &h);
        ok(rv == CKR_OK && spki_is(h, spki, sl), "made with it: it reads back");
        rv = make_cert(der, (CK_ULONG)dl, spki2, (CK_ULONG)sl2, &h);
        ok(rv == CKR_ATTRIBUTE_VALUE_INVALID && h == 0,
           "another key's: CKR_ATTRIBUTE_VALUE_INVALID, no object");
        CK_ATTRIBUTE a = { CKA_PUBLIC_KEY_INFO, spki, (CK_ULONG)sl };
        ok(C_SetAttributeValue(s, o[6], &a, 1) == CKR_ATTRIBUTE_READ_ONLY,
           "C_SetAttributeValue: CKR_ATTRIBUTE_READ_ONLY");
        CK_ATTRIBUTE ct = { CKA_TOKEN, &no, 1 };
        ok(C_CopyObject(s, o[6], &ct, 1, &h) == CKR_OK && spki_is(h, spki, sl),
           "a copy has it too");
        CK_BYTE junk[] = { 0x30, 0x03, 0x02, 0x01, 0x00 };
        ok(make_cert(junk, sizeof junk, NULL, 0, &h) == CKR_OK && spki_is(h, NULL, 0),
           "a certificate that cannot be read: empty");
        ok(make_cert(junk, sizeof junk, spki, (CK_ULONG)sl, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           "  and one given with it is refused");
        CK_ATTRIBUTE q = { CKA_PUBLIC_KEY_INFO, NULL, 0 };
        ok(C_GetAttributeValue(s, o[4], &q, 1) == CKR_ATTRIBUTE_TYPE_INVALID,
           "a data object has none: CKR_ATTRIBUTE_TYPE_INVALID");
    }

    printf("\n(L) objects made without a login\n");
    char p1[128], p2[128];
    {
        CK_OBJECT_HANDLE a = 0, c = 0;
        if (C_Logout(s)) { fprintf(stderr, "logout\n"); return 2; }
        if (make_data("twin", &yes, &a) || make_data("twin", &yes, &c)) {
            fprintf(stderr, "public objects\n"); return 2;
        }
        ok(uid(a, p1) && uid(c, p2) && strcmp(p1, p2), "two identical ones: one each");
        if (!login()) { fprintf(stderr, "login\n"); return 2; }
        ok(find_uid(p1, NULL) == 1 && find_uid(p2, NULL) == 1, "both are there after the login");
    }

    printf("\n(R) after C_Finalize and C_Initialize\n");
    {
        char l[] = "renamed";
        CK_ATTRIBUTE a = { CKA_LABEL, l, sizeof l - 1 };
        /* A logout gives the private objects new handles. */
        (void)find_uid(id[0], &o[0]);
        ok(C_SetAttributeValue(s, o[0], &a, 1) == CKR_OK && uid(o[0], b) && !strcmp(b, id[0]),
           "a new label leaves it as it was");
        C_Finalize(NULL);
        if (C_Initialize(NULL) || !open_rw()) { fprintf(stderr, "reopen\n"); return 2; }
        ok(find_uid(id[4], NULL) == 1 && find_uid(p1, NULL) == 1 && find_uid(p2, NULL) == 1,
           "before a login, the public token objects have theirs");
        ok(find_uid(id[0], NULL) == 0, "  and the secret key is not found by its own");
        if (!login()) { fprintf(stderr, "login\n"); return 2; }
        ok(find_uid(id[0], NULL) == 1 && find_uid(id[7], NULL) == 1 && find_uid(id[4], NULL) == 1
           && find_uid(p1, NULL) == 1 && find_uid(p2, NULL) == 1,
           "after it, every token object has");
        ok(find_uid(id[1], NULL) == 0 && find_uid(id[5], NULL) == 0,
           "a session object's is gone with it");
    }

    OPENSSL_free(der); OPENSSL_free(spki); OPENSSL_free(der2); OPENSSL_free(spki2);
    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
