/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_init_null_cancel.c --- C_EncryptInit, C_DecryptInit, C_DigestInit,
 * C_SignInit and C_VerifyInit with a NULL mechanism end the session's active
 * operation of that kind (#75).
 *
 * PKCS#11 v3.0 and later: "can be called with pMechanism set to NULL_PTR to
 * terminate an active ... operation". The five answered CKR_ARGUMENTS_BAD
 * and the operation stayed, so the next Init was CKR_OPERATION_ACTIVE.
 *
 * For each: CKR_OK with none active; ended just after its Init, and after an
 * Update, the function that would finish it is then
 * CKR_OPERATION_NOT_INITIALIZED; a new one starts and gives the result it
 * gives without what came before. An operation of another kind, and one on
 * another session, are left alone; a closed session is refused.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                         0x000UL
#define CKR_OPERATION_NOT_INITIALIZED  0x091UL
#define CKR_SESSION_HANDLE_INVALID     0x0B3UL
#define CKF_RW          6UL
#define CKU_SO          0UL
#define CKU_USER        1UL
#define CKM_SHA256      0x250UL
#define CKM_SHA256_HMAC 0x251UL
#define CKM_AES_CBC     0x1082UL
#define CKO_SECRET_KEY  4UL
#define CKK_GENERIC     0x10UL
#define CKK_AES         0x1FUL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

typedef CK_RV (*init_t)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
typedef CK_RV (*update_t)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
typedef CK_RV (*crypt_t)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
typedef CK_RV (*final_t)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG*);

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_DigestInit)(CK_SESSION_HANDLE, CK_MECHANISM*);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifyFinal)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static init_t   C_EncryptInit, C_DecryptInit, C_SignInit, C_VerifyInit;
static update_t C_DigestUpdate, C_SignUpdate, C_VerifyUpdate;
static crypt_t  C_Encrypt, C_Decrypt, C_Digest, C_Sign, C_EncryptUpdate, C_DecryptUpdate;
static final_t  C_EncryptFinal, C_DecryptFinal, C_DigestFinal, C_SignFinal;

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV digest_init(CK_SESSION_HANDLE s, CK_MECHANISM *m, CK_OBJECT_HANDLE k) {
    (void)k; return C_DigestInit(s, m);
}
/* C_Verify and its relatives take the signature in; the other four give
 * their result out. One shape for both, over the expected value. */
static CK_BYTE *vsig; static CK_ULONG vsig_len;
static CK_RV verify_one(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG n, CK_BYTE *o, CK_ULONG *ol) {
    CK_RV rv = C_Verify(s, d, n, vsig, vsig_len);
    if (rv == CKR_OK) { memcpy(o, vsig, vsig_len); *ol = vsig_len; }
    return rv;
}
static CK_RV verify_final(CK_SESSION_HANDLE s, CK_BYTE *o, CK_ULONG *ol) {
    (void)o; (void)ol; return C_VerifyFinal(s, vsig, vsig_len);
}
static CK_RV upd_digest(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG n, CK_BYTE *o, CK_ULONG *ol)
{ (void)o; (void)ol; return C_DigestUpdate(s, d, n); }
static CK_RV upd_sign(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG n, CK_BYTE *o, CK_ULONG *ol)
{ (void)o; (void)ol; return C_SignUpdate(s, d, n); }
static CK_RV upd_verify(CK_SESSION_HANDLE s, CK_BYTE *d, CK_ULONG n, CK_BYTE *o, CK_ULONG *ol)
{ (void)o; (void)ol; return C_VerifyUpdate(s, d, n); }

typedef struct { const char *name; init_t init; crypt_t one, update; final_t final;
                 CK_MECHANISM *m; CK_OBJECT_HANDLE key; CK_BYTE *in; } kind_t;

/* The single-part result, 32 bytes for every kind here. */
static int gives(const kind_t *k, CK_SESSION_HANDLE s, const CK_BYTE *want) {
    CK_BYTE out[64]; CK_ULONG n = sizeof out;
    CK_RV rv = k->one(s, k->in, 32, out, &n);
    if (rv == CKR_OK && n == 32 && !memcmp(out, want, 32)) return 1;
    printf("    0x%lx, %lu bytes\n", rv, n);
    return 0;
}

static void exercise(const kind_t *k, CK_SESSION_HANDLE s, CK_SESSION_HANDLE other) {
    CK_BYTE want[64], out[64]; CK_ULONG n = sizeof want;
    printf("%s\n", k->name);
    if (k->init(s, k->m, k->key) || k->one(s, k->in, 32, want, &n) || n != 32) {
        ok(0, "the reference result"); return; }

    ok(k->init(s, NULL, 0) == CKR_OK, "none active: CKR_OK");
    n = sizeof out;
    ok(k->one(s, k->in, 32, out, &n) == CKR_OPERATION_NOT_INITIALIZED, "  and none is");

    ok(k->init(s, k->m, k->key) == CKR_OK && k->init(s, NULL, 0) == CKR_OK,
       "ended just after its Init: CKR_OK");
    n = sizeof out;
    ok(k->one(s, k->in, 32, out, &n) == CKR_OPERATION_NOT_INITIALIZED, "  it is over");
    ok(k->init(s, k->m, k->key) == CKR_OK && gives(k, s, want), "  a new one gives its result");

    n = sizeof out;
    ok(k->init(s, k->m, k->key) == CKR_OK
       && k->update(s, k->in, 16, out, &n) == CKR_OK
       && k->init(s, NULL, 0) == CKR_OK, "ended after an Update: CKR_OK");
    n = sizeof out;
    ok(k->final(s, out, &n) == CKR_OPERATION_NOT_INITIALIZED, "  it is over");
    ok(k->init(s, k->m, k->key) == CKR_OK && gives(k, s, want),
       "  a new one gives its result, nothing left of the first");

    ok(k->init(s, k->m, k->key) == CKR_OK && k->init(other, NULL, 0) == CKR_OK
       && gives(k, s, want), "another session's cancel leaves it alone");
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_CloseSession); SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject); SYM(C_DigestInit); SYM(C_Verify); SYM(C_VerifyFinal);
    SYM(C_EncryptInit); SYM(C_DecryptInit); SYM(C_SignInit); SYM(C_VerifyInit);
    SYM(C_DigestUpdate); SYM(C_SignUpdate); SYM(C_VerifyUpdate);
    SYM(C_Encrypt); SYM(C_Decrypt); SYM(C_Digest); SYM(C_Sign);
    SYM(C_EncryptUpdate); SYM(C_DecryptUpdate); SYM(C_EncryptFinal);
    SYM(C_DecryptFinal); SYM(C_DigestFinal); SYM(C_SignFinal);

    printf("C_*Init with a NULL mechanism (#75)\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "nullinit", 8);
    CK_SESSION_HANDLE s = 0, o = 0;
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &o)
        || C_Login(s, CKU_SO, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, CKU_USER, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    CK_BYTE yes = 1, val[32];
    for (int i = 0; i < 32; i++) val[i] = (CK_BYTE)(i * 7 + 1);
    CK_ULONG cls = CKO_SECRET_KEY, aes = CKK_AES, gen = CKK_GENERIC;
    CK_ATTRIBUTE ta[] = { {0x000, &cls, sizeof cls}, {0x100, &aes, sizeof aes},
                          {0x011, val, 32}, {0x104, &yes, 1}, {0x105, &yes, 1} };
    CK_ATTRIBUTE th[] = { {0x000, &cls, sizeof cls}, {0x100, &gen, sizeof gen},
                          {0x011, val, 32}, {0x108, &yes, 1}, {0x10A, &yes, 1} };
    CK_OBJECT_HANDLE ka = 0, kh = 0;
    CK_RV r1 = C_CreateObject(s, ta, 5, &ka), r2 = C_CreateObject(s, th, 5, &kh);
    if (r1 || r2) { fprintf(stderr, "keys: 0x%lx 0x%lx\n", r1, r2); return 2; }

    CK_BYTE iv[16] = { 9, 8, 7 }, data[32], ct[64], mac[64];
    memset(data, 0x5C, sizeof data);
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, 16 }, sha = { CKM_SHA256, NULL, 0 },
                 hm = { CKM_SHA256_HMAC, NULL, 0 };
    CK_ULONG n = sizeof ct, ml = sizeof mac;
    if (C_EncryptInit(s, &cbc, ka) || C_Encrypt(s, data, 32, ct, &n)
        || C_SignInit(s, &hm, kh) || C_Sign(s, data, 32, mac, &ml)) {
        fprintf(stderr, "references\n"); return 2; }
    vsig = mac; vsig_len = ml;

    const kind_t kinds[] = {
        { "C_EncryptInit", C_EncryptInit, C_Encrypt, C_EncryptUpdate, C_EncryptFinal, &cbc, ka, data },
        { "C_DecryptInit", C_DecryptInit, C_Decrypt, C_DecryptUpdate, C_DecryptFinal, &cbc, ka, ct },
        { "C_DigestInit",  digest_init,   C_Digest,  upd_digest,      C_DigestFinal,  &sha, 0,  data },
        { "C_SignInit",    C_SignInit,    C_Sign,    upd_sign,        C_SignFinal,    &hm,  kh, data },
        { "C_VerifyInit",  C_VerifyInit,  verify_one, upd_verify,     verify_final,   &hm,  kh, data },
    };
    enum { K = sizeof kinds / sizeof kinds[0] };
    for (int i = 0; i < K; i++) exercise(&kinds[i], s, o);

    /* One of each at once: ending one leaves the four others. */
    printf("the five kinds on one session\n");
    for (int i = 0; i < K; i++) {
        CK_BYTE out[64]; int left = 1;
        for (int j = 0; j < K; j++)
            if (kinds[j].init(s, kinds[j].m, kinds[j].key)) left = 0;
        if (kinds[i].init(s, NULL, 0)) left = 0;
        for (int j = 0; j < K; j++) {
            n = sizeof out;
            CK_RV rv = kinds[j].one(s, kinds[j].in, 32, out, &n);
            if (rv != (i == j ? CKR_OPERATION_NOT_INITIALIZED : CKR_OK)) left = 0;
        }
        char what[80];
        snprintf(what, sizeof what, "%s(NULL) ends its own and no other", kinds[i].name);
        ok(left, what);
    }

    (void)C_CloseSession(o);
    int refused = 1;
    for (int i = 0; i < K; i++)
        if (kinds[i].init(o, NULL, 0) != CKR_SESSION_HANDLE_INVALID) refused = 0;
    ok(refused, "a closed session: CKR_SESSION_HANDLE_INVALID");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
