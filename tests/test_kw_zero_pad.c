/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_kw_zero_pad.c --- C_UnwrapKey, CKM_AES_KEY_WRAP and a private key whose
 * length is not a multiple of 8.
 *
 * The mechanism zero pads such a key, and the trailing zero bytes are ignored
 * when it is unwrapped. The blobs are made with C_Encrypt, from a 67-byte
 * PKCS#8 P-256 key and what follows it: 5 zero bytes are ignored; a byte that
 * is not zero, or a whole block of zeros more, is not that padding.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK          0x000UL
#define CKF_RW          6UL
#define CKA_CLASS       0x000UL
#define CKA_TOKEN       0x001UL
#define CKA_VALUE       0x011UL
#define CKA_KEY_TYPE    0x100UL
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Encrypt)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*,
                            CK_ULONG, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG sec = 4 /* CKO_SECRET_KEY */, aes = 0x1F /* CKK_AES */;

/* PrivateKeyInfo, id-ecPublicKey on prime256v1, ECPrivateKey without the
 * public key; the private value is 1, 2, ... 32. */
static const CK_BYTE p8[67] = {
    0x30,0x41, 0x02,0x01,0x00,
    0x30,0x13, 0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
               0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07,
    0x04,0x27, 0x30,0x25, 0x02,0x01,0x01, 0x04,0x20,
    1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
    17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
};
static CK_OBJECT_HANDLE kek;

/* The first n bytes of `plain`, wrapped and unwrapped as a private key. */
static CK_RV unwrap(CK_BYTE *plain, CK_ULONG n, CK_OBJECT_HANDLE *h) {
    CK_MECHANISM kw = { 0x2109UL /* CKM_AES_KEY_WRAP */, NULL, 0 };
    CK_ULONG prv = 3 /* CKO_PRIVATE_KEY */, ec = 3 /* CKK_EC */, bl = 128;
    CK_BYTE blob[128];
    CK_RV rv = C_EncryptInit(s, &kw, kek);
    if (rv == CKR_OK) rv = C_Encrypt(s, plain, n, blob, &bl);
    if (rv != CKR_OK) { printf("  the blob: 0x%lx\n", rv); fails++; return rv; }
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &prv, sizeof prv }, { CKA_KEY_TYPE, &ec, sizeof ec },
                         { CKA_TOKEN, &no, 1 }, { 0x108UL /* CKA_SIGN */, &yes, 1 } };
    *h = 0;
    return C_UnwrapKey(s, &kw, kek, blob, bl, t, 4, h);
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject);
    SYM(C_EncryptInit);
    SYM(C_Encrypt);
    SYM(C_UnwrapKey);
    SYM(C_SignInit);
    SYM(C_Sign);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "kwpad", 5);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("CKM_AES_KEY_WRAP and the zero padding of a private key\n\n");
    CK_BYTE kv[32];
    for (int i = 0; i < 32; i++) kv[i] = (CK_BYTE)(i * 5 + 1);
    CK_ATTRIBUTE kt[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &aes, sizeof aes },
                          { CKA_VALUE, kv, 32 }, { CKA_TOKEN, &no, 1 },
                          { 0x104UL /* CKA_ENCRYPT */, &yes, 1 },
                          { 0x107UL /* CKA_UNWRAP */, &yes, 1 } };
    if (C_CreateObject(s, kt, 6, &kek)) { fprintf(stderr, "wrapping key\n"); return 2; }

    CK_BYTE plain[80] = { 0 };
    CK_OBJECT_HANDLE h = 0;
    char what[128];
    memcpy(plain, p8, sizeof p8);
    CK_RV rv = unwrap(plain, 72, &h);
    snprintf(what, sizeof what, "67 bytes and 5 of zero: unwrapped (0x%lx)", rv);
    ok(rv == CKR_OK && h != 0, what);
    if (rv == CKR_OK) {
        CK_MECHANISM m = { 0x1041UL /* CKM_ECDSA */, NULL, 0 };
        CK_BYTE sig[80]; CK_ULONG sl = sizeof sig;
        rv = C_SignInit(s, &m, h);
        if (rv == CKR_OK) rv = C_Sign(s, kv, 32, sig, &sl);
        snprintf(what, sizeof what, "  and it signs (0x%lx)", rv);
        ok(rv == CKR_OK && sl == 64, what);
    }
    rv = unwrap(plain, 80, &h);
    snprintf(what, sizeof what, "13 bytes of zero, more than a padding: refused (0x%lx)", rv);
    ok(rv == 0x110UL /* CKR_WRAPPED_KEY_INVALID */ && h == 0, what);
    plain[71] = 1;
    rv = unwrap(plain, 72, &h);
    snprintf(what, sizeof what, "a last byte that is not zero: refused (0x%lx)", rv);
    ok(rv == 0x110UL && h == 0, what);

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
