/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_unwrap_curve.c --- C_UnwrapKey takes the curves C_CreateObject takes.
 *
 * C_UnwrapKey looked at the type of a private key and not at its curve: a
 * module that does not offer X25519 unwrapped such a key, and refused it in
 * C_DeriveKey. Each key here is given to both functions. They agree, and a
 * curve that is not taken answers CKR_CURVE_NOT_SUPPORTED. X25519 is taken
 * where CKM_EC_MONTGOMERY_KEY_PAIR_GEN is offered, and then derives; P-256 is
 * taken everywhere.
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
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID, CK_ULONG, void*);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Encrypt)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*,
                            CK_ULONG, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_DeriveKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE,
                            CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG sec = 4 /* CKO_SECRET_KEY */, aes = 0x1F /* CKK_AES */;

#define SCALAR 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16, \
               17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32
static CK_BYTE scalar[32] = { SCALAR };
/* PrivateKeyInfo of the same 32 bytes on each curve. The OID of the curve is
 * inside, and is CKA_EC_PARAMS as it stands. */
static CK_BYTE p256[] = {
    0x30,0x41, 0x02,0x01,0x00,
    0x30,0x13, 0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
               0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07,
    0x04,0x27, 0x30,0x25, 0x02,0x01,0x01, 0x04,0x20, SCALAR };
static CK_BYTE k256[] = {
    0x30,0x3E, 0x02,0x01,0x00,
    0x30,0x10, 0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
               0x06,0x05,0x2B,0x81,0x04,0x00,0x0A,
    0x04,0x27, 0x30,0x25, 0x02,0x01,0x01, 0x04,0x20, SCALAR };
static CK_BYTE bp256[] = {
    0x30,0x42, 0x02,0x01,0x00,
    0x30,0x14, 0x06,0x07,0x2A,0x86,0x48,0xCE,0x3D,0x02,0x01,
               0x06,0x09,0x2B,0x24,0x03,0x03,0x02,0x08,0x01,0x01,0x07,
    0x04,0x27, 0x30,0x25, 0x02,0x01,0x01, 0x04,0x20, SCALAR };
static CK_BYTE x25519[] = {
    0x30,0x2E, 0x02,0x01,0x00,
    0x30,0x05, 0x06,0x03,0x2B,0x65,0x6E,
    0x04,0x22, 0x04,0x20, SCALAR };

/* X25519 of an unwrapped or imported key with the base point. */
typedef struct { CK_ULONG kdf, sl; void *sd; CK_ULONG pl; void *pd; } ecdh_params;
static CK_RV derive(CK_OBJECT_HANDLE k) {
    CK_BYTE base[32] = { 9 };
    ecdh_params p = { 1 /* CKD_NULL */, 0, NULL, 32, base };
    CK_MECHANISM m = { 0x1050UL /* CKM_ECDH1_DERIVE */, &p, sizeof p };
    CK_ULONG gen = 0x10 /* CKK_GENERIC_SECRET */, len = 32;
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &gen, sizeof gen },
                         { CKA_TOKEN, &no, 1 }, { 0x161UL /* CKA_VALUE_LEN */, &len, sizeof len } };
    CK_OBJECT_HANDLE h = 0;
    return C_DeriveKey(s, &m, k, t, 4, &h);
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject);
    SYM(C_GetMechanismInfo);
    SYM(C_EncryptInit);
    SYM(C_Encrypt);
    SYM(C_UnwrapKey);
    SYM(C_DeriveKey);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "curve", 5);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("The curves of C_UnwrapKey and of C_CreateObject\n\n");
    CK_BYTE kv[32];
    for (int i = 0; i < 32; i++) kv[i] = (CK_BYTE)(i * 5 + 1);
    CK_ATTRIBUTE kt[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &aes, sizeof aes },
                          { CKA_VALUE, kv, 32 }, { CKA_TOKEN, &no, 1 },
                          { 0x104UL /* CKA_ENCRYPT */, &yes, 1 },
                          { 0x107UL /* CKA_UNWRAP */, &yes, 1 } };
    CK_OBJECT_HANDLE kek = 0;
    if (C_CreateObject(s, kt, 6, &kek)) { fprintf(stderr, "wrapping key\n"); return 2; }

    CK_ULONG info[3];
    const int montgomery = C_GetMechanismInfo(0, 0x1056UL, info) == CKR_OK;
    struct { const char *name; CK_ULONG type; CK_BYTE *p8; CK_ULONG len, oid, oidl; int taken; } K[] = {
        { "P-256",           3,    p256,   sizeof p256,   16, 10, 1 },
        { "secp256k1",       3,    k256,   sizeof k256,   16, 7,  -1 },
        { "brainpoolP256r1", 3,    bp256,  sizeof bp256,  16, 11, -1 },
        { "X25519",          0x41, x25519, sizeof x25519, 7,  5,  montgomery },
    };
    CK_ULONG prv = 3 /* CKO_PRIVATE_KEY */;
    char what[128];
    for (size_t i = 0; i < sizeof K / sizeof K[0]; i++) {
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &prv, sizeof prv },
                             { CKA_KEY_TYPE, &K[i].type, sizeof(CK_ULONG) },
                             { CKA_TOKEN, &no, 1 }, { 0x10CUL /* CKA_DERIVE */, &yes, 1 },
                             { 0x180UL /* CKA_EC_PARAMS */, K[i].p8 + K[i].oid, K[i].oidl },
                             { CKA_VALUE, scalar, 32 } };
        CK_MECHANISM kw = { 0x2109UL /* CKM_AES_KEY_WRAP */, NULL, 0 };
        CK_BYTE plain[72] = { 0 }, blob[96];
        CK_ULONG bl = sizeof blob;
        CK_OBJECT_HANDLE made = 0, got = 0;
        memcpy(plain, K[i].p8, K[i].len);
        CK_RV rv = C_EncryptInit(s, &kw, kek);
        if (rv == CKR_OK) rv = C_Encrypt(s, plain, (K[i].len + 7) / 8 * 8, blob, &bl);
        if (rv != CKR_OK) { fprintf(stderr, "the blob: 0x%lx\n", rv); return 2; }
        CK_RV rc = C_CreateObject(s, t, 6, &made);
        CK_RV ru = C_UnwrapKey(s, &kw, kek, blob, bl, t, 4, &got);
        snprintf(what, sizeof what, "%s: created 0x%lx, unwrapped 0x%lx", K[i].name, rc, ru);
        ok(rc == ru && (rc == CKR_OK || rc == 0x140UL /* CKR_CURVE_NOT_SUPPORTED */), what);
        if (K[i].taken >= 0)
            ok((rc == CKR_OK) == K[i].taken,
               K[i].taken ? "  taken, as the module offers it" : "  refused, as the module does not offer it");
        if (K[i].type == 0x41 && ru == CKR_OK) ok(derive(got) == CKR_OK, "  and it derives");
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
