/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_update_in_place.c --- C_EncryptUpdate and C_DecryptUpdate with input and
 * output in the same place (PKCS#11 5.8, 5.10).
 *
 * Each message is run in parts twice, with two buffers and with one, and the
 * two outputs are the same; the first decrypts back to the message. The parts
 * are cut on the block and off it: EVP holds bytes back in the second case, and
 * in a padded decryption always. "One" is the same address, and then an output
 * that starts 8 bytes into the input.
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
typedef CK_RV (*init_fn)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
typedef CK_RV (*update_fn)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
typedef CK_RV (*final_fn)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG*);
static init_fn C_EncryptInit, C_DecryptInit;
static update_fn C_EncryptUpdate, C_DecryptUpdate;
static final_fn C_EncryptFinal, C_DecryptFinal;

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}
static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG sec = 4 /* CKO_SECRET_KEY */, aes = 0x1F /* CKK_AES */;

enum { N = 1040, ROOM = N + 64 };
typedef struct { CK_ULONG bits; CK_BYTE cb[16]; } ctr_params;
static CK_BYTE iv[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
static ctr_params ctr = { 128, { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 } };

/* The message through one operation, in parts. shift < 0: two buffers. */
static CK_RV run(int enc, CK_MECHANISM *m, CK_OBJECT_HANDLE k, const CK_BYTE *in, CK_ULONG n,
                 const CK_ULONG *cut, int shift, CK_BYTE *out, CK_ULONG *outl) {
    static CK_BYTE a[ROOM], b[ROOM];
    CK_RV rv = (enc ? C_EncryptInit : C_DecryptInit)(s, m, k);
    CK_ULONG done = 0;
    *outl = 0;
    for (int i = 0; rv == CKR_OK && done < n; i++) {
        CK_ULONG part = cut[i] && cut[i] < n - done ? cut[i] : n - done;
        CK_BYTE *to = shift < 0 ? b : a + shift;
        CK_ULONG l = ROOM - 8;
        memset(a, 0, sizeof a);
        memcpy(a, in + done, part);
        rv = (enc ? C_EncryptUpdate : C_DecryptUpdate)(s, a, part, to, &l);
        if (rv == CKR_OK) { memcpy(out + *outl, to, l); *outl += l; }
        done += part;
    }
    if (rv == CKR_OK) {
        CK_ULONG l = 32;
        rv = (enc ? C_EncryptFinal : C_DecryptFinal)(s, out + *outl, &l);
        if (rv == CKR_OK) *outl += l;
    }
    return rv;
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
    SYM(C_DecryptInit);
    SYM(C_EncryptUpdate);
    SYM(C_DecryptUpdate);
    SYM(C_EncryptFinal);
    SYM(C_DecryptFinal);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "inplace", 7);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("Input and output of an update in the same place\n\n");
    static CK_BYTE msg[N], ct[ROOM], c2[ROOM], pt[ROOM], p2[ROOM];
    for (int i = 0; i < N; i++) msg[i] = (CK_BYTE)(7 * i + i / 251);
    CK_ATTRIBUTE kt[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &aes, sizeof aes },
                          { CKA_VALUE, msg, 32 }, { CKA_TOKEN, &no, 1 },
                          { 0x104UL /* CKA_ENCRYPT */, &yes, 1 },
                          { 0x105UL /* CKA_DECRYPT */, &yes, 1 } };
    CK_OBJECT_HANDLE k = 0;
    if (C_CreateObject(s, kt, 6, &k)) { fprintf(stderr, "key\n"); return 2; }

    struct { const char *name; CK_MECHANISM m; } M[] = {
        { "CKM_AES_ECB",     { 0x1081UL, NULL, 0 } },
        { "CKM_AES_CBC",     { 0x1082UL, iv, 16 } },
        { "CKM_AES_CBC_PAD", { 0x1085UL, iv, 16 } },
        { "CKM_AES_CTR",     { 0x1086UL, &ctr, sizeof ctr } },
    };
    static const struct { const char *name; CK_ULONG len[5]; } C[] = {
        { "512 + 528",           { 512, 0 } },
        { "500 + 540",           { 500, 0 } },
        { "1 + 15 + 17 + 1007",  { 1, 15, 17, 0 } },
        { "16 + 3 + 32 + 989",   { 16, 3, 32, 0 } },
    };
    char what[128];
    for (size_t i = 0; i < sizeof M / sizeof M[0]; i++)
        for (size_t c = 0; c < sizeof C / sizeof C[0]; c++) {
            CK_ULONG cl = 0, l2 = 0, pl = 0;
            CK_RV r1 = run(1, &M[i].m, k, msg, N, C[c].len, -1, ct, &cl);
            CK_RV r2 = run(0, &M[i].m, k, ct, cl, C[c].len, -1, pt, &pl);
            snprintf(what, sizeof what, "%s, %s: two buffers", M[i].name, C[c].name);
            ok(r1 == CKR_OK && r2 == CKR_OK && pl == N && !memcmp(pt, msg, N), what);
            for (int shift = 0; shift <= 8; shift += 8) {
                r1 = run(1, &M[i].m, k, msg, N, C[c].len, shift, c2, &l2);
                snprintf(what, sizeof what, "  encrypted in place, output at +%d", shift);
                ok(r1 == CKR_OK && l2 == cl && !memcmp(c2, ct, cl), what);
                r2 = run(0, &M[i].m, k, ct, cl, C[c].len, shift, p2, &l2);
                snprintf(what, sizeof what, "  decrypted in place, output at +%d", shift);
                ok(r2 == CKR_OK && l2 == N && !memcmp(p2, msg, N), what);
            }
        }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
