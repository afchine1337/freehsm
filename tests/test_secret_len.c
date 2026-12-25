/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_secret_len.c --- a secret key has a length its type allows, on every
 * path that makes one from bytes it is given (#71), and the concatenations
 * read CKA_VALUE_LEN (#74).
 *
 * C_UnwrapKey and C_CreateObject took any length for CKK_DES, so the blob of
 * an AES-128 key unwrapped as a 16-byte DES key. C_DeriveKey stored 48
 * concatenated bytes as CKK_AES, and gave them all, CKR_OK, whatever
 * CKA_VALUE_LEN said.
 *
 *   (I) C_CreateObject, (U) C_UnwrapKey, (D) C_DeriveKey with
 *       CKM_CONCATENATE_BASE_AND_DATA and no CKA_VALUE_LEN: every type by
 *       every length from the list, made when the type allows it and refused
 *       with no object when not;
 *   (L) CKA_VALUE_LEN with each concatenation: longer than the result is
 *       refused, shorter gives the leading bytes, equal gives them all;
 *   (P) from a protected key, a length that leaves out bytes of it is
 *       refused, base or second key, and one that keeps them all is made;
 *   (K) C_EncapsulateKey: the 32-byte secret is not a DES key.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { void *pData; CK_ULONG ulLen; } CK_KEY_DERIVATION_STRING_DATA;

#define CKR_OK                          0x000UL
#define CKR_ATTRIBUTE_VALUE_INVALID     0x013UL
#define CKR_KEY_TYPE_INCONSISTENT       0x063UL
#define CKR_KEY_FUNCTION_NOT_PERMITTED  0x068UL
#define CKR_TEMPLATE_INCOMPLETE         0x0D0UL
#define CKR_TEMPLATE_INCONSISTENT       0x0D1UL
#define CKF_RW                          6UL
#define CKA_CLASS                       0x000UL
#define CKA_TOKEN                       0x001UL
#define CKA_VALUE                       0x011UL
#define CKA_KEY_TYPE                    0x100UL
#define CKA_SENSITIVE                   0x103UL
#define CKA_WRAP                        0x106UL
#define CKA_UNWRAP                      0x107UL
#define CKA_DERIVE                      0x10CUL
#define CKA_VALUE_LEN                   0x161UL
#define CKA_EXTRACTABLE                 0x162UL
#define CKA_PARAMETER_SET               0x61DUL
#define CKA_ENCAPSULATE                 0x633UL
#define CKA_DECAPSULATE                 0x634UL
#define CKO_SECRET_KEY                  4UL
#define CKK_GENERIC_SECRET              0x10UL
#define CKK_DES                         0x13UL
#define CKK_DES3                        0x15UL
#define CKK_AES                         0x1FUL
#define CKM_ML_KEM_KEY_PAIR_GEN         0x000FUL
#define CKM_ML_KEM                      0x0017UL
#define CKM_CONCATENATE_BASE_AND_KEY    0x0360UL
#define CKM_CONCATENATE_BASE_AND_DATA   0x0362UL
#define CKM_CONCATENATE_DATA_AND_BASE   0x0363UL
#define CKM_AES_KEY_WRAP_KWP            0x210BUL
#define CKP_ML_KEM_768                  2UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
static CK_RV (*C_WrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE,
                          CK_OBJECT_HANDLE, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_UnwrapKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE, CK_BYTE*,
                            CK_ULONG, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_DeriveKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE,
                            CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                  CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
static CK_RV (*C_EncapsulateKey)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE,
                                 CK_ATTRIBUTE*, CK_ULONG, CK_BYTE*, CK_ULONG*, CK_OBJECT_HANDLE*);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_ULONG sec = CKO_SECRET_KEY, gen = CKK_GENERIC_SECRET;
static CK_BYTE bytes[64];      /* no two halves alike, for CKK_AES_XTS */

static const struct { const char *name; CK_ULONG kt; CK_ULONG len[4]; } T[] = {
    { "CKK_DES",       CKK_DES,  { 8 } },       { "CKK_CDMF",     0x1EUL, { 8 } },
    { "CKK_DES2",      0x14UL,   { 16 } },      { "CKK_DES3",     CKK_DES3, { 24 } },
    { "CKK_AES",       CKK_AES,  { 16, 24, 32 } },
    { "CKK_CAMELLIA",  0x25UL,   { 16, 24, 32 } },
    { "CKK_ARIA",      0x26UL,   { 16, 24, 32 } },
    { "CKK_CHACHA20",  0x33UL,   { 32 } },      { "CKK_POLY1305", 0x34UL, { 32 } },
    { "CKK_AES_XTS",   0x35UL,   { 32, 64 } },
    { "CKK_GENERIC_SECRET", CKK_GENERIC_SECRET, { 8, 0, 0, 0 } },   /* any */
};
enum { NT = sizeof T / sizeof T[0] };
static const CK_ULONG L[] = { 8, 16, 24, 32, 40, 48, 64 };
enum { NL = sizeof L / sizeof L[0] };

static int fits(size_t t, CK_ULONG n) {
    if (T[t].kt == CKK_GENERIC_SECRET) return 1;
    for (int i = 0; i < 4; i++) if (T[t].len[i] && T[t].len[i] == n) return 1;
    return 0;
}
static CK_ULONG value_len(CK_OBJECT_HANDLE h) {
    CK_ULONG v = 0;
    CK_ATTRIBUTE a = { CKA_VALUE_LEN, &v, sizeof v };
    return C_GetAttributeValue(s, h, &a, 1) == CKR_OK ? v : 0;
}
static CK_OBJECT_HANDLE generic(const CK_BYTE *v, CK_ULONG n, CK_BYTE sens, CK_BYTE extr) {
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &gen, sizeof gen },
                         { CKA_VALUE, (void*)v, n }, { CKA_TOKEN, &no, 1 },
                         { CKA_DERIVE, &yes, 1 }, { CKA_SENSITIVE, &sens, 1 },
                         { CKA_EXTRACTABLE, &extr, 1 } };
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = C_CreateObject(s, t, 7, &h);
    if (rv) { printf("  a %lu-byte generic secret: 0x%lx\n", n, rv); fails++; }
    return h;
}

/* One cell of a table: made with that length, or refused and no handle. */
static int cell(const char *name, CK_ULONG n, int want, CK_RV rv, CK_RV r1, CK_RV r2,
                CK_OBJECT_HANDLE h) {
    int good = want ? rv == CKR_OK && value_len(h) == n
                    : (rv == r1 || rv == r2) && h == 0;
    if (!good) printf("    %s, %lu bytes: 0x%lx, handle %lu\n", name, n, rv, h);
    if (rv == CKR_OK) (void)C_DestroyObject(s, h);
    return good;
}

/* A concatenation, its key type and CKA_VALUE_LEN given or not (0). */
static CK_RV concat(CK_ULONG mech, CK_OBJECT_HANDLE base, void *data, CK_ULONG n,
                    CK_ULONG kt, const CK_ULONG *vl, CK_OBJECT_HANDLE *h) {
    CK_KEY_DERIVATION_STRING_DATA sd = { data, n };
    CK_MECHANISM m = { mech, &sd, sizeof sd };
    if (mech == CKM_CONCATENATE_BASE_AND_KEY) {      /* data: the second key */
        m.pParameter = data; m.ulParameterLen = sizeof(CK_OBJECT_HANDLE);
    }
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &kt, sizeof kt },
                         { CKA_TOKEN, &no, 1 },
                         { CKA_VALUE_LEN, (void*)vl, sizeof *vl } };
    *h = 0;
    return C_DeriveKey(s, &m, base, t, vl ? 4 : 3, h);
}
/* The value, of `n` bytes, is `want`. */
static int is(CK_OBJECT_HANDLE h, const CK_BYTE *want, CK_ULONG n) {
    CK_BYTE v[96]; CK_ATTRIBUTE a = { CKA_VALUE, v, sizeof v };
    return C_GetAttributeValue(s, h, &a, 1) == CKR_OK && a.ulValueLen == n
        && !memcmp(v, want, n);
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_DestroyObject); SYM(C_GetAttributeValue); SYM(C_WrapKey); SYM(C_UnwrapKey);
    SYM(C_DeriveKey); SYM(C_GenerateKeyPair); SYM(C_EncapsulateKey);

    printf("The length of a secret key (#71, #74)\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "secretlen", 9);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    for (int i = 0; i < 64; i++) bytes[i] = (CK_BYTE)(i * 37 + 5);
    char what[128];

    /* --- (I), (U), (D): type by length ------------------------------------ */
    CK_ULONG aes = CKK_AES;
    CK_ATTRIBUTE kt[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &aes, sizeof aes },
                          { CKA_VALUE, bytes, 32 }, { CKA_TOKEN, &no, 1 },
                          { CKA_WRAP, &yes, 1 }, { CKA_UNWRAP, &yes, 1 } };
    CK_OBJECT_HANDLE kek = 0;
    if (C_CreateObject(s, kt, 6, &kek)) { fprintf(stderr, "wrapping key\n"); return 2; }
    CK_MECHANISM kwp = { CKM_AES_KEY_WRAP_KWP, NULL, 0 };
    CK_BYTE blob[NL][96]; CK_ULONG bl[NL];
    CK_OBJECT_HANDLE base4 = generic(bytes, 4, 0, 1);
    for (int l = 0; l < NL; l++) {
        CK_OBJECT_HANDLE k = generic(bytes, L[l], 0, 1);
        bl[l] = sizeof blob[l];
        CK_RV rv = C_WrapKey(s, &kwp, kek, k, blob[l], &bl[l]);
        if (rv) { fprintf(stderr, "C_WrapKey, %lu bytes: 0x%lx\n", L[l], rv); return 2; }
    }
    for (size_t t = 0; t < NT; t++) {
        int im = 1, un = 1, de = 1;
        CK_ULONG type = T[t].kt;
        for (int l = 0; l < NL; l++) {
            CK_OBJECT_HANDLE h = 0;
            CK_ATTRIBUTE ct[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &type, sizeof type },
                                  { CKA_TOKEN, &no, 1 }, { CKA_VALUE, bytes, L[l] } };
            CK_RV rv = C_CreateObject(s, ct, 4, &h);
            im &= cell(T[t].name, L[l], fits(t, L[l]), rv, CKR_ATTRIBUTE_VALUE_INVALID,
                       CKR_ATTRIBUTE_VALUE_INVALID, h);
            h = 0;
            rv = C_UnwrapKey(s, &kwp, kek, blob[l], bl[l], ct, 3, &h);
            un &= cell(T[t].name, L[l], fits(t, L[l]), rv, CKR_KEY_TYPE_INCONSISTENT,
                       CKR_KEY_TYPE_INCONSISTENT, h);
            /* A DES type takes its own length out of a longer result; the
             * base's four bytes are in the clear. */
            const int des = type == CKK_DES || type == 0x1EUL || type == 0x14UL || type == CKK_DES3;
            const CK_ULONG n = des && L[l] > T[t].len[0] ? T[t].len[0] : L[l];
            rv = concat(CKM_CONCATENATE_BASE_AND_DATA, base4, bytes + 4, L[l] - 4, type, NULL, &h);
            de &= cell(T[t].name, n, fits(t, n), rv, CKR_TEMPLATE_INCONSISTENT,
                       CKR_TEMPLATE_INCOMPLETE, h);
        }
        snprintf(what, sizeof what, "(I) %s imported: its lengths and no other", T[t].name);
        ok(im, what);
        snprintf(what, sizeof what, "(U) %s unwrapped: its lengths and no other", T[t].name);
        ok(un, what);
        snprintf(what, sizeof what, "(D) %s derived: its lengths and no other", T[t].name);
        ok(de, what);
    }

    /* --- (L) CKA_VALUE_LEN ------------------------------------------------- */
    CK_BYTE v1[32], v2[16], joined[48];
    for (int i = 0; i < 32; i++) v1[i] = (CK_BYTE)(0x80 + i);
    for (int i = 0; i < 16; i++) v2[i] = (CK_BYTE)(0x10 + i);
    CK_OBJECT_HANDLE b = generic(v1, 32, 0, 1), k2 = generic(v2, 16, 0, 1), h = 0;
    const struct { CK_ULONG m; const char *name; void *p; int second_first; } C[] = {
        { CKM_CONCATENATE_BASE_AND_DATA, "BASE_AND_DATA", v2,  0 },
        { CKM_CONCATENATE_DATA_AND_BASE, "DATA_AND_BASE", v2,  1 },
        { CKM_CONCATENATE_BASE_AND_KEY,  "BASE_AND_KEY",  &k2, 0 },
    };
    const CK_ULONG too_long[] = { 49, 4097, (CK_ULONG)-1 / 8 + 1, (CK_ULONG)-1, 0 };
    for (int c = 0; c < 3; c++) {
        memcpy(joined, C[c].second_first ? v2 : v1, C[c].second_first ? 16 : 32);
        memcpy(joined + (C[c].second_first ? 16 : 32), C[c].second_first ? v1 : v2,
               C[c].second_first ? 32 : 16);
        int refused = 1, leading = 1;
        for (int i = 0; i < 5; i++) {
            CK_RV rv = concat(C[c].m, b, C[c].p, 16, CKK_GENERIC_SECRET, &too_long[i], &h);
            if (rv != CKR_ATTRIBUTE_VALUE_INVALID || h != 0) {
                printf("    CKA_VALUE_LEN %lu: 0x%lx\n", too_long[i], rv); refused = 0; }
        }
        snprintf(what, sizeof what, "(L) %s: 49 bytes of 48, CK_ULONG_MAX, 0: refused", C[c].name);
        ok(refused, what);
        /* Not through concat(): its template does not ask for a key whose
         * value can be read back. */
        for (CK_ULONG n = 1; n <= 48; n++) {
            CK_KEY_DERIVATION_STRING_DATA sd = { v2, 16 };
            CK_MECHANISM m = { C[c].m, &sd, sizeof sd };
            if (C[c].m == CKM_CONCATENATE_BASE_AND_KEY) { m.pParameter = &k2; m.ulParameterLen = sizeof k2; }
            CK_ATTRIBUTE t[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_TOKEN, &no, 1 },
                                 { CKA_SENSITIVE, &no, 1 }, { CKA_EXTRACTABLE, &yes, 1 },
                                 { CKA_VALUE_LEN, &n, sizeof n } };
            h = 0;
            CK_RV rv = C_DeriveKey(s, &m, b, t, 5, &h);
            if (rv != CKR_OK || !is(h, joined, n)) {
                printf("    CKA_VALUE_LEN %lu: 0x%lx\n", n, rv); leading = 0; }
            if (rv == CKR_OK) (void)C_DestroyObject(s, h);
        }
        snprintf(what, sizeof what, "(L) %s: 1 to 48 gives that many leading bytes", C[c].name);
        ok(leading, what);
    }
    {
        const CK_ULONG n32 = 32, n48 = 48;
        CK_RV r1 = concat(CKM_CONCATENATE_BASE_AND_DATA, b, v2, 16, CKK_AES, &n32, &h);
        ok(r1 == CKR_OK && value_len(h) == 32, "(L) CKK_AES, 32 bytes of the 48: made");
        CK_RV r2 = concat(CKM_CONCATENATE_BASE_AND_DATA, b, v2, 16, CKK_AES, &n48, &h);
        CK_RV r3 = concat(CKM_CONCATENATE_BASE_AND_DATA, b, v2, 16, CKK_AES, NULL, &h);
        snprintf(what, sizeof what, "(L) CKK_AES, all 48, asked or not: refused (0x%lx 0x%lx)", r2, r3);
        ok(r2 == CKR_ATTRIBUTE_VALUE_INVALID && r3 == CKR_TEMPLATE_INCOMPLETE, what);
    }

    /* --- (P) protected keys ------------------------------------------------ */
    const struct { const char *name; CK_BYTE sens, extr; } G[] = {
        { "sensitive", 1, 1 }, { "unextractable", 0, 0 } };
    for (int g = 0; g < 2; g++) {
        CK_OBJECT_HANDLE pb = generic(v1, 32, G[g].sens, G[g].extr);
        const CK_ULONG n1 = 1, n17 = 17, n31 = 31, n32 = 32, n47 = 47, n48 = 48;
        CK_RV r1 = concat(CKM_CONCATENATE_BASE_AND_DATA, pb, v2, 16, CKK_GENERIC_SECRET, &n1, &h);
        CK_RV r2 = concat(CKM_CONCATENATE_BASE_AND_DATA, pb, v2, 16, CKK_GENERIC_SECRET, &n31, &h);
        snprintf(what, sizeof what, "(P) %s base || data, 1 and 31 bytes: refused (0x%lx 0x%lx)",
                 G[g].name, r1, r2);
        ok(r1 == CKR_KEY_FUNCTION_NOT_PERMITTED && r2 == r1 && h == 0, what);
        r1 = concat(CKM_CONCATENATE_BASE_AND_DATA, pb, v2, 16, CKK_DES3, NULL, &h);
        snprintf(what, sizeof what, "(P) %s base || data as CKK_DES3: refused (0x%lx)", G[g].name, r1);
        ok(r1 == CKR_KEY_FUNCTION_NOT_PERMITTED && h == 0, what);
        r1 = concat(CKM_CONCATENATE_BASE_AND_DATA, pb, v2, 16, CKK_GENERIC_SECRET, &n32, &h);
        int whole = r1 == CKR_OK && value_len(h) == 32;
        r2 = concat(CKM_CONCATENATE_BASE_AND_DATA, pb, v2, 16, CKK_GENERIC_SECRET, &n47, &h);
        snprintf(what, sizeof what, "(P) %s base || data, 32 and 47: the base is whole, made", G[g].name);
        ok(whole && r2 == CKR_OK && value_len(h) == 47, what);

        r1 = concat(CKM_CONCATENATE_DATA_AND_BASE, pb, v2, 16, CKK_GENERIC_SECRET, &n17, &h);
        r2 = concat(CKM_CONCATENATE_DATA_AND_BASE, pb, v2, 16, CKK_GENERIC_SECRET, &n47, &h);
        snprintf(what, sizeof what, "(P) data || %s base, 17 and 47 bytes: refused (0x%lx 0x%lx)",
                 G[g].name, r1, r2);
        ok(r1 == CKR_KEY_FUNCTION_NOT_PERMITTED && r2 == r1 && h == 0, what);
        r1 = concat(CKM_CONCATENATE_DATA_AND_BASE, pb, v2, 16, CKK_GENERIC_SECRET, &n48, &h);
        ok(r1 == CKR_OK && value_len(h) == 48, "(P)   all 48: made");

        /* #48's victim, through a third way of cutting: 16 known bytes, then
         * one of the key's. */
        r1 = concat(CKM_CONCATENATE_BASE_AND_KEY, k2, &pb, 0, CKK_GENERIC_SECRET, &n17, &h);
        r2 = concat(CKM_CONCATENATE_BASE_AND_KEY, k2, &pb, 0, CKK_GENERIC_SECRET, &n47, &h);
        snprintf(what, sizeof what, "(P) known || %s key, 17 and 47 bytes: refused (0x%lx 0x%lx)",
                 G[g].name, r1, r2);
        ok(r1 == CKR_KEY_FUNCTION_NOT_PERMITTED && r2 == r1 && h == 0, what);
        r1 = concat(CKM_CONCATENATE_BASE_AND_KEY, k2, &pb, 0, CKK_GENERIC_SECRET, &n48, &h);
        ok(r1 == CKR_OK && value_len(h) == 48, "(P)   all 48: made");
    }

    /* --- (K) ML-KEM -------------------------------------------------------- */
    {
        CK_ULONG ps = CKP_ML_KEM_768, des = CKK_DES, n8 = 8;
        CK_ATTRIBUTE pt[] = { { CKA_PARAMETER_SET, &ps, sizeof ps }, { CKA_TOKEN, &no, 1 },
                              { CKA_ENCAPSULATE, &yes, 1 } };
        CK_ATTRIBUTE qt[] = { { CKA_TOKEN, &no, 1 }, { CKA_DECAPSULATE, &yes, 1 } };
        CK_MECHANISM kg = { CKM_ML_KEM_KEY_PAIR_GEN, NULL, 0 }, km = { CKM_ML_KEM, NULL, 0 };
        CK_OBJECT_HANDLE pub = 0, prv = 0;
        CK_RV rv = C_GenerateKeyPair(s, &kg, pt, 3, qt, 2, &pub, &prv);
        if (rv) { printf("  C_GenerateKeyPair(ML-KEM): 0x%lx\n", rv); fails++; }
        else {
            CK_BYTE ct[1600]; CK_ULONG cl = sizeof ct;
            CK_ATTRIBUTE t[] = { { CKA_CLASS, &sec, sizeof sec }, { CKA_KEY_TYPE, &des, sizeof des },
                                 { CKA_TOKEN, &no, 1 }, { CKA_VALUE_LEN, &n8, sizeof n8 } };
            h = 0;
            rv = C_EncapsulateKey(s, &km, pub, t, 3, ct, &cl, &h);
            snprintf(what, sizeof what, "(K) the 32-byte secret as CKK_DES: refused (0x%lx)", rv);
            ok(rv == CKR_TEMPLATE_INCONSISTENT && h == 0, what);
            cl = sizeof ct;
            rv = C_EncapsulateKey(s, &km, pub, t, 4, ct, &cl, &h);
            snprintf(what, sizeof what, "(K) CKA_VALUE_LEN 8 of it: made (0x%lx)", rv);
            ok(rv == CKR_OK && value_len(h) == 8, what);
        }
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
