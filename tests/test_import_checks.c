/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_import_checks.c --- C_CreateObject checks the keys it is given (#76).
 *
 *   (E) an Ed25519 or Ed448 public key: keys are imported, bare and wrapped,
 *       and an RFC 8032 signature verifies with one; encodings of no point,
 *       y not reduced, and the points of small order are refused. OpenSSL's
 *       default provider takes them all, and under the neutral element the
 *       signature R = neutral, S = 0 verifies on any message;
 *   (S) CKA_SEED beside the CKA_VALUE of an ML-KEM or ML-DSA private key:
 *       the key's own seed is taken, one of another length or of another key
 *       is refused, and so is a seed alone. Reading it back is in
 *       test_pqc_seed.c.
 *
 * The points of (E) were computed apart from the module, with the cofactor
 * multiplied out. The keys of (S) are expanded from their seeds by libcrypto
 * here, in this process's own library context.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                       0x000UL
#define CKR_ATTRIBUTE_VALUE_INVALID  0x013UL
#define CKR_TEMPLATE_INCONSISTENT    0x0D1UL
#define CKF_RW                       6UL
#define CKA_CLASS                    0x000UL
#define CKA_TOKEN                    0x001UL
#define CKA_VALUE                    0x011UL
#define CKA_KEY_TYPE                 0x100UL
#define CKA_VERIFY                   0x10AUL
#define CKA_EC_PARAMS                0x180UL
#define CKA_EC_POINT                 0x181UL
#define CKA_PARAMETER_SET            0x61DUL
#define CKA_SEED                     0x637UL
#define CKO_PUBLIC_KEY               2UL
#define CKO_PRIVATE_KEY              3UL
#define CKK_EC_EDWARDS               0x40UL
#define CKK_ML_KEM                   0x49UL
#define CKK_ML_DSA                   0x4AUL
#define CKM_EDDSA                    0x1057UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;

static size_t unhex(const char *h, CK_BYTE *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) { unsigned v = 0; sscanf(h + 2 * i, "%2x", &v); out[i] = (CK_BYTE)v; }
    return n;
}

/* --- (E) ------------------------------------------------------------------ */
static const struct { int ed448, good; const char *what, *hex; } P[] = {
    { 0, 1, "Ed25519, RFC 8032 test 1",
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" },
    { 0, 1, "Ed25519, a key with a small-order part",
      "6db46ee9d239c9e974fa55ed0d4a007685d703311045e5f34ba5eaf8fa969aea" },
    { 0, 0, "Ed25519, y = 2: no point",
      "0200000000000000000000000000000000000000000000000000000000000000" },
    { 0, 0, "Ed25519, the neutral element",
      "0100000000000000000000000000000000000000000000000000000000000000" },
    { 0, 0, "Ed25519, the neutral element, x = -0",
      "0100000000000000000000000000000000000000000000000000000000000080" },
    { 0, 0, "Ed25519, order 2",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
    { 0, 0, "Ed25519, order 4",
      "0000000000000000000000000000000000000000000000000000000000000000" },
    { 0, 0, "Ed25519, order 4, the other",
      "0000000000000000000000000000000000000000000000000000000000000080" },
    { 0, 0, "Ed25519, order 8",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05" },
    { 0, 0, "Ed25519, order 8, the second",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85" },
    { 0, 0, "Ed25519, order 8, the third",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a" },
    { 0, 0, "Ed25519, order 8, the fourth",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa" },
    { 0, 0, "Ed25519, y = p + 1",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f" },
    { 1, 1, "Ed448, RFC 8032's blank test",
      "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778"
      "edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180" },
    { 1, 0, "Ed448, y = 2: no point",
      "0200000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000000000000000000000000000000" },
    { 1, 0, "Ed448, the neutral element",
      "0100000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000000000000000000000000000000" },
    { 1, 0, "Ed448, order 2",
      "fefffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffff"
      "ffffffffffffffffffffffffffffffffffffffffffffffff00" },
    { 1, 0, "Ed448, order 4",
      "0000000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000000000000000000000000000000" },
    { 1, 0, "Ed448, order 4, the other",
      "0000000000000000000000000000000000000000000000000000000000000000"
      "00000000000000000000000000000000000000000000000080" },
};

static CK_RV import_ed(int ed448, CK_BYTE *pt, CK_ULONG n, CK_OBJECT_HANDLE *h) {
    static CK_BYTE oid[2][5] = { { 0x06, 0x03, 0x2B, 0x65, 0x70 }, { 0x06, 0x03, 0x2B, 0x65, 0x71 } };
    CK_ULONG c = CKO_PUBLIC_KEY, kt = CKK_EC_EDWARDS;
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &c, sizeof c }, { CKA_KEY_TYPE, &kt, sizeof kt },
                         { CKA_TOKEN, &no, 1 }, { CKA_VERIFY, &yes, 1 },
                         { CKA_EC_PARAMS, oid[ed448], 5 }, { CKA_EC_POINT, pt, n } };
    *h = 0;
    return C_CreateObject(s, t, 6, h);
}

/* --- (S) ------------------------------------------------------------------ */
static const struct { const char *name; CK_ULONG kt, ps, seed; } K[] = {
    { "ML-KEM-512", CKK_ML_KEM, 1, 64 }, { "ML-KEM-768", CKK_ML_KEM, 2, 64 },
    { "ML-KEM-1024", CKK_ML_KEM, 3, 64 },
    { "ML-DSA-44", CKK_ML_DSA, 1, 32 },  { "ML-DSA-65", CKK_ML_DSA, 2, 32 },
    { "ML-DSA-87", CKK_ML_DSA, 3, 32 },
};

static size_t expand(const char *alg, CK_BYTE *seed, size_t sl, CK_BYTE *out, size_t cap) {
    EVP_PKEY *k = NULL;
    size_t n = cap;
    OSSL_PARAM p[2] = { OSSL_PARAM_construct_octet_string("seed", seed, sl),
                        OSSL_PARAM_construct_end() };
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!c || EVP_PKEY_fromdata_init(c) != 1
        || EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, p) != 1
        || EVP_PKEY_get_raw_private_key(k, out, &n) != 1) n = 0;
    EVP_PKEY_free(k); EVP_PKEY_CTX_free(c);
    return n;
}

/* seed NULL: none given. value NULL: none given. */
static CK_RV import_pq(int i, CK_BYTE *value, CK_ULONG n, CK_BYTE *seed, CK_ULONG sl,
                       CK_OBJECT_HANDLE *h) {
    CK_ULONG c = CKO_PRIVATE_KEY, kt = K[i].kt, ps = K[i].ps, m = 4;
    CK_ATTRIBUTE t[6] = { { CKA_CLASS, &c, sizeof c }, { CKA_KEY_TYPE, &kt, sizeof kt },
                          { CKA_TOKEN, &no, 1 }, { CKA_PARAMETER_SET, &ps, sizeof ps } };
    if (value) t[m++] = (CK_ATTRIBUTE){ CKA_VALUE, value, n };
    if (seed)  t[m++] = (CK_ATTRIBUTE){ CKA_SEED, seed, sl };
    *h = 0;
    return C_CreateObject(s, t, m, h);
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_VerifyInit); SYM(C_Verify);

    printf("C_CreateObject checks imported keys (#76)\n\n");
    OSSL_PROVIDER *dflt = OSSL_PROVIDER_load(NULL, "default");
    if (!dflt) { fprintf(stderr, "no default provider\n"); return 2; }
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "importchk", 9);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    char what[128];
    CK_OBJECT_HANDLE h = 0, rfc = 0;
    for (size_t i = 0; i < sizeof P / sizeof P[0]; i++) {
        CK_BYTE w[64];
        CK_ULONG n = unhex(P[i].hex, w + 2);
        w[0] = 0x04; w[1] = (CK_BYTE)n;
        CK_RV r1 = import_ed(P[i].ed448, w + 2, n, &h);
        if (i == 0) rfc = h;
        int good = P[i].good ? r1 == CKR_OK && h != 0
                             : r1 == CKR_ATTRIBUTE_VALUE_INVALID && h == 0;
        CK_RV r2 = import_ed(P[i].ed448, w, n + 2, &h);
        good = good && r2 == r1 && (h != 0) == P[i].good;
        if (!good) printf("    bare 0x%lx, wrapped 0x%lx\n", r1, r2);
        snprintf(what, sizeof what, "(E) %s: %s", P[i].what, P[i].good ? "imported" : "refused");
        ok(good, what);
    }
    {
        CK_BYTE sig[64], empty = 0;
        unhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
              "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", sig);
        CK_MECHANISM m = { CKM_EDDSA, NULL, 0 };
        CK_RV rv = C_VerifyInit(s, &m, rfc);
        if (rv == CKR_OK) rv = C_Verify(s, &empty, 0, sig, 64);
        snprintf(what, sizeof what, "(E) RFC 8032 test 1 verifies with it (0x%lx)", rv);
        ok(rv == CKR_OK, what);
    }

    for (int i = 0; i < (int)(sizeof K / sizeof K[0]); i++) {
        CK_BYTE seed[65], other[64], value[5000];
        for (int j = 0; j < 65; j++) seed[j] = (CK_BYTE)(j * 7 + i);
        memcpy(other, seed, 64); other[0] ^= 1;
        const CK_ULONG sl = K[i].seed;
        const CK_ULONG n = expand(K[i].name, seed, sl, value, sizeof value);
        if (!n) { snprintf(what, sizeof what, "(S) %s: seed expanded", K[i].name); ok(0, what); continue; }
        CK_RV r0 = import_pq(i, value, n, NULL, 0, &h); int a = r0 == CKR_OK && h != 0;
        CK_RV r1 = import_pq(i, value, n, seed, sl, &h); a = a && r1 == CKR_OK && h != 0;
        snprintf(what, sizeof what, "(S) %s: value alone, with its seed: imported (0x%lx 0x%lx)",
                 K[i].name, r0, r1);
        ok(a, what);
        r0 = import_pq(i, value, n, seed, sl - 1, &h); a = h == 0;
        r1 = import_pq(i, value, n, seed, sl + 1, &h); a = a && h == 0;
        snprintf(what, sizeof what, "(S) %s: a byte short, a byte long: refused (0x%lx 0x%lx)",
                 K[i].name, r0, r1);
        ok(a && r0 == CKR_ATTRIBUTE_VALUE_INVALID && r1 == r0, what);
        r0 = import_pq(i, value, n, other, sl, &h); a = h == 0;
        /* ML-KEM's last 32 bytes are z, which only implicit rejection uses:
         * a seed wrong there alone is another key's too. */
        memcpy(other, seed, 64); other[sl - 1] ^= 1;
        r1 = import_pq(i, value, n, other, sl, &h); a = a && h == 0;
        snprintf(what, sizeof what, "(S) %s: another key's seed: refused (0x%lx 0x%lx)",
                 K[i].name, r0, r1);
        ok(a && r0 == CKR_TEMPLATE_INCONSISTENT && r1 == r0, what);
        r0 = import_pq(i, NULL, 0, seed, sl, &h);
        snprintf(what, sizeof what, "(S) %s: the seed alone: refused (0x%lx)", K[i].name, r0);
        ok(r0 != CKR_OK && h == 0, what);
    }

    C_Finalize(NULL);
    OSSL_PROVIDER_unload(dflt);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
