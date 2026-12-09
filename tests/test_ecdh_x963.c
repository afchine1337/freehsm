/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_ecdh_x963.c --- CKM_ECDH1_DERIVE with the ANSI X9.63 KDFs
 * (CKD_SHA*_KDF).
 *
 * PKCS#11 v3.2 §6.3.16: with a KDF other than CKD_NULL, the derived key is
 * the KDF of the shared secret Z and the shared data. ANSI X9.63 (SEC 1
 * §3.6.1): K = Hash(Z || 00000001 || SharedInfo) || Hash(Z || 00000002 ||
 * SharedInfo) || ..., cut to the key's length. Only CKD_NULL was taken
 * before; CMS (RFC 5753) uses these, and pkcs11-provider's CI ran FreeHSM
 * with SUPPORT_ECDH_X963_KDF=0.
 *
 * The expected values are built here from Z (CKD_NULL, read back) and the
 * module's own C_Digest, not from OpenSSL's X963KDF, so the KDF path is
 * checked against the construction rather than against itself.
 *
 * What is asserted, between two P-256 keys made by the module:
 *   (1) CKD_SHA256_KDF, shared data, CKA_VALUE_LEN 32: H(Z||1||SD)
 *   (2) the other side, from its own key and the first's point: the same key
 *   (3) CKA_VALUE_LEN 80, longer than Z and than one hash: H(Z||1||SD) ||
 *       H(Z||2||SD) || first 16 bytes of H(Z||3||SD)
 *   (4) generic secret, no CKA_VALUE_LEN: 32 bytes, as under CKD_NULL
 *   (5) CKD_SHA512_KDF, no shared data, AES 16: first 16 of H(Z||1)
 *   (6) CKD_SHA3_256_KDF, shared data, CKA_VALUE_LEN 32: SHA3-256(Z||1||SD)
 *   (7) shared data length 4 with a NULL pointer: CKR_MECHANISM_PARAM_INVALID
 *   (8) CKD_SHA256_KDF_SP800 (0x10), not taken: CKR_MECHANISM_PARAM_INVALID
 *   (9) CKA_VALUE_LEN 4097: CKR_ATTRIBUTE_VALUE_INVALID
 * ========================================================================= */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG kdf; CK_ULONG ulSharedDataLen; void *pSharedData;
                 CK_ULONG ulPublicDataLen; void *pPublicData; } CK_ECDH1_DERIVE_PARAMS;

#define CKR_OK                       0UL
#define CKR_ATTRIBUTE_VALUE_INVALID  0x13UL
#define CKR_MECHANISM_PARAM_INVALID  0x71UL
#define CKF_RW              6UL
#define CKA_CLASS           0x000UL
#define CKA_VALUE           0x011UL
#define CKA_KEY_TYPE        0x100UL
#define CKA_SENSITIVE       0x103UL
#define CKA_DERIVE          0x10CUL
#define CKA_VALUE_LEN       0x161UL
#define CKA_EXTRACTABLE     0x162UL
#define CKA_EC_PARAMS       0x180UL
#define CKA_EC_POINT        0x181UL
#define CKO_SECRET_KEY      4UL
#define CKK_GENERIC_SECRET  0x10UL
#define CKK_AES             0x1FUL
#define CKM_SHA256          0x250UL
#define CKM_SHA512          0x270UL
#define CKM_SHA3_256        0x2B0UL
#define CKM_EC_KEY_PAIR_GEN 0x1040UL
#define CKM_ECDH1_DERIVE    0x1050UL
#define CKD_NULL            0x01UL
#define CKD_SHA256_KDF      0x06UL
#define CKD_SHA512_KDF      0x08UL
#define CKD_SHA3_256_KDF    0x0BUL
#define CKD_SHA256_KDF_SP800 0x10UL

#define SO_PIN   "So-Pin-ecdhx"
#define USER_PIN "Us-Pin-ecdhx"

static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_DeriveKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,
                            CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DigestInit)(CK_SESSION_HANDLE,CK_MECHANISM*);
static CK_RV (*C_Digest)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-68s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;

/* A P-256 key pair; the public point into pt / *pl. */
static CK_OBJECT_HANDLE pair(CK_BYTE *pt, CK_ULONG *pl) {
    static const CK_BYTE p256[] = { 0x06,0x08,0x2A,0x86,0x48,0xCE,0x3D,0x03,0x01,0x07 };
    CK_BYTE t = 1;
    CK_ATTRIBUTE pub_t[] = { { CKA_EC_PARAMS, (void *)p256, sizeof p256 }, { CKA_DERIVE, &t, 1 } };
    CK_ATTRIBUTE prv_t[] = { { CKA_DERIVE, &t, 1 } };
    CK_MECHANISM kg = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_OBJECT_HANDLE pub = 0, prv = 0;
    if (C_GenerateKeyPair(s, &kg, pub_t, 2, prv_t, 1, &pub, &prv) != CKR_OK) return 0;
    CK_ATTRIBUTE q = { CKA_EC_POINT, pt, *pl };
    if (C_GetAttributeValue(s, pub, &q, 1) != CKR_OK) return 0;
    *pl = q.ulValueLen;
    return prv;
}

/* Derive from `base` and the peer point under `kdf` with shared data sd / sdl;
 * key type `kt`, CKA_VALUE_LEN `vl` unless it is (CK_ULONG)-1. The value read
 * back into out / *ol. */
static CK_RV derive(CK_OBJECT_HANDLE base, CK_BYTE *pt, CK_ULONG pl, CK_ULONG kdf,
                    void *sd, CK_ULONG sdl, CK_ULONG kt, CK_ULONG vl,
                    CK_BYTE *out, CK_ULONG *ol) {
    CK_ECDH1_DERIVE_PARAMS p = { kdf, sdl, sd, pl, pt };
    CK_MECHANISM m = { CKM_ECDH1_DERIVE, &p, sizeof p };
    CK_ULONG cls = CKO_SECRET_KEY;
    CK_BYTE f = 0, t = 1;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_SENSITIVE, &f, 1 }, { CKA_EXTRACTABLE, &t, 1 },
        { CKA_VALUE_LEN, &vl, sizeof vl },
    };
    CK_OBJECT_HANDLE k = 0;
    CK_RV rv = C_DeriveKey(s, &m, base, tmpl, vl == (CK_ULONG)-1 ? 4 : 5, &k);
    if (rv != CKR_OK) return rv;
    CK_ATTRIBUTE v = { CKA_VALUE, out, *ol };
    rv = C_GetAttributeValue(s, k, &v, 1);
    *ol = v.ulValueLen;
    return rv;
}

/* X9.63 by hand: n bytes of Hash(Z || counter || sd) for counter = 1, 2, ...
 * with the module's C_Digest. Returns 0 on failure. */
static int x963(CK_ULONG hmech, const CK_BYTE *z, CK_ULONG zl, const CK_BYTE *sd,
                CK_ULONG sdl, CK_BYTE *out, CK_ULONG n) {
    CK_BYTE in[256], h[64];
    CK_ULONG done = 0;
    for (unsigned c = 1; done < n; ++c) {
        CK_ULONG il = 0;
        memcpy(in, z, zl); il += zl;
        in[il++] = (CK_BYTE)(c >> 24); in[il++] = (CK_BYTE)(c >> 16);
        in[il++] = (CK_BYTE)(c >> 8);  in[il++] = (CK_BYTE)c;
        if (sdl) { memcpy(in + il, sd, sdl); il += sdl; }
        CK_MECHANISM m = { hmech, NULL, 0 };
        CK_ULONG hl = sizeof h;
        if (C_DigestInit(s, &m) != CKR_OK || C_Digest(s, in, il, h, &hl) != CKR_OK) return 0;
        CK_ULONG take = n - done < hl ? n - done : hl;
        memcpy(out + done, h, take);
        done += take;
    }
    return 1;
}

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    CK_RV (*C_Initialize)(void*);
    CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
    CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
    CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
    CK_RV (*C_Logout)(CK_SESSION_HANDLE);
    CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
    #define SYM(n) *(void**)&n = dlsym(lib, #n); \
                   if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; }
    SYM(C_Initialize) SYM(C_InitToken) SYM(C_OpenSession) SYM(C_Login)
    SYM(C_Logout) SYM(C_InitPIN) SYM(C_GenerateKeyPair) SYM(C_GetAttributeValue)
    SYM(C_DeriveKey) SYM(C_DigestInit) SYM(C_Digest)

    printf("CKM_ECDH1_DERIVE, ANSI X9.63 KDFs\n\n");
    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "ecdhx963", 8);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE *)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE *)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup failed\n"); return 2;
    }

    CK_BYTE pa[160], pb[160];
    CK_ULONG la = sizeof pa, lb = sizeof pb;
    CK_OBJECT_HANDLE a = pair(pa, &la);
    CK_OBJECT_HANDLE b = pair(pb, &lb);
    if (!a || !b) { fprintf(stderr, "P-256 key pairs\n"); return 2; }

    const CK_ULONG NONE = (CK_ULONG)-1;
    static CK_BYTE sd[] = "FreeHSM X9.63 shared info";
    const CK_ULONG sdl = sizeof sd - 1;
    CK_BYTE z[66], v[128], w[128], e[128];
    CK_ULONG zl = sizeof z, vl, wl;
    CK_RV rv;
    char what[112];

    if (derive(a, pb, lb, CKD_NULL, NULL, 0, CKK_GENERIC_SECRET, NONE, z, &zl) != CKR_OK
        || zl != 32) {
        fprintf(stderr, "CKD_NULL: Z\n"); return 2;
    }

    /* (1) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF, sd, sdl, CKK_GENERIC_SECRET, 32, v, &vl);
    ok(rv == CKR_OK && vl == 32 && x963(CKM_SHA256, z, zl, sd, sdl, e, 32)
       && memcmp(v, e, 32) == 0,
       "(1) CKD_SHA256_KDF, shared data, 32 bytes: H(Z||1||SD)");

    /* (2) */
    wl = sizeof w;
    rv = derive(b, pa, la, CKD_SHA256_KDF, sd, sdl, CKK_GENERIC_SECRET, 32, w, &wl);
    ok(rv == CKR_OK && wl == 32 && memcmp(v, w, 32) == 0,
       "(2) the other side derives the same key");

    /* (3) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF, sd, sdl, CKK_GENERIC_SECRET, 80, v, &vl);
    ok(rv == CKR_OK && vl == 80 && x963(CKM_SHA256, z, zl, sd, sdl, e, 80)
       && memcmp(v, e, 80) == 0,
       "(3) CKA_VALUE_LEN 80: three counter blocks");

    /* (4) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF, sd, sdl, CKK_GENERIC_SECRET, NONE, v, &vl);
    ok(rv == CKR_OK && vl == 32 && x963(CKM_SHA256, z, zl, sd, sdl, e, 32)
       && memcmp(v, e, 32) == 0,
       "(4) generic secret, no CKA_VALUE_LEN: 32 bytes");

    /* (5) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA512_KDF, NULL, 0, CKK_AES, 16, v, &vl);
    ok(rv == CKR_OK && vl == 16 && x963(CKM_SHA512, z, zl, NULL, 0, e, 16)
       && memcmp(v, e, 16) == 0,
       "(5) CKD_SHA512_KDF, no shared data, AES 16: H(Z||1)");

    /* (6) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA3_256_KDF, sd, sdl, CKK_GENERIC_SECRET, 32, v, &vl);
    ok(rv == CKR_OK && vl == 32 && x963(CKM_SHA3_256, z, zl, sd, sdl, e, 32)
       && memcmp(v, e, 32) == 0,
       "(6) CKD_SHA3_256_KDF, shared data, 32 bytes: SHA3-256(Z||1||SD)");

    /* (7) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF, NULL, 4, CKK_GENERIC_SECRET, 32, v, &vl);
    snprintf(what, sizeof what, "(7) shared data length 4, NULL pointer: CKR_MECHANISM_PARAM_INVALID (0x%lx)", rv);
    ok(rv == CKR_MECHANISM_PARAM_INVALID, what);

    /* (8) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF_SP800, sd, sdl, CKK_GENERIC_SECRET, 32, v, &vl);
    snprintf(what, sizeof what, "(8) CKD_SHA256_KDF_SP800: CKR_MECHANISM_PARAM_INVALID (0x%lx)", rv);
    ok(rv == CKR_MECHANISM_PARAM_INVALID, what);

    /* (9) */
    vl = sizeof v;
    rv = derive(a, pb, lb, CKD_SHA256_KDF, sd, sdl, CKK_GENERIC_SECRET, 4097, v, &vl);
    snprintf(what, sizeof what, "(9) CKA_VALUE_LEN 4097: CKR_ATTRIBUTE_VALUE_INVALID (0x%lx)", rv);
    ok(rv == CKR_ATTRIBUTE_VALUE_INVALID, what);

    printf("\n%s : %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
