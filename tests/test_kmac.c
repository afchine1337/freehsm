/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_kmac.c --- CKM_KMAC128 and CKM_KMAC256 (PKCS#11 v3.3 draft).
 *
 *   (1) NIST's six KMAC samples for SP 800-185, in one part and in several,
 *       signed and verified, with a CKK_KMAC and a CKK_GENERIC_SECRET key;
 *   (2) other MAC lengths: the length asked, and not the start of a longer
 *       MAC; the size query and a buffer too small;
 *   (3) a MAC, message, customization string or length that differs is
 *       refused;
 *   (4) wrong parameters and wrong keys are refused at Init;
 *   (5) the customization string is copied at Init;
 *   (6) what C_GetMechanismInfo says.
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
typedef struct { CK_ULONG ulMinKeySize, ulMaxKeySize; CK_FLAGS flags; } CK_MECHANISM_INFO;
typedef struct { CK_OBJECT_HANDLE hKey; CK_ULONG ulMacLength; void *pCustomizationString;
                 CK_ULONG ulCustomizationStringLen; } CK_KMAC_PARAMS;

#define CKR_OK                   0x000UL
#define CKR_KEY_SIZE_RANGE       0x062UL
#define CKR_KEY_TYPE_BAD         0x063UL   /* CKR_KEY_TYPE_INCONSISTENT */
#define CKR_NOT_PERMITTED        0x068UL   /* CKR_KEY_FUNCTION_NOT_PERMITTED */
#define CKR_PARAM_INVALID        0x071UL   /* CKR_MECHANISM_PARAM_INVALID */
#define CKR_SIGNATURE_INVALID    0x0C0UL
#define CKR_SIGNATURE_LEN_RANGE  0x0C1UL
#define CKR_BUFFER_TOO_SMALL     0x150UL
#define CKF_RW          6UL
#define CKF_SIGN        0x00000800UL
#define CKF_VERIFY      0x00002000UL
#define CKF_MESSAGE_ANY 0x0000007EUL
#define CKA_CLASS       0x000UL
#define CKA_TOKEN       0x001UL
#define CKA_VALUE       0x011UL
#define CKA_KEY_TYPE    0x100UL
#define CKA_SIGN        0x108UL
#define CKA_VERIFY      0x10AUL
#define CKK_GENERIC     0x10UL
#define CKK_AES         0x1FUL
#define CKK_KMAC        0x4EUL
#define CKM_KMAC128     0x1EUL
#define CKM_KMAC256     0x22UL
#define CKM_SHA256_HMAC 0x251UL
#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*), (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID, CK_BYTE*, CK_ULONG, CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID, CK_FLAGS, void*, void*, CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID, CK_ULONG, CK_MECHANISM_INFO*);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_SignUpdate)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_SignFinal)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifyUpdate)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifyFinal)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);

static int fails;
static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;

static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static size_t unhex(const char *h, CK_BYTE *out) {
    size_t n = strlen(h) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) { fprintf(stderr, "hex\n"); exit(2); }
        out[i] = (CK_BYTE)v;
    }
    return n;
}

static CK_OBJECT_HANDLE key(CK_ULONG type, const CK_BYTE *v, CK_ULONG n, CK_BYTE *sign) {
    CK_ULONG cls = 4 /* CKO_SECRET_KEY */;
    CK_BYTE val[1024];
    CK_OBJECT_HANDLE h = 0;
    memcpy(val, v, n);
    CK_ATTRIBUTE t[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &type, sizeof type },
                         { CKA_TOKEN, &no, 1 }, { CKA_VALUE, val, n },
                         { CKA_SIGN, sign, 1 }, { CKA_VERIFY, &yes, 1 } };
    CK_RV rv = C_CreateObject(s, t, 6, &h);
    if (rv != CKR_OK) { fprintf(stderr, "C_CreateObject, type 0x%lx: 0x%lx\n", type, rv); exit(2); }
    return h;
}

/* step 0: one part; otherwise parts of step bytes. */
static CK_RV sign(CK_ULONG mech, CK_OBJECT_HANDLE k, const char *cust, CK_ULONG clen,
                  CK_BYTE *data, CK_ULONG n, CK_ULONG step, CK_BYTE *mac, CK_ULONG len,
                  CK_ULONG *got) {
    CK_BYTE c[600];
    if (clen) memcpy(c, cust, clen);
    CK_KMAC_PARAMS p = { k, len, clen ? c : NULL, clen };
    CK_MECHANISM m = { mech, &p, sizeof p };
    CK_RV rv = C_SignInit(s, &m, k);
    if (rv != CKR_OK) return rv;
    if (!step) return C_Sign(s, data, n, mac, got);
    for (CK_ULONG i = 0; i < n; i += step)
        if ((rv = C_SignUpdate(s, data + i, n - i < step ? n - i : step)) != CKR_OK) return rv;
    return C_SignFinal(s, mac, got);
}

static CK_RV verify(CK_ULONG mech, CK_OBJECT_HANDLE k, const char *cust, CK_ULONG clen,
                    CK_BYTE *data, CK_ULONG n, CK_ULONG step, CK_BYTE *mac, CK_ULONG len,
                    CK_ULONG siglen) {
    CK_BYTE c[600];
    if (clen) memcpy(c, cust, clen);
    CK_KMAC_PARAMS p = { k, len, clen ? c : NULL, clen };
    CK_MECHANISM m = { mech, &p, sizeof p };
    CK_RV rv = C_VerifyInit(s, &m, k);
    if (rv != CKR_OK) return rv;
    if (!step) return C_Verify(s, data, n, mac, siglen);
    for (CK_ULONG i = 0; i < n; i += step)
        if ((rv = C_VerifyUpdate(s, data + i, n - i < step ? n - i : step)) != CKR_OK) return rv;
    return C_VerifyFinal(s, mac, siglen);
}

static CK_RV init(CK_ULONG mech, void *param, CK_ULONG plen, CK_OBJECT_HANDLE k) {
    CK_MECHANISM m = { mech, param, plen };
    CK_RV a = C_SignInit(s, &m, k);
    if (a == CKR_OK) C_SignInit(s, NULL, 0);
    CK_RV b = C_VerifyInit(s, &m, k);
    if (b == CKR_OK) C_VerifyInit(s, NULL, 0);
    return a == b ? a : ~0UL;
}

#define APP "My Tagged Application"
/* NIST's KMAC_samples.pdf: the key is 40..5F, the data 00..03 or 00..C7. */
static const struct { CK_ULONG mech, n; const char *cust, *mac; } SAMPLE[] = {
    { CKM_KMAC128, 4, "",
      "e5780b0d3ea6f7d3a429c5706aa43a00fadbd7d49628839e3187243f456ee14e" },
    { CKM_KMAC128, 4, APP,
      "3b1fba963cd8b0b59e8c1a6d71888b7143651af8ba0a7070c0979e2811324aa5" },
    { CKM_KMAC128, 200, APP,
      "1f5b4e6cca02209e0dcb5ca635b89a15e271ecc760071dfd805faa38f9729230" },
    { CKM_KMAC256, 4, APP,
      "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7"
      "f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd" },
    { CKM_KMAC256, 200, "",
      "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691"
      "589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69" },
    { CKM_KMAC256, 200, APP,
      "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9"
      "70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965" },
};

int main(void) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_GetMechanismInfo);
    SYM(C_CreateObject); SYM(C_SignInit); SYM(C_Sign); SYM(C_SignUpdate); SYM(C_SignFinal);
    SYM(C_VerifyInit); SYM(C_Verify); SYM(C_VerifyUpdate); SYM(C_VerifyFinal);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "kmac", 4);
    if (C_Initialize(NULL)
        || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN))
        || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "token setup\n"); return 2; }

    printf("KMAC (SP 800-185, PKCS#11 v3.3 draft)\n\n");
    CK_BYTE kv[600], data[200], mac[600], want[64], again[600];
    for (size_t i = 0; i < sizeof kv; i++) kv[i] = (CK_BYTE)(0x40 + i);
    for (size_t i = 0; i < sizeof data; i++) data[i] = (CK_BYTE)i;
    const CK_OBJECT_HANDLE kmac = key(CKK_KMAC, kv, 32, &yes), gen = key(CKK_GENERIC, kv, 32, &yes);
    CK_ULONG got;
    char what[100];

    /* (1) */
    for (size_t i = 0; i < sizeof SAMPLE / sizeof SAMPLE[0]; i++) {
        const CK_ULONG m = SAMPLE[i].mech, n = SAMPLE[i].n, cl = (CK_ULONG)strlen(SAMPLE[i].cust);
        const CK_ULONG l = (CK_ULONG)unhex(SAMPLE[i].mac, want);
        int good = 1;
        for (int j = 0; j < 2; j++)
            for (CK_ULONG step = 0; step < 8; step += 7) {
                const CK_OBJECT_HANDLE k = j ? gen : kmac;
                got = sizeof mac;
                good &= sign(m, k, SAMPLE[i].cust, cl, data, n, step, mac, l, &got) == CKR_OK
                     && got == l && !memcmp(mac, want, l)
                     && verify(m, k, SAMPLE[i].cust, cl, data, n, step, want, l, l) == CKR_OK;
            }
        snprintf(what, sizeof what, "(1) NIST sample %zu", i + 1);
        ok(good, what);
    }

    /* (2) */
    static const CK_ULONG LEN[] = { 4, 16, 33, 64, 65, 200, 256, 512 };
    for (int j = 0; j < 2; j++) {
        const CK_ULONG m = j ? CKM_KMAC256 : CKM_KMAC128;
        int good = 1, prefix = 0;
        CK_BYTE last[600] = { 0 };
        for (size_t i = 0; i < sizeof LEN / sizeof LEN[0]; i++) {
            CK_ULONG g2 = sizeof again;
            got = sizeof mac;
            memset(mac, 0xA5, sizeof mac);
            good &= sign(m, kmac, APP, 21, data, 200, 0, mac, LEN[i], &got) == CKR_OK
                 && got == LEN[i] && mac[LEN[i]] == 0xA5
                 && sign(m, kmac, APP, 21, data, 200, 9, again, LEN[i], &g2) == CKR_OK
                 && g2 == LEN[i] && !memcmp(mac, again, LEN[i])
                 && verify(m, kmac, APP, 21, data, 200, 0, mac, LEN[i], LEN[i]) == CKR_OK
                 && verify(m, kmac, APP, 21, data, 200, 9, mac, LEN[i], LEN[i]) == CKR_OK;
            if (i && !memcmp(last, mac, LEN[i - 1])) prefix = 1;
            memcpy(last, mac, sizeof mac);
        }
        snprintf(what, sizeof what, "(2) KMAC%s, MACs of 4 to 512 bytes", j ? "256" : "128");
        ok(good, what);
        ok(!prefix, "    a shorter MAC is not the start of a longer one");
    }
    {
        CK_KMAC_PARAMS p = { kmac, 200, NULL, 0 };
        CK_MECHANISM m = { CKM_KMAC256, &p, sizeof p };
        CK_ULONG a = 0, b = 199, c = sizeof mac;
        int good = C_SignInit(s, &m, kmac) == CKR_OK
                && C_Sign(s, data, 5, NULL, &a) == CKR_OK && a == 200
                && C_Sign(s, data, 5, mac, &b) == CKR_BUFFER_TOO_SMALL && b == 200
                && C_Sign(s, data, 5, mac, &c) == CKR_OK && c == 200;
        ok(good, "    C_Sign: the size, a buffer too small, then the MAC");
        a = 0; b = 199; c = sizeof again;
        good = C_SignInit(s, &m, kmac) == CKR_OK && C_SignUpdate(s, data, 5) == CKR_OK
            && C_SignFinal(s, NULL, &a) == CKR_OK && a == 200
            && C_SignFinal(s, again, &b) == CKR_BUFFER_TOO_SMALL && b == 200
            && C_SignFinal(s, again, &c) == CKR_OK && c == 200 && !memcmp(mac, again, 200);
        ok(good, "    C_SignFinal: the same");
        a = sizeof mac; b = sizeof again;
        good = sign(CKM_KMAC128, kmac, "", 0, data, 0, 0, mac, 32, &a) == CKR_OK
            && sign(CKM_KMAC128, kmac, "", 0, data, 0, 1, again, 32, &b) == CKR_OK
            && !memcmp(mac, again, 32);
        ok(good, "    an empty message, with and without parts");
    }

    /* (3) */
    for (CK_ULONG step = 0; step < 8; step += 7) {
        const CK_ULONG m = CKM_KMAC128;
        got = sizeof mac;
        int good = sign(m, kmac, APP, 21, data, 200, 0, mac, 32, &got) == CKR_OK
                && verify(m, kmac, APP, 20, data, 200, step, mac, 32, 32) == CKR_SIGNATURE_INVALID
                && verify(m, kmac, "", 0, data, 200, step, mac, 32, 32) == CKR_SIGNATURE_INVALID
                && verify(m, kmac, APP, 21, data, 199, step, mac, 32, 32) == CKR_SIGNATURE_INVALID
                && verify(m, kmac, APP, 21, data, 200, step, mac, 32, 31) == CKR_SIGNATURE_LEN_RANGE
                && verify(m, kmac, APP, 21, data, 200, step, mac, 32, 33) == CKR_SIGNATURE_LEN_RANGE
                && verify(m, kmac, APP, 21, data, 200, step, mac, 31, 31) == CKR_SIGNATURE_INVALID
                && verify(CKM_KMAC256, kmac, APP, 21, data, 200, step, mac, 32, 32)
                   == CKR_SIGNATURE_INVALID;
        mac[31] ^= 1;
        good &= verify(m, kmac, APP, 21, data, 200, step, mac, 32, 32) == CKR_SIGNATURE_INVALID;
        ok(good, step ? "    and in parts" : "(3) anything that differs is refused by C_Verify");
    }

    /* (4) */
    CK_BYTE cust[600]; memset(cust, 'c', sizeof cust);
    const CK_KMAC_PARAMS right = { kmac, 32, cust, 512 };
    CK_KMAC_PARAMS p = right;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_OK, "(4) a customization string of 512 bytes is taken");
    p.ulCustomizationStringLen = 513;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    one of 513 is refused");
    p.ulCustomizationStringLen = 3; p.pCustomizationString = NULL;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    a length without a pointer");
    p = right; p.ulMacLength = 0;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    a MAC length of 0, the XOF");
    p.ulMacLength = 3;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    a MAC of 3 bytes");
    p.ulMacLength = 513;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    a MAC of 513 bytes");
    p.ulMacLength = ~0UL;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    a MAC length of -1");
    p = right; p.hKey = gen;
    ok(init(CKM_KMAC128, &p, sizeof p, kmac) == CKR_PARAM_INVALID, "    another key in the parameter");
    p = right;
    ok(init(CKM_KMAC128, &p, sizeof p - 1, kmac) == CKR_PARAM_INVALID
       && init(CKM_KMAC128, &p, sizeof p + 1, kmac) == CKR_PARAM_INVALID
       && init(CKM_KMAC128, NULL, 0, kmac) == CKR_PARAM_INVALID, "    a parameter of another size, or none");
    {
        const CK_OBJECT_HANDLE aes = key(CKK_AES, kv, 32, &yes), mute = key(CKK_KMAC, kv, 32, &no),
                               k3 = key(CKK_KMAC, kv, 3, &yes), k4 = key(CKK_KMAC, kv, 4, &yes),
                               k512 = key(CKK_KMAC, kv, 512, &yes), k513 = key(CKK_KMAC, kv, 513, &yes);
        p.hKey = aes;
        ok(init(CKM_KMAC256, &p, sizeof p, aes) == CKR_KEY_TYPE_BAD, "    an AES key");
        p.hKey = mute;
        CK_MECHANISM m = { CKM_KMAC256, &p, sizeof p };
        ok(C_SignInit(s, &m, mute) == CKR_NOT_PERMITTED, "    a key without CKA_SIGN");
        p.hKey = k3;
        int good = init(CKM_KMAC256, &p, sizeof p, k3) == CKR_KEY_SIZE_RANGE;
        p.hKey = k513;
        good &= init(CKM_KMAC256, &p, sizeof p, k513) == CKR_KEY_SIZE_RANGE;
        ok(good, "    keys of 3 and 513 bytes");
        got = sizeof mac;
        good = sign(CKM_KMAC256, k4, "", 0, data, 9, 0, mac, 64, &got) == CKR_OK;
        got = sizeof mac;
        good &= sign(CKM_KMAC256, k512, "", 0, data, 9, 0, mac, 64, &got) == CKR_OK;
        ok(good, "    keys of 4 and 512 bytes are taken");
        CK_MECHANISM h = { CKM_SHA256_HMAC, NULL, 0 };
        ok(C_SignInit(s, &h, kmac) == CKR_KEY_TYPE_BAD, "    a CKK_KMAC key with HMAC");
    }

    /* (5) */
    {
        CK_ULONG a = sizeof mac, b = sizeof again;
        CK_BYTE c[] = "abc";
        p = (CK_KMAC_PARAMS){ kmac, 32, c, 3 };
        CK_MECHANISM m = { CKM_KMAC128, &p, sizeof p };
        int good = C_SignInit(s, &m, kmac) == CKR_OK;
        memset(c, 0, sizeof c);
        memset(&p, 0, sizeof p);
        good = good && C_Sign(s, data, 9, mac, &a) == CKR_OK
            && sign(CKM_KMAC128, kmac, "abc", 3, data, 9, 0, again, 32, &b) == CKR_OK
            && a == 32 && b == 32 && !memcmp(mac, again, 32);
        ok(good, "(5) the parameter may be reused after Init");
    }

    /* (6) */
    CK_MECHANISM_INFO i1, i2;
    ok(C_GetMechanismInfo(0, CKM_KMAC128, &i1) == CKR_OK && C_GetMechanismInfo(0, CKM_KMAC256, &i2) == CKR_OK
       && i1.ulMinKeySize == 4 && i1.ulMaxKeySize == 512 && i2.ulMinKeySize == 4 && i2.ulMaxKeySize == 512
       && (i1.flags & i2.flags & CKF_SIGN) && (i1.flags & i2.flags & CKF_VERIFY)
       && !((i1.flags | i2.flags) & CKF_MESSAGE_ANY),
       "(6) C_GetMechanismInfo: 4 to 512 bytes, sign and verify");

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
