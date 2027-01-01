/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_sig_len.c --- a signature or MAC of the wrong length.
 *
 * PKCS#11 v3.2 has CKR_SIGNATURE_LEN_RANGE for one that its length alone
 * shows to be invalid. It was CKR_SIGNATURE_INVALID.
 *
 *   (L) for each kind of key: empty, a byte short, a byte long, and twice the
 *       length are CKR_SIGNATURE_LEN_RANGE from C_Verify, C_VerifyFinal and
 *       C_VerifySignature; the right length with a byte changed is
 *       CKR_SIGNATURE_INVALID; each ends the operation, and the signature
 *       still verifies;
 *   (Z) RSA-PSS and CKM_RSA_X_509: a signature that starts with a zero byte
 *       verifies whole, and not without that byte. OpenSSL takes both;
 *   (E) ECDSA is the exception (v3.2 §6.3.1): r and s may be written shorter,
 *       in two halves of the same length. A P-521 signature whose halves both
 *       start with a zero byte verifies without them; an odd length is
 *       CKR_SIGNATURE_LEN_RANGE, and an even one that cuts anything else
 *       CKR_SIGNATURE_INVALID;
 *   (N) C_Verify with a NULL signature: CKR_ARGUMENTS_BAD with a length,
 *       CKR_SIGNATURE_LEN_RANGE without.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG hashAlg, mgf, sLen; } CK_RSA_PKCS_PSS_PARAMS;

#define CKR_OK                   0x000UL
#define CKR_ARGUMENTS_BAD        0x007UL
#define CKR_MECHANISM_INVALID    0x070UL
#define CKR_SIGNATURE_INVALID    0x0C0UL
#define CKR_SIGNATURE_LEN_RANGE  0x0C1UL
#define CKF_RW                   6UL
#define CKA_CLASS                0x000UL
#define CKA_TOKEN                0x001UL
#define CKA_VALUE                0x011UL
#define CKA_KEY_TYPE             0x100UL
#define CKA_SIGN                 0x108UL
#define CKA_VERIFY               0x10AUL
#define CKA_MODULUS              0x120UL
#define CKA_MODULUS_BITS         0x121UL
#define CKA_PUBLIC_EXPONENT      0x122UL
#define CKA_EC_PARAMS            0x180UL
#define CKA_PARAMETER_SET        0x61DUL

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
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_ATTRIBUTE*, CK_ULONG,
                                  CK_ATTRIBUTE*, CK_ULONG, CK_OBJECT_HANDLE*, CK_OBJECT_HANDLE*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifyUpdate)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifyFinal)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifySignatureInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE,
                                      CK_BYTE*, CK_ULONG);
static CK_RV (*C_VerifySignature)(CK_SESSION_HANDLE, CK_BYTE*, CK_ULONG);

static int fails;
static void ok(int cond, const char *what) {
    printf("  %-72s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_SESSION_HANDLE s;
static CK_BYTE yes = 1, no = 0;
static CK_BYTE msg[] = "a message of some forty bytes, for a test";
#define ML ((CK_ULONG)sizeof msg - 1)

/* way 0: C_Verify; 1: C_VerifyUpdate twice and C_VerifyFinal;
 * 2: C_VerifySignature. */
static CK_RV verify(int way, CK_MECHANISM *m, CK_OBJECT_HANDLE k, CK_BYTE *d, CK_ULONG dl,
                    CK_BYTE *sig, CK_ULONG sl) {
    CK_RV rv = way == 2 ? C_VerifySignatureInit(s, m, k, sig, sl) : C_VerifyInit(s, m, k);
    if (rv != CKR_OK) return rv;
    if (way == 0) return C_Verify(s, d, dl, sig, sl);
    if (way == 2) return C_VerifySignature(s, d, dl);
    rv = C_VerifyUpdate(s, d, 7);
    if (rv == CKR_OK) rv = C_VerifyUpdate(s, d + 7, dl - 7);
    return rv == CKR_OK ? C_VerifyFinal(s, sig, sl) : rv;
}

/* (L) for one mechanism. Every call but the first would be
 * CKR_OPERATION_ACTIVE if the one before had left its operation open. */
static void lengths(const char *name, CK_MECHANISM *m, CK_OBJECT_HANDLE sk, CK_OBJECT_HANDLE vk) {
    static const char *WAY[] = { "C_Verify", "in parts", "C_VerifySignature" };
    static CK_BYTE sig[2 * 20000];
    char what[160];
    CK_ULONG sl = 20000;
    memset(sig, 0, sizeof sig);
    CK_RV rv = C_SignInit(s, m, sk);
    if (rv == CKR_OK) rv = C_Sign(s, msg, ML, sig, &sl);
    if (rv != CKR_OK) {
        snprintf(what, sizeof what, "%s: signs (0x%lx)", name, rv);
        ok(0, what);
        return;
    }
    for (int w = 0; w < 3; ++w) {
        const CK_RV e = verify(w, m, vk, msg, ML, sig, 0);
        const CK_RV a = verify(w, m, vk, msg, ML, sig, sl - 1);
        const CK_RV b = verify(w, m, vk, msg, ML, sig, sl + 1);
        const CK_RV c = verify(w, m, vk, msg, ML, sig, 2 * sl);
        sig[sl / 2] ^= 1;
        const CK_RV d = verify(w, m, vk, msg, ML, sig, sl);
        sig[sl / 2] ^= 1;
        const CK_RV g = verify(w, m, vk, msg, ML, sig, sl);
        snprintf(what, sizeof what, "%s, %s (0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx)",
                 name, WAY[w], e, a, b, c, d, g);
        ok(e == CKR_SIGNATURE_LEN_RANGE && a == CKR_SIGNATURE_LEN_RANGE
           && b == CKR_SIGNATURE_LEN_RANGE && c == CKR_SIGNATURE_LEN_RANGE
           && d == CKR_SIGNATURE_INVALID && g == CKR_OK, what);
    }
}

static int pair(CK_ULONG gen, CK_ATTRIBUTE *own, CK_ULONG n, CK_OBJECT_HANDLE *vk, CK_OBJECT_HANDLE *sk) {
    CK_MECHANISM m = { gen, NULL, 0 };
    CK_ATTRIBUTE pt[4] = { { CKA_TOKEN, &no, 1 }, { CKA_VERIFY, &yes, 1 } };
    CK_ATTRIBUTE vt[2] = { { CKA_TOKEN, &no, 1 }, { CKA_SIGN, &yes, 1 } };
    for (CK_ULONG i = 0; i < n; ++i) pt[2 + i] = own[i];
    const CK_RV rv = C_GenerateKeyPair(s, &m, pt, 2 + n, vt, 2, vk, sk);
    if (rv != CKR_OK) printf("  C_GenerateKeyPair 0x%lx: 0x%lx\n", gen, rv);
    return rv == CKR_OK;
}

/* A signature by OpenSSL that starts with a zero byte, one in about 200:
 * RSA-PSS over d, or the bare RSA operation on it. d changes until one does. */
static int zero_first(EVP_PKEY *k, int pss, CK_BYTE *d, size_t dl, CK_BYTE sig[256]) {
    for (unsigned i = 1; i < 20000; ++i) {
        size_t sl = 256;
        int good;
        memcpy(d + dl - sizeof i, &i, sizeof i);
        if (pss) {
            EVP_MD_CTX *c = EVP_MD_CTX_new();
            EVP_PKEY_CTX *p = NULL;
            good = c && EVP_DigestSignInit_ex(c, &p, "SHA256", NULL, NULL, k, NULL) == 1
                && EVP_PKEY_CTX_set_rsa_padding(p, RSA_PKCS1_PSS_PADDING) > 0
                && EVP_PKEY_CTX_set_rsa_pss_saltlen(p, 32) > 0
                && EVP_DigestSign(c, sig, &sl, d, dl) == 1;
            EVP_MD_CTX_free(c);
        } else {
            EVP_PKEY_CTX *p = EVP_PKEY_CTX_new(k, NULL);
            good = p && EVP_PKEY_sign_init(p) > 0
                && EVP_PKEY_CTX_set_rsa_padding(p, RSA_NO_PADDING) > 0
                && EVP_PKEY_sign(p, sig, &sl, d, dl) > 0;
            EVP_PKEY_CTX_free(p);
        }
        if (!good || sl != 256) return 0;
        if (sig[0] == 0) return 1;
    }
    return 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) do { *(void**)&n = dlsym(lib, #n); \
        if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; } } while (0)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_GenerateKeyPair); SYM(C_SignInit); SYM(C_Sign); SYM(C_VerifyInit); SYM(C_Verify);
    SYM(C_VerifyUpdate); SYM(C_VerifyFinal); SYM(C_VerifySignatureInit); SYM(C_VerifySignature);

    CK_BYTE label[32]; memset(label, ' ', 32); memcpy(label, "siglen", 6);
    if (C_Initialize(NULL) || C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), label)
        || C_OpenSession(0, CKF_RW, NULL, NULL, &s)
        || C_Login(s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN))
        || C_InitPIN(s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) || C_Logout(s)
        || C_Login(s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN))) {
        fprintf(stderr, "setup\n"); return 2;
    }
    printf("a signature or MAC of the wrong length\n\n");

    CK_RSA_PKCS_PSS_PARAMS pp = { 0x250UL, 2UL, 32UL };      /* SHA-256, MGF1-SHA-256 */
    CK_MECHANISM pss = { 0x43UL, &pp, sizeof pp };           /* CKM_SHA256_RSA_PKCS_PSS */
    CK_ULONG c_pub = 2, c_sec = 4, k_rsa = 0, k_gen = 0x10, k_aes = 0x1F;
    CK_OBJECT_HANDLE hk = 0, ak = 0;
    char what[160];

    printf("(L) empty, short, long, twice; a byte changed; whole\n");
    {
        CK_BYTE kv[32]; memset(kv, 0x5a, sizeof kv);
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_sec, sizeof c_sec }, { CKA_KEY_TYPE, &k_gen, sizeof k_gen },
                             { CKA_TOKEN, &no, 1 }, { CKA_VALUE, kv, 32 },
                             { CKA_SIGN, &yes, 1 }, { CKA_VERIFY, &yes, 1 } };
        CK_MECHANISM hmac = { 0x251UL, NULL, 0 }, cmac = { 0x108AUL, NULL, 0 };
        if (C_CreateObject(s, t, 6, &hk)) { fprintf(stderr, "hmac key\n"); return 2; }
        t[1].pValue = &k_aes;
        if (C_CreateObject(s, t, 6, &ak)) { fprintf(stderr, "aes key\n"); return 2; }
        lengths("HMAC-SHA-256", &hmac, hk, hk);
        lengths("AES-CMAC", &cmac, ak, ak);

        CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };
        CK_BYTE ed[] = { 0x06,0x03,0x2b,0x65,0x70 }, e[3] = { 1, 0, 1 };
        CK_ULONG bits = 2048, mldsa44 = 1, slh128f = 3;
        CK_ATTRIBUTE rsa_t[] = { { CKA_MODULUS_BITS, &bits, sizeof bits }, { CKA_PUBLIC_EXPONENT, e, 3 } };
        CK_ATTRIBUTE ec_t = { CKA_EC_PARAMS, p256, sizeof p256 }, ed_t = { CKA_EC_PARAMS, ed, sizeof ed };
        CK_ATTRIBUTE ml_t = { CKA_PARAMETER_SET, &mldsa44, sizeof mldsa44 };
        CK_ATTRIBUTE sl_t = { CKA_PARAMETER_SET, &slh128f, sizeof slh128f };
        CK_MECHANISM rsa = { 0x40UL, NULL, 0 }, ecdsa = { 0x1044UL, NULL, 0 }, eddsa = { 0x1057UL, NULL, 0 };
        CK_MECHANISM mldsa = { 0x1DUL, NULL, 0 }, hmldsa = { 0x24UL, NULL, 0 }, slh = { 0x2EUL, NULL, 0 };
        CK_OBJECT_HANDLE v = 0, k = 0;
        int good = pair(0x0000, rsa_t, 2, &v, &k);
        ok(good, "an RSA key");
        if (good) { lengths("RSA PKCS #1 v1.5", &rsa, k, v); lengths("RSA-PSS", &pss, k, v); }
        good = pair(0x1040, &ec_t, 1, &v, &k);
        ok(good, "a P-256 key");
        if (good) lengths("ECDSA", &ecdsa, k, v);
        good = pair(0x1055, &ed_t, 1, &v, &k);
        ok(good, "an Ed25519 key");
        if (good) lengths("EdDSA", &eddsa, k, v);
        good = pair(0x1C, &ml_t, 1, &v, &k);
        ok(good, "an ML-DSA-44 key");
        if (good) { lengths("ML-DSA", &mldsa, k, v); lengths("HashML-DSA", &hmldsa, k, v); }
        good = pair(0x2D, &sl_t, 1, &v, &k);
        ok(good, "an SLH-DSA-SHA2-128f key");
        if (good) lengths("SLH-DSA", &slh, k, v);
    }

    printf("\n(Z) an RSA signature that starts with a zero byte\n");
    {
        EVP_PKEY *k = EVP_RSA_gen(2048);
        BIGNUM *n = NULL;
        static CK_BYTE mod[256], e[3] = { 1, 0, 1 }, d[256], sig[256];
        CK_OBJECT_HANDLE v = 0;
        CK_ATTRIBUTE t[] = { { CKA_CLASS, &c_pub, sizeof c_pub }, { CKA_KEY_TYPE, &k_rsa, sizeof k_rsa },
                             { CKA_TOKEN, &no, 1 }, { CKA_VERIFY, &yes, 1 },
                             { CKA_MODULUS, mod, 256 }, { CKA_PUBLIC_EXPONENT, e, 3 } };
        if (!k || EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_RSA_N, &n) != 1
            || BN_bn2binpad(n, mod, 256) != 256 || C_CreateObject(s, t, 6, &v)) {
            fprintf(stderr, "rsa key\n"); return 2;
        }
        CK_MECHANISM raw = { 0x3UL, NULL, 0 };               /* CKM_RSA_X_509 */
        for (int i = 0; i < 2; ++i) {
            CK_MECHANISM *m = i ? &raw : &pss;
            const char *name = i ? "CKM_RSA_X_509" : "RSA-PSS";
            const CK_ULONG dl = i ? 256 : 40;
            memset(d, 0, sizeof d);
            if (!zero_first(k, !i, d, dl, sig)) { ok(0, "OpenSSL makes one"); continue; }
            const CK_RV whole = verify(0, m, v, d, dl, sig, 256);
            if (i && whole == CKR_MECHANISM_INVALID) { printf("  %s: not offered here\n", name); continue; }
            const CK_RV cut = verify(0, m, v, d, dl, sig + 1, 255);
            snprintf(what, sizeof what, "%s: whole 0x%lx, without that byte 0x%lx", name, whole, cut);
            ok(whole == CKR_OK && cut == CKR_SIGNATURE_LEN_RANGE, what);
        }
        BN_free(n);
        EVP_PKEY_free(k);
    }

    printf("\n(E) an ECDSA signature written shorter\n");
    {
        /* The order of P-521 has 521 bits in 66 bytes: the first byte of r,
         * and of s, is 0 one time in two. */
        CK_BYTE p521[] = { 0x06,0x05,0x2b,0x81,0x04,0x00,0x23 };
        CK_ATTRIBUTE t = { CKA_EC_PARAMS, p521, sizeof p521 };
        CK_MECHANISM m = { 0x1046UL, NULL, 0 };              /* CKM_ECDSA_SHA512 */
        CK_OBJECT_HANDLE v = 0, k = 0;
        CK_BYTE sig[132], cut[130], zero[2] = { 0, 0 };
        CK_ULONG sl = 0;
        int got = 0;
        const int good = pair(0x1040, &t, 1, &v, &k);
        ok(good, "a P-521 key");
        for (int i = 0; good && !got && i < 200; ++i) {
            sl = sizeof sig;
            if (C_SignInit(s, &m, k) != CKR_OK || C_Sign(s, msg, ML, sig, &sl) != CKR_OK || sl != 132) break;
            got = sig[0] == 0 && sig[66] == 0;
        }
        ok(got, "a signature with a zero byte before r and before s");
        if (got) {
            static const char *WAY[] = { "C_Verify", "in parts", "C_VerifySignature" };
            memcpy(cut, sig + 1, 65);
            memcpy(cut + 65, sig + 67, 65);
            for (int w = 0; w < 3; ++w) {
                const CK_RV a = verify(w, &m, v, msg, ML, cut, 130);
                cut[40] ^= 1;
                const CK_RV b = verify(w, &m, v, msg, ML, cut, 130);
                cut[40] ^= 1;
                const CK_RV c = verify(w, &m, v, msg, ML, cut, 129);
                const CK_RV d = verify(w, &m, v, msg, ML, sig, 130);
                const CK_RV e = verify(w, &m, v, msg, ML, zero, 2);
                const CK_RV f = verify(w, &m, v, msg, ML, sig, 132);
                snprintf(what, sizeof what, "%s: without both (0x%lx 0x%lx 0x%lx 0x%lx 0x%lx 0x%lx)",
                         WAY[w], a, b, c, d, e, f);
                ok(a == CKR_OK && b == CKR_SIGNATURE_INVALID && c == CKR_SIGNATURE_LEN_RANGE
                   && d == CKR_SIGNATURE_INVALID && e == CKR_SIGNATURE_INVALID && f == CKR_OK, what);
            }
        }
    }

    printf("\n(N) C_Verify with a NULL signature\n");
    {
        CK_MECHANISM hmac = { 0x251UL, NULL, 0 };
        const CK_RV a = verify(0, &hmac, hk, msg, ML, NULL, 32);
        const CK_RV b = verify(0, &hmac, hk, msg, ML, NULL, 0);
        snprintf(what, sizeof what, "32 bytes: ARGUMENTS_BAD; none: LEN_RANGE (0x%lx 0x%lx)", a, b);
        ok(a == CKR_ARGUMENTS_BAD && b == CKR_SIGNATURE_LEN_RANGE, what);
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
