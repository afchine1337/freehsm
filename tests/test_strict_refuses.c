/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_strict_refuses.c --- strict mode refuses the mechanisms NIST has not
 * approved, in either build (2.11.0).
 *
 * freehsm.conf says `strict` refuses them and `permissive` runs them. About
 * twenty checks in fhsm_pkcs11.c read the build profile alone, so an
 * all-mechanisms module in strict mode still ran SHA-1 and MD5 digests, 3DES,
 * RSA PKCS #1 v1.5 encryption and key transport, raw RSA, SHA-1 signatures,
 * the composite signature and X25519/X448 key generation. They now read
 * fhsm_na_refused(): the nist-approved-only build, or strict mode.
 *
 * Permissive mode (controls, each only where the mechanism is listed, so
 * none in the nist-approved-only build and fewer in a signed module, whose
 * FIPS provider has no MD5, RIPEMD-160 or BLAKE2b):
 *   (P1) C_DigestInit with MD5, SHA-1, RIPEMD-160, BLAKE2b-256: OK
 *   (P2) HKDF with MD5 as the PRF hash: OK
 *   (P3) C_SignInit / C_VerifyInit with SHA1_RSA_PKCS, ECDSA_SHA1,
 *        RSA_X_509, the composite, on no key: not MECHANISM_INVALID
 *   (P4) C_EncryptInit with RSA_PKCS and DES3_CBC on no key: not
 *        MECHANISM_INVALID
 *   (P5) DES3 key generation, X25519 key-pair generation: OK
 *   (P6) C_WrapKey of an AES key under RSA_PKCS: not MECHANISM_INVALID
 *        (whether a FIPS provider pads v1.5 is not this test's question)
 * Strict mode (this program again, FHSM_MODE=strict, same token), every
 * build:
 *   (S1) the four digests: MECHANISM_INVALID
 *   (S2) HKDF with MD5: MECHANISM_PARAM_INVALID
 *   (S3) the four signatures, both Inits: MECHANISM_INVALID
 *   (S4) RSA_PKCS and DES3_CBC at C_EncryptInit and C_DecryptInit:
 *        MECHANISM_INVALID
 *   (S5) DES3 key generation, X25519 key-pair generation: MECHANISM_INVALID
 *   (S6) C_WrapKey under RSA_PKCS: MECHANISM_INVALID
 *   (S7) approved mechanisms still run: SHA-256 digest, RSA-OAEP wrap
 *   (S8) C_GetMechanismList lists none of the mechanisms above, and
 *        C_GetMechanismInfo refuses them, as in the nist-approved-only build
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct {
    CK_BYTE bExtract, bExpand;
    CK_ULONG prfHashMechanism, ulSaltType;
    CK_BYTE *pSalt; CK_ULONG ulSaltLen;
    CK_OBJECT_HANDLE hSaltKey;
    CK_BYTE *pInfo; CK_ULONG ulInfoLen;
} CK_HKDF_PARAMS;
typedef struct {
    CK_ULONG hashAlg, mgf, source;
    void *pSourceData; CK_ULONG ulSourceDataLen;
} CK_RSA_PKCS_OAEP_PARAMS;

#define CKR_OK                        0x00UL
#define CKR_MECHANISM_INVALID         0x70UL
#define CKR_MECHANISM_PARAM_INVALID   0x71UL
#define CKF_RW                        6UL

#define CKA_CLASS             0x000UL
#define CKA_TOKEN             0x001UL
#define CKA_VALUE             0x011UL
#define CKA_KEY_TYPE          0x100UL
#define CKA_ENCRYPT           0x104UL
#define CKA_DECRYPT           0x105UL
#define CKA_WRAP              0x106UL
#define CKA_UNWRAP            0x107UL
#define CKA_DERIVE            0x10CUL
#define CKA_MODULUS_BITS      0x121UL
#define CKA_PUBLIC_EXPONENT   0x122UL
#define CKA_VALUE_LEN         0x161UL
#define CKA_EXTRACTABLE       0x162UL
#define CKA_EC_PARAMS         0x180UL
#define CKO_SECRET_KEY        4UL
#define CKK_GENERIC_SECRET    0x10UL

/* Literal values: the generated header of a nist-approved-only build does
 * not define the non-approved ones. */
#define M_RSA_KPG        0x0000UL
#define M_RSA_PKCS       0x0001UL
#define M_RSA_X_509      0x0003UL
#define M_SHA1_RSA_PKCS  0x0006UL
#define M_RSA_OAEP       0x0009UL
#define M_DES3_KEY_GEN   0x0131UL
#define M_DES3_CBC       0x0133UL
#define M_MD5            0x0210UL
#define M_SHA_1          0x0220UL
#define M_RIPEMD160      0x0240UL
#define M_SHA256         0x0250UL
#define M_ECDSA_SHA1     0x1042UL
#define M_ECM_KPG        0x1056UL
#define M_AES_KEY_GEN    0x1080UL
#define M_BLAKE2B_256    0x4011UL
#define M_HKDF_DERIVE    0x402AUL
#define M_COMPOSITE      0x80004202UL
#define MGF1_SHA256      0x0002UL
#define OAEP_SRC_DATA    0x0001UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_GetMechanismList)(CK_SLOT_ID,CK_ULONG*,CK_ULONG*);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_ULONG*);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DigestInit)(CK_SESSION_HANDLE,CK_MECHANISM*);
static CK_RV (*C_Digest)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_DecryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_WrapKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_OBJECT_HANDLE,
                          CK_BYTE*,CK_ULONG*);
static CK_RV (*C_DeriveKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,
                            CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);

static CK_SESSION_HANDLE s;
static int fails;
static int strict_run;
static CK_ULONG mechs[1024], nmechs;

static void ok(int cond, const char *what) {
    printf("  %-74s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) fails++;
}

static int listed(CK_ULONG m) {
    for (CK_ULONG i = 0; i < nmechs; i++) if (mechs[i] == m) return 1;
    return 0;
}

static int open_user(int init) {
    CK_BYTE label[32];
    memset(label, ' ', 32); memcpy(label, "strictrefuses", 13);
    if (C_Initialize(NULL) != CKR_OK) return 0;
    if (init && C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label) != CKR_OK) return 0;
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s) != CKR_OK) return 0;
    if (init) {
        if (C_Login(s, 0, (CK_BYTE *)SO_PIN, strlen(SO_PIN)) != CKR_OK
            || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) != CKR_OK)
            return 0;
        (void)C_Logout(s);
    }
    nmechs = sizeof mechs / sizeof mechs[0];
    if (C_GetMechanismList(0, mechs, &nmechs) != CKR_OK) return 0;
    return C_Login(s, 1, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) == CKR_OK;
}

/* Strict: rv must be `refused`. Permissive: rv must be CKR_OK where m is
 * listed (want_ok), or anything but MECHANISM_INVALID (!want_ok). */
static void check(const char *tag, const char *name, CK_ULONG m, CK_RV rv,
                  CK_RV refused, int want_ok) {
    char what[128];
    if (strict_run) {
        snprintf(what, sizeof what, "(%s) %s: refused (0x%lx)", tag, name, rv);
        ok(rv == refused, what);
    } else if (!listed(m)) {
        printf("  %-74s skip\n", name);
    } else {
        snprintf(what, sizeof what, "(%s) %s: %s (0x%lx)", tag, name,
                 want_ok ? "runs" : "not MECHANISM_INVALID", rv);
        ok(want_ok ? rv == CKR_OK : rv != CKR_MECHANISM_INVALID, what);
    }
}

static int rsa_pair(CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *prv) {
    static CK_BYTE yes = 1, no = 0, e[] = { 1, 0, 1 };
    static CK_ULONG bits = 2048;
    CK_MECHANISM m = { M_RSA_KPG, NULL, 0 };
    CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_MODULUS_BITS, &bits, sizeof bits },
                          { CKA_PUBLIC_EXPONENT, e, 3 }, { CKA_WRAP, &yes, 1 },
                          { CKA_ENCRYPT, &yes, 1 } };
    CK_ATTRIBUTE vt[] = { { CKA_TOKEN, &no, 1 }, { CKA_UNWRAP, &yes, 1 },
                          { CKA_DECRYPT, &yes, 1 } };
    return C_GenerateKeyPair(s, &m, pt, 5, vt, 3, pub, prv) == CKR_OK;
}

static int aes_key(CK_OBJECT_HANDLE *k) {
    static CK_BYTE yes = 1, no = 0;
    static CK_ULONG len = 16;
    CK_MECHANISM m = { M_AES_KEY_GEN, NULL, 0 };
    CK_ATTRIBUTE t[] = { { CKA_TOKEN, &no, 1 }, { CKA_VALUE_LEN, &len, sizeof len },
                         { CKA_EXTRACTABLE, &yes, 1 } };
    return C_GenerateKey(s, &m, t, 3, k) == CKR_OK;
}

static int run(void) {
    char what[128];
    static CK_BYTE yes = 1, no = 0;

    /* (1) digests */
    static const struct { CK_ULONG m; const char *n; } D[] = {
        { M_MD5, "C_DigestInit CKM_MD5" }, { M_SHA_1, "C_DigestInit CKM_SHA_1" },
        { M_RIPEMD160, "C_DigestInit CKM_RIPEMD160" },
        { M_BLAKE2B_256, "C_DigestInit CKM_BLAKE2B_256" } };
    for (size_t i = 0; i < sizeof D / sizeof D[0]; i++) {
        CK_MECHANISM m = { D[i].m, NULL, 0 };
        CK_RV rv = C_DigestInit(s, &m);
        if (rv == CKR_OK) {   /* close it */
            CK_BYTE out[64]; CK_ULONG ol = sizeof out;
            (void)C_Digest(s, (CK_BYTE *)"abc", 3, out, &ol);
        }
        check(strict_run ? "S1" : "P1", D[i].n, D[i].m, rv, CKR_MECHANISM_INVALID, 1);
    }

    /* (2) HKDF with MD5 as the PRF hash */
    {
        CK_BYTE v[32]; memset(v, 0x42, sizeof v);
        static CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET, dl = 32;
        CK_ATTRIBUTE bt[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
                              { CKA_TOKEN, &no, 1 }, { CKA_DERIVE, &yes, 1 },
                              { CKA_VALUE, v, sizeof v } };
        CK_OBJECT_HANDLE base = 0, out = 0;
        if (C_CreateObject(s, bt, 5, &base) != CKR_OK) ok(0, "HKDF base key");
        else {
            CK_HKDF_PARAMS hp = { 1, 1, M_MD5, 1 /* CKF_HKDF_SALT_NULL */, NULL, 0, 0, NULL, 0 };
            CK_MECHANISM m = { M_HKDF_DERIVE, &hp, sizeof hp };
            CK_ATTRIBUTE dt[] = { { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
                                  { CKA_TOKEN, &no, 1 }, { CKA_VALUE_LEN, &dl, sizeof dl } };
            CK_RV rv = C_DeriveKey(s, &m, base, dt, 4, &out);
            check(strict_run ? "S2" : "P2", "HKDF, PRF hash CKM_MD5", M_MD5, rv,
                  CKR_MECHANISM_PARAM_INVALID, 1);
        }
    }

    /* (3) signatures, on no key: the mechanism is judged before the key */
    static const struct { CK_ULONG m; const char *n; } S[] = {
        { M_SHA1_RSA_PKCS, "CKM_SHA1_RSA_PKCS" }, { M_ECDSA_SHA1, "CKM_ECDSA_SHA1" },
        { M_RSA_X_509, "CKM_RSA_X_509" }, { M_COMPOSITE, "CKM_COMPOSITE_MLDSA65_ED25519" } };
    for (size_t i = 0; i < sizeof S / sizeof S[0]; i++) {
        CK_MECHANISM m = { S[i].m, NULL, 0 };
        snprintf(what, sizeof what, "C_SignInit %s", S[i].n);
        check(strict_run ? "S3" : "P3", what, S[i].m, C_SignInit(s, &m, 0), CKR_MECHANISM_INVALID, 0);
        snprintf(what, sizeof what, "C_VerifyInit %s", S[i].n);
        check(strict_run ? "S3" : "P3", what, S[i].m, C_VerifyInit(s, &m, 0), CKR_MECHANISM_INVALID, 0);
    }

    /* (4) encryption, on no key */
    static const struct { CK_ULONG m; const char *n; } E[] = {
        { M_RSA_PKCS, "CKM_RSA_PKCS" }, { M_DES3_CBC, "CKM_DES3_CBC" } };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        CK_BYTE iv[8] = { 0 };
        CK_MECHANISM m = { E[i].m, E[i].m == M_DES3_CBC ? iv : NULL,
                           E[i].m == M_DES3_CBC ? 8UL : 0UL };
        snprintf(what, sizeof what, "C_EncryptInit %s", E[i].n);
        check(strict_run ? "S4" : "P4", what, E[i].m, C_EncryptInit(s, &m, 0), CKR_MECHANISM_INVALID, 0);
        if (strict_run) {
            snprintf(what, sizeof what, "C_DecryptInit %s", E[i].n);
            check("S4", what, E[i].m, C_DecryptInit(s, &m, 0), CKR_MECHANISM_INVALID, 0);
        }
    }

    /* (5) key generation */
    {
        CK_MECHANISM m = { M_DES3_KEY_GEN, NULL, 0 };
        CK_ATTRIBUTE t[] = { { CKA_TOKEN, &no, 1 } };
        CK_OBJECT_HANDLE k = 0;
        check(strict_run ? "S5" : "P5", "C_GenerateKey CKM_DES3_KEY_GEN", M_DES3_KEY_GEN,
              C_GenerateKey(s, &m, t, 1, &k), CKR_MECHANISM_INVALID, 1);
    }
    {
        static CK_BYTE x25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x6E };
        CK_MECHANISM m = { M_ECM_KPG, NULL, 0 };
        CK_ATTRIBUTE pt[] = { { CKA_TOKEN, &no, 1 }, { CKA_EC_PARAMS, x25519, sizeof x25519 } };
        CK_ATTRIBUTE vt[] = { { CKA_TOKEN, &no, 1 }, { CKA_DERIVE, &yes, 1 } };
        CK_OBJECT_HANDLE pub = 0, prv = 0;
        check(strict_run ? "S5" : "P5", "C_GenerateKeyPair CKM_EC_MONTGOMERY_KEY_PAIR_GEN",
              M_ECM_KPG, C_GenerateKeyPair(s, &m, pt, 2, vt, 2, &pub, &prv),
              CKR_MECHANISM_INVALID, 1);
    }

    /* (6) key transport under RSA PKCS #1 v1.5; (7) OAEP still runs */
    {
        CK_OBJECT_HANDLE pub = 0, prv = 0, aes = 0;
        if (!rsa_pair(&pub, &prv) || !aes_key(&aes)) ok(0, "RSA pair and AES key for C_WrapKey");
        else {
            CK_BYTE w[512]; CK_ULONG wl = sizeof w;
            CK_MECHANISM m = { M_RSA_PKCS, NULL, 0 };
            check(strict_run ? "S6" : "P6", "C_WrapKey CKM_RSA_PKCS", M_RSA_PKCS,
                  C_WrapKey(s, &m, pub, aes, w, &wl), CKR_MECHANISM_INVALID, 0);
            if (strict_run) {
                CK_RSA_PKCS_OAEP_PARAMS op = { M_SHA256, MGF1_SHA256, OAEP_SRC_DATA, NULL, 0 };
                CK_MECHANISM om = { M_RSA_OAEP, &op, sizeof op };
                wl = sizeof w;
                CK_RV rv = C_WrapKey(s, &om, pub, aes, w, &wl);
                snprintf(what, sizeof what, "(S7) C_WrapKey CKM_RSA_PKCS_OAEP still runs (0x%lx)", rv);
                ok(rv == CKR_OK && wl == 256, what);
            }
        }
    }
    if (strict_run) {
        CK_MECHANISM m = { M_SHA256, NULL, 0 };
        CK_BYTE out[32]; CK_ULONG ol = sizeof out;
        CK_RV rv = C_DigestInit(s, &m);
        if (rv == CKR_OK) rv = C_Digest(s, (CK_BYTE *)"abc", 3, out, &ol);
        snprintf(what, sizeof what, "(S7) CKM_SHA256 still runs (0x%lx)", rv);
        ok(rv == CKR_OK && ol == 32 && out[0] == 0xba && out[31] == 0xad, what);

        static const CK_ULONG NA[] = { M_MD5, M_SHA_1, M_RIPEMD160, M_BLAKE2B_256,
            M_SHA1_RSA_PKCS, M_ECDSA_SHA1, M_RSA_X_509, M_COMPOSITE, M_RSA_PKCS,
            M_DES3_CBC, M_DES3_KEY_GEN, M_ECM_KPG };
        int any = 0, info = 0;
        for (size_t i = 0; i < sizeof NA / sizeof NA[0]; i++) {
            CK_ULONG mi[3];
            if (listed(NA[i])) any = 1;
            if (C_GetMechanismInfo(0, NA[i], mi) != CKR_MECHANISM_INVALID) info = 1;
        }
        ok(!any, "(S8) C_GetMechanismList lists none of them");
        ok(!info, "(S8) C_GetMechanismInfo: MECHANISM_INVALID for each");
    }
    return 0;
}

int main(int argc, char **argv) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib, #n); \
                   if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; }
    SYM(C_Initialize) SYM(C_InitToken) SYM(C_OpenSession) SYM(C_Login) SYM(C_Logout)
    SYM(C_InitPIN) SYM(C_GetMechanismList) SYM(C_GetMechanismInfo)
    SYM(C_CreateObject) SYM(C_DigestInit)
    SYM(C_Digest) SYM(C_SignInit) SYM(C_VerifyInit) SYM(C_EncryptInit) SYM(C_DecryptInit)
    SYM(C_GenerateKey) SYM(C_GenerateKeyPair) SYM(C_WrapKey) SYM(C_DeriveKey)

    if (argc > 1 && strcmp(argv[1], "strict") == 0) {
        printf("\nStrict mode (FHSM_MODE=strict)\n");
        strict_run = 1;
        if (!open_user(0)) { fprintf(stderr, "strict: token\n"); return 2; }
        run();
        return fails ? 1 : 0;
    }

    printf("Strict mode refuses the mechanisms NIST has not approved\n\n");
    printf("Permissive mode (controls)\n");
    setenv("FHSM_MODE", "permissive", 1);
    if (!open_user(1)) { fprintf(stderr, "token\n"); return 2; }
    run();

    /* The mode is read once per process: strict mode is this program again,
     * on the same token. */
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        setenv("FHSM_MODE", "strict", 1);
        char *const av[] = { argv[0], (char *)"strict", NULL };
        execv("/proc/self/exe", av);
        _exit(3);
    }
    int st = 0;
    if (pid < 0 || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        printf("  %-74s FAIL\n", "strict-mode run");
        fails++;
    }

    printf("\n%s (%d failure%s)\n", fails ? "FAIL" : "PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
