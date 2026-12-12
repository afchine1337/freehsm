/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_eddsa_variants.c --- CKM_EDDSA with CK_EDDSA_PARAMS: Ed25519ctx,
 * Ed25519ph, Ed448 with a context, Ed448ph (2.11.0).
 *
 * PKCS#11 v3.2 Table 73 maps the parameter block to the RFC 8032 schemes: on
 * an Ed25519 key a block is Ed25519ctx, or Ed25519ph with phFlag; on an Ed448
 * key, Ed448 with the block's context, or Ed448ph with phFlag. A context or
 * phFlag was refused with CKR_MECHANISM_PARAM_INVALID until 2.11.0, and
 * pkcs11-provider's CI ran FreeHSM with SUPPORT_EDDSA_PARAMS=0.
 *
 * The keys and the expected signatures are RFC 8032 §7.2 to §7.5 (EdDSA is
 * deterministic, so the signature is compared byte for byte), checked with
 * the OpenSSL command line before they were written here.
 *
 * What is asserted (permissive mode):
 *   (1) Ed25519ctx, §7.2 "foo": the RFC signature; it verifies; with the
 *       context "bar", or with no parameters, it does not
 *       (in the nist-approved-only build Ed25519ctx is refused, as in (7),
 *       and in a signed module of either build: it loads only the FIPS
 *       provider, which has no Ed25519ctx -- scripts/run_fips_tests.sh runs
 *       this program signed, without FHSM_INTEGRITY_ALLOW_UNSIGNED)
 *   (2) Ed25519ph, §7.3: the RFC signature; it verifies; as pure Ed25519 it
 *       does not
 *   (3) Ed448, context "foo", §7.4: the RFC signature; it verifies; with no
 *       context it does not
 *   (4) Ed448ph, §7.5: the RFC signature; it verifies
 *   (5) a 255-byte context signs and verifies; 256 bytes is refused at
 *       C_SignInit and C_VerifyInit with CKR_MECHANISM_PARAM_INVALID
 *   (6) Ed25519ph with a context: signs and verifies, and differs from (2)
 * Strict mode (this program again, FHSM_MODE=strict):
 *   (7) Ed25519ctx refused at both Inits -- FIPS 186-5 does not approve it
 *   (8) Ed25519ph, Ed448 with a context and Ed448ph still give the RFC
 *       signatures
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "fhsm_pkcs11_mechanisms.h"

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_BYTE phFlag; CK_ULONG ulContextDataLen; CK_BYTE *pContextData; } CK_EDDSA_PARAMS;

#define CKR_OK                        0UL
#define CKR_MECHANISM_PARAM_INVALID   0x71UL
#define CKR_SIGNATURE_INVALID         0xC0UL
#define CKF_RW                        6UL
#define CKA_CLASS                     0x000UL
#define CKA_TOKEN                     0x001UL
#define CKA_VALUE                     0x011UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_SIGN                      0x108UL
#define CKA_VERIFY                    0x10AUL
#define CKA_EC_PARAMS                 0x180UL
#define CKA_EC_POINT                  0x181UL
#define CKO_PUBLIC_KEY                2UL
#define CKO_PRIVATE_KEY               3UL
#define CKK_EC_EDWARDS                0x40UL
#ifndef CKM_EDDSA                 /* the generated header has it */
#define CKM_EDDSA                     0x1057UL
#endif

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);

static CK_SESSION_HANDLE s;
static int fails;
static void ok(int cond, const char *what) {
    printf("  %-74s %s\n", what, cond ? "ok" : "FAIL");
    if (!cond) fails++;
}

static size_t unhex(const char *h, CK_BYTE *out) {
    size_t n = 0;
    for (; h[0] && h[1]; h += 2) {
        unsigned v; sscanf(h, "%2x", &v); out[n++] = (CK_BYTE)v;
    }
    return n;
}

static const CK_BYTE OID_ED25519[] = { 0x06, 0x03, 0x2B, 0x65, 0x70 };
static const CK_BYTE OID_ED448[]   = { 0x06, 0x03, 0x2B, 0x65, 0x71 };

typedef struct {
    const char *name;
    int ed448;
    int ph;
    const char *ctx;          /* NULL: no context */
    const char *sk, *pk, *msg, *sig;
} vec_t;

/* RFC 8032 §7.2 - §7.5. */
static const vec_t V25519CTX = { "Ed25519ctx (RFC 8032 7.2)", 0, 0, "foo",
    "0305334e381af78f141cb666f6199f57bc3495335a256a95bd2a55bf546663f6",
    "dfc9425e4f968f7f0c29f0259cf5f9aed6851c2bb4ad8bfb860cfee0ab248292",
    "f726936d19c800494e3fdaff20b276a8",
    "55a4cc2f70a54e04288c5f4cd1e45a7bb520b36292911876cada7323198dd87a"
    "8b36950b95130022907a7fb7c4e9b2d5f6cca685a587b4b21f4b888e4e7edb0d" };
static const vec_t V25519PH = { "Ed25519ph (RFC 8032 7.3)", 0, 1, NULL,
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
    "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
    "616263",
    "98a70222f0b8121aa9d30f813d683f809e462b469c7ff87639499bb94e6dae41"
    "31f85042463c2a355a2003d062adf5aaa10b8c61e636062aaad11c2a26083406" };
static const vec_t V448CTX = { "Ed448, context (RFC 8032 7.4)", 1, 0, "foo",
    "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a"
    "fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
    "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086"
    "6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
    "03",
    "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2"
    "151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da"
    "1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d"
    "5428407e85dcbc98a49155c13764e66c3c00" };
static const vec_t V448PH = { "Ed448ph (RFC 8032 7.5)", 1, 1, NULL,
    "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42"
    "ef7822e0d5104127dc05d6dbefde69e3ab2cec7c867c6e2c49",
    "259b71c19f83ef77a7abd26524cbdb3161b590a48f7d17de3ee0ba9c52beb743"
    "c09428a131d6b1b57303d90d8132c276d5ed3d5d01c0f53880",
    "616263",
    "822f6901f7480f3d5f562c592994d9693602875614483256505600bbc281ae38"
    "1f54d6bce2ea911574932f52a4e6cadd78769375ec3ffd1b801a0d9b3f4030cd"
    "433964b6457ea39476511214f97469b57dd32dbc560a9a94d00bff07620464a3"
    "ad203df7dc7ce360c3cd3696d9d9fab90f00" };

static int import(const vec_t *v, CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv) {
    static CK_BYTE yes = 1, no = 0;
    static CK_ULONG cpub = CKO_PUBLIC_KEY, cpriv = CKO_PRIVATE_KEY, kt = CKK_EC_EDWARDS;
    CK_BYTE sk[64], pk[64];
    size_t skl = unhex(v->sk, sk), pkl = unhex(v->pk, pk);
    const CK_BYTE *oid = v->ed448 ? OID_ED448 : OID_ED25519;
    CK_ATTRIBUTE pt[] = { { CKA_CLASS, &cpub, sizeof cpub }, { CKA_KEY_TYPE, &kt, sizeof kt },
                          { CKA_TOKEN, &no, 1 }, { CKA_VERIFY, &yes, 1 },
                          { CKA_EC_PARAMS, (void *)oid, 5 }, { CKA_EC_POINT, pk, pkl } };
    CK_ATTRIBUTE vt[] = { { CKA_CLASS, &cpriv, sizeof cpriv }, { CKA_KEY_TYPE, &kt, sizeof kt },
                          { CKA_TOKEN, &no, 1 }, { CKA_SIGN, &yes, 1 },
                          { CKA_EC_PARAMS, (void *)oid, 5 }, { CKA_VALUE, sk, skl } };
    CK_RV r1 = C_CreateObject(s, pt, 6, pub);
    CK_RV r2 = C_CreateObject(s, vt, 6, priv);
    if (r1 != CKR_OK || r2 != CKR_OK) {
        printf("  %s: import 0x%lx / 0x%lx\n", v->name, r1, r2);
        return 0;
    }
    return 1;
}

static CK_RV sign(CK_MECHANISM *m, CK_OBJECT_HANDLE k, CK_BYTE *msg, CK_ULONG ml,
                  CK_BYTE *sig, CK_ULONG *sl) {
    CK_RV rv = C_SignInit(s, m, k);
    if (rv != CKR_OK) return rv;
    return C_Sign(s, msg, ml, sig, sl);
}

static CK_RV verify(CK_MECHANISM *m, CK_OBJECT_HANDLE k, CK_BYTE *msg, CK_ULONG ml,
                    CK_BYTE *sig, CK_ULONG sl) {
    CK_RV rv = C_VerifyInit(s, m, k);
    if (rv != CKR_OK) return rv;
    return C_Verify(s, msg, ml, sig, sl);
}

/* Signs v's message with v's parameters, compares with the RFC signature and
 * verifies it. Returns the public key through *pub for the negative checks. */
static void rfc(const char *tag, const vec_t *v, CK_OBJECT_HANDLE *pubo,
                CK_BYTE *sig, CK_ULONG *sl, CK_BYTE *msg, CK_ULONG *ml) {
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    char what[128];
    CK_BYTE want[114];
    size_t wl = unhex(v->sig, want);
    *ml = unhex(v->msg, msg);
    if (!import(v, &pub, &priv)) { snprintf(what, sizeof what, "%s %s: key import", tag, v->name); ok(0, what); return; }
    CK_EDDSA_PARAMS p = { (CK_BYTE)v->ph, v->ctx ? strlen(v->ctx) : 0, (CK_BYTE *)v->ctx };
    CK_MECHANISM m = { CKM_EDDSA, &p, sizeof p };
    *sl = 114;
    CK_RV rv = sign(&m, priv, msg, *ml, sig, sl);
    snprintf(what, sizeof what, "%s %s: the RFC signature (rv=0x%lx)", tag, v->name, rv);
    ok(rv == CKR_OK && *sl == wl && memcmp(sig, want, wl) == 0, what);
    rv = verify(&m, pub, msg, *ml, want, wl);
    snprintf(what, sizeof what, "%s %s: it verifies (rv=0x%lx)", tag, v->name, rv);
    ok(rv == CKR_OK, what);
    if (pubo) *pubo = pub;
}

static void refused(const char *what, CK_MECHANISM *m, CK_OBJECT_HANDLE pub, CK_OBJECT_HANDLE priv) {
    char w[128];
    CK_RV r1 = C_SignInit(s, m, priv), r2 = C_VerifyInit(s, m, pub);
    snprintf(w, sizeof w, "%s (0x%lx / 0x%lx)", what, r1, r2);
    ok(r1 == CKR_MECHANISM_PARAM_INVALID && r2 == CKR_MECHANISM_PARAM_INVALID, w);
}

static int open_user(int init) {
    CK_BYTE label[32];
    memset(label, ' ', 32); memcpy(label, "eddsavariants", 13);
    if (C_Initialize(NULL) != CKR_OK) return 0;
    if (init && C_InitToken(0, (CK_BYTE *)SO_PIN, strlen(SO_PIN), label) != CKR_OK) return 0;
    if (C_OpenSession(0, CKF_RW, NULL, NULL, &s) != CKR_OK) return 0;
    if (init) {
        if (C_Login(s, 0, (CK_BYTE *)SO_PIN, strlen(SO_PIN)) != CKR_OK
            || C_InitPIN(s, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) != CKR_OK)
            return 0;
        (void)C_Logout(s);
    }
    return C_Login(s, 1, (CK_BYTE *)USER_PIN, strlen(USER_PIN)) == CKR_OK;
}

static int strict(void) {
    if (!open_user(0)) { fprintf(stderr, "strict: token\n"); return 2; }
    CK_BYTE sig[114], msg[64];
    CK_ULONG sl, ml;
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    if (import(&V25519CTX, &pub, &priv)) {
        CK_EDDSA_PARAMS p = { 0, 3, (CK_BYTE *)"foo" };
        CK_MECHANISM m = { CKM_EDDSA, &p, sizeof p };
        refused("(7) Ed25519ctx refused at C_SignInit and C_VerifyInit", &m, pub, priv);
    } else ok(0, "(7) Ed25519 key import");
    rfc("(8)", &V25519PH, NULL, sig, &sl, msg, &ml);
    rfc("(8)", &V448CTX, NULL, sig, &sl, msg, &ml);
    rfc("(8)", &V448PH, NULL, sig, &sl, msg, &ml);
    C_Finalize(NULL);
    return 0;
}

static int permissive(void) {
    if (!open_user(1)) { fprintf(stderr, "token setup failed\n"); return 2; }
    CK_BYTE sig[114], sig2[114], msg[64], big[256];
    CK_ULONG sl, sl2, ml;
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    CK_RV rv;
    char what[128];

    /* (1) */
    const int signed_module = getenv("FHSM_INTEGRITY_ALLOW_UNSIGNED") == NULL;
    if (FHSM_BUILD_FIPS_STRICT || signed_module) {
        printf("  %s\n", FHSM_BUILD_FIPS_STRICT
               ? "nist-approved-only build: Ed25519ctx follows NIST's rules"
               : "signed module: the FIPS provider has no Ed25519ctx");
        if (import(&V25519CTX, &pub, &priv)) {
            CK_EDDSA_PARAMS p = { 0, 3, (CK_BYTE *)"foo" };
            CK_MECHANISM m = { CKM_EDDSA, &p, sizeof p };
            refused("(1) Ed25519ctx refused at C_SignInit and C_VerifyInit", &m, pub, priv);
        } else ok(0, "(1) Ed25519 key import");
    } else {
        rfc("(1)", &V25519CTX, &pub, sig, &sl, msg, &ml);
        CK_EDDSA_PARAMS bar = { 0, 3, (CK_BYTE *)"bar" };
        CK_MECHANISM mb = { CKM_EDDSA, &bar, sizeof bar }, m0 = { CKM_EDDSA, NULL, 0 };
        rv = verify(&mb, pub, msg, ml, sig, sl);
        snprintf(what, sizeof what, "(1) with the context \"bar\": CKR_SIGNATURE_INVALID (0x%lx)", rv);
        ok(rv == CKR_SIGNATURE_INVALID, what);
        rv = verify(&m0, pub, msg, ml, sig, sl);
        snprintf(what, sizeof what, "(1) as pure Ed25519: CKR_SIGNATURE_INVALID (0x%lx)", rv);
        ok(rv == CKR_SIGNATURE_INVALID, what);
    }

    /* (2) */
    rfc("(2)", &V25519PH, &pub, sig, &sl, msg, &ml);
    {
        CK_MECHANISM m0 = { CKM_EDDSA, NULL, 0 };
        rv = verify(&m0, pub, msg, ml, sig, sl);
        snprintf(what, sizeof what, "(2) as pure Ed25519: CKR_SIGNATURE_INVALID (0x%lx)", rv);
        ok(rv == CKR_SIGNATURE_INVALID, what);
    }
    /* (6), on the same key */
    {
        CK_OBJECT_HANDLE pk2 = 0, sk2 = 0;
        if (import(&V25519PH, &pk2, &sk2)) {
            CK_EDDSA_PARAMS p = { 1, 3, (CK_BYTE *)"foo" };
            CK_MECHANISM m = { CKM_EDDSA, &p, sizeof p };
            sl2 = sizeof sig2;
            rv = sign(&m, sk2, msg, ml, sig2, &sl2);
            CK_RV vr = rv == CKR_OK ? verify(&m, pk2, msg, ml, sig2, sl2) : rv;
            snprintf(what, sizeof what, "(6) Ed25519ph with a context: signs, verifies, differs (0x%lx/0x%lx)", rv, vr);
            ok(rv == CKR_OK && vr == CKR_OK && sl2 == 64 && memcmp(sig, sig2, 64) != 0, what);
        } else ok(0, "(6) key import");
    }

    /* (3) */
    rfc("(3)", &V448CTX, &pub, sig, &sl, msg, &ml);
    {
        CK_EDDSA_PARAMS e = { 0, 0, NULL };
        CK_MECHANISM me = { CKM_EDDSA, &e, sizeof e };
        rv = verify(&me, pub, msg, ml, sig, sl);
        snprintf(what, sizeof what, "(3) with no context: CKR_SIGNATURE_INVALID (0x%lx)", rv);
        ok(rv == CKR_SIGNATURE_INVALID, what);
    }

    /* (4) */
    rfc("(4)", &V448PH, NULL, sig, &sl, msg, &ml);

    /* (5) */
    if (import(&V448PH, &pub, &priv)) {
        memset(big, 'c', sizeof big);
        CK_EDDSA_PARAMS p255 = { 0, 255, big }, p256 = { 0, 256, big };
        CK_MECHANISM m255 = { CKM_EDDSA, &p255, sizeof p255 }, m256 = { CKM_EDDSA, &p256, sizeof p256 };
        sl = sizeof sig;
        rv = sign(&m255, priv, msg, ml, sig, &sl);
        CK_RV vr = rv == CKR_OK ? verify(&m255, pub, msg, ml, sig, sl) : rv;
        snprintf(what, sizeof what, "(5) Ed448, 255-byte context: signs and verifies (0x%lx/0x%lx)", rv, vr);
        ok(rv == CKR_OK && vr == CKR_OK, what);
        refused("(5) 256-byte context refused at both Inits", &m256, pub, priv);
    } else ok(0, "(5) key import");

    C_Finalize(NULL);
    return 0;
}

int main(int argc, char **argv) {
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib, #n); \
                   if (!n) { fprintf(stderr, "missing %s\n", #n); return 2; }
    SYM(C_Initialize) SYM(C_Finalize) SYM(C_InitToken) SYM(C_OpenSession)
    SYM(C_Login) SYM(C_Logout) SYM(C_InitPIN) SYM(C_CreateObject)
    SYM(C_SignInit) SYM(C_Sign) SYM(C_VerifyInit) SYM(C_Verify)

    if (argc > 1 && strcmp(argv[1], "strict") == 0) {
        printf("\nStrict mode (FHSM_MODE=strict)\n");
        int r = strict();
        return r ? r : (fails ? 1 : 0);
    }

    printf("CKM_EDDSA with CK_EDDSA_PARAMS: RFC 8032 variants\n\n");
    setenv("FHSM_MODE", "permissive", 1);
    int r = permissive();
    if (r) return r;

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
