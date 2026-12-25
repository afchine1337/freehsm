/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_verify_signature.c --- C_VerifySignatureInit, C_VerifySignature,
 * C_VerifySignatureUpdate, C_VerifySignatureFinal (PKCS#11 v3.2 §5.15.7-10).
 *
 * The signature is given at Init and the data after, the reverse of
 * C_VerifyInit / C_Verify. Checked with a MAC (HMAC-SHA256) and a signature
 * (ECDSA-SHA256 on P-256), single-part and multipart, good and bad; the
 * operation terminating where §5.15 says it does; the operation refusing
 * C_Verify, which did not start it; the cancel with a NULL mechanism; an
 * over-long signature; and the four functions in the v3.2 function list,
 * slots 94 to 97, where they answered CKR_FUNCTION_NOT_SUPPORTED.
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
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
struct fl32 { CK_VERSION version; void *pfn[104]; };

#define CKR_OK                       0UL
#define CKR_OPERATION_ACTIVE         0x90UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_SIGNATURE_INVALID        0xC0UL
#define CKR_SIGNATURE_LEN_RANGE      0xC1UL
#define CKF_RW                       6UL
#define CKA_CLASS                    0UL
#define CKA_TOKEN                    1UL
#define CKA_VALUE                    0x11UL
#define CKA_KEY_TYPE                 0x100UL
#define CKA_SIGN                     0x108UL
#define CKA_VERIFY                   0x10AUL
#define CKA_EC_PARAMS                0x180UL
#define CKO_SECRET_KEY               4UL
#define CKK_GENERIC_SECRET           0x10UL
#define CKM_SHA256_HMAC              0x251UL
#define CKM_EC_KEY_PAIR_GEN          0x1040UL
#define CKM_ECDSA_SHA256             0x1044UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

typedef CK_RV (*vsi_t)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE,CK_BYTE*,CK_ULONG);
typedef CK_RV (*vs_t)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
typedef CK_RV (*vsf_t)(CK_SESSION_HANDLE);

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_GetInterface)(CK_BYTE*,CK_VERSION*,CK_INTERFACE**,CK_FLAGS);
static vsi_t C_VerifySignatureInit;
static vs_t  C_VerifySignature;
static vs_t  C_VerifySignatureUpdate;
static vsf_t C_VerifySignatureFinal;

static CK_BYTE g_yes = 1, g_no = 0;
static CK_BYTE g_data[] = "the data the signature is over, in two parts";

static CK_RV sign(CK_SESSION_HANDLE s, CK_ULONG mech, CK_OBJECT_HANDLE k,
                  CK_BYTE *sig, CK_ULONG *sl)
{
    CK_MECHANISM m = { mech, NULL, 0 };
    CK_RV rv = C_SignInit(s, &m, k);
    if (rv) return rv;
    return C_Sign(s, g_data, sizeof g_data - 1, sig, sl);
}

/* The same checks for a MAC and for a signature. */
static void exercise(CK_SESSION_HANDLE s, const char *name, CK_ULONG mech,
                     CK_OBJECT_HANDLE sk, CK_OBJECT_HANDLE vk)
{
    CK_MECHANISM m = { mech, NULL, 0 };
    CK_BYTE sig[256]; CK_ULONG sl = sizeof sig;
    char what[96];
    CK_ULONG dl = sizeof g_data - 1, half = dl / 2;

    printf("%s\n", name);
    ok(sign(s, mech, sk, sig, &sl) == CKR_OK, "signed with C_Sign");

    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_OK,
       "single-part: CKR_OK");
    ok(C_VerifySignature(s, g_data, dl) == CKR_OPERATION_NOT_INITIALIZED,
       "  and the operation is over");

    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifySignatureUpdate(s, g_data, half) == CKR_OK
       && C_VerifySignatureUpdate(s, g_data + half, dl - half) == CKR_OK
       && C_VerifySignatureFinal(s) == CKR_OK,
       "multipart: CKR_OK");
    ok(C_VerifySignatureFinal(s) == CKR_OPERATION_NOT_INITIALIZED,
       "  and the operation is over");

    CK_BYTE bad[256]; memcpy(bad, sig, sl); bad[sl / 2] ^= 0x01;
    ok(C_VerifySignatureInit(s, &m, vk, bad, sl) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_SIGNATURE_INVALID,
       "a changed signature: CKR_SIGNATURE_INVALID");
    ok(C_VerifySignatureInit(s, &m, vk, bad, sl) == CKR_OK
       && C_VerifySignatureUpdate(s, g_data, dl) == CKR_OK
       && C_VerifySignatureFinal(s) == CKR_SIGNATURE_INVALID,
       "  multipart too");
    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifySignature(s, g_data, dl - 1) == CKR_SIGNATURE_INVALID,
       "other data: CKR_SIGNATURE_INVALID");

    /* The operation is C_VerifySignatureInit's, not C_VerifyInit's. */
    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK, "an operation is started");
    ok(C_Verify(s, g_data, dl, sig, sl) == CKR_OPERATION_NOT_INITIALIZED,
       "  C_Verify does not run it");
    ok(C_VerifyInit(s, &m, vk) == CKR_OPERATION_ACTIVE,
       "  C_VerifyInit finds it active");
    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OPERATION_ACTIVE,
       "  so does C_VerifySignatureInit");
    ok(C_VerifySignature(s, g_data, dl) == CKR_OK, "  and it still verifies");

    /* Nor is C_VerifyInit's operation C_VerifySignature's. */
    ok(C_VerifyInit(s, &m, vk) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_OPERATION_NOT_INITIALIZED
       && C_Verify(s, g_data, dl, sig, sl) == CKR_OK,
       "C_VerifySignature does not run C_VerifyInit's operation");

    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifySignatureInit(s, NULL, 0, NULL, 0) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_OPERATION_NOT_INITIALIZED,
       "a NULL mechanism cancels it");
    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifyInit(s, NULL, 0) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_OPERATION_NOT_INITIALIZED
       && C_VerifyInit(s, &m, vk) == CKR_OK
       && C_Verify(s, g_data, dl, sig, sl) == CKR_OK,
       "  so does C_VerifyInit's (#75), and it can start its own");

    CK_RV r1 = ~0UL;
    ok(C_VerifySignatureInit(s, &m, vk, sig, sl) == CKR_OK
       && C_VerifySignatureUpdate(s, g_data, half) == CKR_OK
       && (r1 = C_VerifySignature(s, g_data + half, dl - half)) != CKR_OK
       && C_VerifySignatureFinal(s) == CKR_OPERATION_NOT_INITIALIZED,
       "C_VerifySignature after an Update fails and ends the operation");

    CK_ULONG big = 70000;
    CK_BYTE *huge = calloc(1, big);
    snprintf(what, sizeof what, "a %lu-byte signature: CKR_SIGNATURE_LEN_RANGE", big);
    ok(huge && C_VerifySignatureInit(s, &m, vk, huge, big) == CKR_OK
       && C_VerifySignature(s, g_data, dl) == CKR_SIGNATURE_LEN_RANGE, what);
    free(huge);
    printf("\n");
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_GenerateKeyPair);
    SYM(C_SignInit); SYM(C_Sign); SYM(C_VerifyInit); SYM(C_Verify); SYM(C_GetInterface);
    SYM(C_VerifySignatureInit); SYM(C_VerifySignature);
    SYM(C_VerifySignatureUpdate); SYM(C_VerifySignatureFinal);
    if (!C_VerifySignatureInit || !C_VerifySignature || !C_VerifySignatureUpdate
        || !C_VerifySignatureFinal || !C_GetInterface)
        { fprintf(stderr,"missing symbols\n"); return 2; }

    printf("C_VerifySignature\n\n");

    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"verifsig",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }

    /* The v3.2 function list: slots 94..97 in the order of pkcs11f.h. */
    {
        CK_INTERFACE *ifc = NULL;
        CK_VERSION v32 = { 3, 2 };
        struct fl32 *fl = NULL;
        int got = C_GetInterface((CK_BYTE*)"PKCS 11", &v32, &ifc, 0) == CKR_OK && ifc
                  && (fl = ifc->pFunctionList) != NULL
                  && fl->version.major == 3 && fl->version.minor == 2;
        ok(got, "the v3.2 interface is offered");
        ok(got && fl->pfn[94] == dlsym(lib, "C_VerifySignatureInit")
               && fl->pfn[95] == dlsym(lib, "C_VerifySignature")
               && fl->pfn[96] == dlsym(lib, "C_VerifySignatureUpdate")
               && fl->pfn[97] == dlsym(lib, "C_VerifySignatureFinal"),
           "  slots 94-97 are the four functions");
    }

    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    ok(C_VerifySignature(s, g_data, 4) == CKR_OPERATION_NOT_INITIALIZED,
       "C_VerifySignature without an Init: CKR_OPERATION_NOT_INITIALIZED");
    ok(C_VerifySignatureFinal(s) == CKR_OPERATION_NOT_INITIALIZED,
       "C_VerifySignatureFinal without an Init: the same");
    ok(C_VerifySignatureInit(s, NULL, 0, NULL, 0) == CKR_OK,
       "a cancel with nothing active: CKR_OK");
    printf("\n");

    /* HMAC-SHA256 under a 32-byte generic secret. */
    {
        CK_ULONG kl = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET;
        CK_BYTE kv[32]; for (int i = 0; i < 32; ++i) kv[i] = (CK_BYTE)(0xA0 + i);
        CK_ATTRIBUTE t[] = {
            { CKA_CLASS, &kl, sizeof kl }, { CKA_KEY_TYPE, &kt, sizeof kt },
            { CKA_VALUE, kv, sizeof kv }, { CKA_TOKEN, &g_no, 1 },
            { CKA_SIGN, &g_yes, 1 }, { CKA_VERIFY, &g_yes, 1 },
        };
        CK_OBJECT_HANDLE k = 0;
        if (C_CreateObject(s, t, 6, &k)) { fprintf(stderr,"HMAC key\n"); return 2; }
        exercise(s, "HMAC-SHA256", CKM_SHA256_HMAC, k, k);
    }

    /* ECDSA-SHA256 on P-256. */
    {
        static CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };
        CK_ATTRIBUTE pub[] = {
            { CKA_EC_PARAMS, p256, sizeof p256 }, { CKA_TOKEN, &g_no, 1 },
            { CKA_VERIFY, &g_yes, 1 },
        };
        CK_ATTRIBUTE prv[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_SIGN, &g_yes, 1 } };
        CK_MECHANISM kg = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
        CK_OBJECT_HANDLE hp = 0, hk = 0;
        if (C_GenerateKeyPair(s, &kg, pub, 3, prv, 2, &hp, &hk)) { fprintf(stderr,"EC pair\n"); return 2; }
        exercise(s, "ECDSA-SHA256, P-256", CKM_ECDSA_SHA256, hk, hp);
    }

    C_Finalize(NULL);
    printf("%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
