/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_sign_recover.c --- C_SignRecoverInit, C_SignRecover,
 * C_VerifyRecoverInit, C_VerifyRecover (PKCS#11 v3.2 §5.13.5-6, §5.15.5-6).
 *
 * CKM_RSA_PKCS: the signature with recovery is the PKCS #1 v1.5 block type 1
 * over the data, the same bytes C_Sign gives with CKM_RSA_PKCS, and
 * C_VerifyRecover gives the data back. CKM_RSA_X_509, in the
 * all-mechanisms build: the k-byte block back, as pkcs11-check builds it.
 * CKA_SIGN_RECOVER and CKA_VERIFY_RECOVER: FALSE by default, TRUE when asked,
 * required, modifiable, kept by a copy. Lengths, the size query and
 * CKR_BUFFER_TOO_SMALL, a changed signature. Slots 46, 47, 52 and 53.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG ulMinKeySize, ulMaxKeySize; CK_FLAGS flags; } CK_MECHANISM_INFO;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
struct fl240 { CK_VERSION version; void *pfn[68]; };

#define CKR_OK                        0UL
#define CKR_DATA_LEN_RANGE            0x21UL
#define CKR_KEY_FUNCTION_NOT_PERMITTED 0x68UL
#define CKR_MECHANISM_INVALID         0x70UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_SIGNATURE_INVALID         0xC0UL
#define CKR_SIGNATURE_LEN_RANGE       0xC1UL
#define CKR_BUFFER_TOO_SMALL          0x150UL
#define CKF_RW                        6UL
#define CKF_SIGN_RECOVER              0x1000UL
#define CKF_VERIFY_RECOVER            0x4000UL
#define CKA_TOKEN                     1UL
#define CKA_SIGN                      0x108UL
#define CKA_SIGN_RECOVER              0x109UL
#define CKA_VERIFY                    0x10AUL
#define CKA_VERIFY_RECOVER            0x10BUL
#define CKA_MODULUS_BITS              0x121UL
#define CKA_PUBLIC_EXPONENT           0x122UL
#define CKM_RSA_PKCS_KEY_PAIR_GEN     0x0UL
#define CKM_RSA_PKCS                  0x1UL
#define CKM_RSA_X_509                 0x3UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

typedef CK_RV (*rinit_t)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
typedef CK_RV (*rop_t)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_GetFunctionList)(void**);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG,
                             CK_OBJECT_HANDLE*);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_MECHANISM_INFO*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static rinit_t C_SignRecoverInit, C_VerifyRecoverInit;
static rop_t   C_SignRecover, C_VerifyRecover;

static CK_BYTE g_yes = 1, g_no = 0;
static CK_BYTE g_data[] = "twenty-odd bytes to recover";
#define DL ((CK_ULONG)(sizeof g_data - 1))

static int attr_bool(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG a)
{
    CK_BYTE v = 0xEE;
    CK_ATTRIBUTE q = { a, &v, 1 };
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK || q.ulValueLen != 1) return -1;
    return v;
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_GetFunctionList); SYM(C_InitToken);
    SYM(C_OpenSession); SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_GenerateKeyPair); SYM(C_GetAttributeValue); SYM(C_SetAttributeValue);
    SYM(C_CopyObject); SYM(C_GetMechanismInfo); SYM(C_SignInit); SYM(C_Sign);
    SYM(C_SignRecoverInit); SYM(C_SignRecover); SYM(C_VerifyRecoverInit); SYM(C_VerifyRecover);
    if (!C_SignRecoverInit || !C_SignRecover || !C_VerifyRecoverInit || !C_VerifyRecover
        || !C_GetFunctionList)
        { fprintf(stderr,"missing symbols\n"); return 2; }

    printf("C_SignRecover and C_VerifyRecover\n\n");
    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"recover ",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }

    {
        struct fl240 *fl = NULL;
        int good = C_GetFunctionList((void**)&fl) == CKR_OK && fl
                && fl->pfn[46] == dlsym(lib, "C_SignRecoverInit")
                && fl->pfn[47] == dlsym(lib, "C_SignRecover")
                && fl->pfn[52] == dlsym(lib, "C_VerifyRecoverInit")
                && fl->pfn[53] == dlsym(lib, "C_VerifyRecover");
        ok(good, "slots 46, 47, 52 and 53 of the v2.40 list");
        printf("\n");
    }
    /* CKM_RSA_PKCS is advertised by the all-mechanisms build only; where it
     * is not, the recover operations refuse it and the attributes stand. */
    CK_MECHANISM_INFO mi; memset(&mi, 0, sizeof mi);
    const int adv = C_GetMechanismInfo(0, CKM_RSA_PKCS, &mi) == CKR_OK;

    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    CK_ULONG bits = 2048; CK_BYTE e[3] = { 1, 0, 1 };
    CK_MECHANISM kg = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
    CK_OBJECT_HANDLE pub = 0, priv = 0, pub0 = 0, priv0 = 0;
    {
        CK_ATTRIBUTE pt[] = {
            { CKA_MODULUS_BITS, &bits, sizeof bits }, { CKA_PUBLIC_EXPONENT, e, 3 },
            { CKA_TOKEN, &g_no, 1 }, { CKA_VERIFY, &g_yes, 1 }, { CKA_VERIFY_RECOVER, &g_yes, 1 },
        };
        CK_ATTRIBUTE kt[] = {
            { CKA_TOKEN, &g_no, 1 }, { CKA_SIGN, &g_yes, 1 }, { CKA_SIGN_RECOVER, &g_yes, 1 },
        };
        if (C_GenerateKeyPair(s, &kg, pt, 5, kt, 3, &pub, &priv)) { fprintf(stderr,"RSA pair\n"); return 2; }
        if (C_GenerateKeyPair(s, &kg, pt, 4, kt, 2, &pub0, &priv0)) { fprintf(stderr,"RSA pair 0\n"); return 2; }
    }

    printf("The attributes\n");
    ok(attr_bool(s, priv, CKA_SIGN_RECOVER) == 1 && attr_bool(s, pub, CKA_VERIFY_RECOVER) == 1,
       "asked TRUE at generation, read back TRUE");
    ok(attr_bool(s, priv0, CKA_SIGN_RECOVER) == 0 && attr_bool(s, pub0, CKA_VERIFY_RECOVER) == 0,
       "not asked, FALSE");
    CK_MECHANISM pk = { CKM_RSA_PKCS, NULL, 0 };
    if (adv) {
        ok(C_SignRecoverInit(s, &pk, priv0) == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "C_SignRecoverInit needs CKA_SIGN_RECOVER, CKA_SIGN is not enough");
        ok(C_VerifyRecoverInit(s, &pk, pub0) == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "C_VerifyRecoverInit needs CKA_VERIFY_RECOVER");
    }
    {
        CK_ATTRIBUTE on = { CKA_SIGN_RECOVER, &g_yes, 1 }, off = { CKA_SIGN_RECOVER, &g_no, 1 };
        ok(C_SetAttributeValue(s, priv0, &on, 1) == CKR_OK && attr_bool(s, priv0, CKA_SIGN_RECOVER) == 1
           && (!adv || (C_SignRecoverInit(s, &pk, priv0) == CKR_OK
                        && C_SignRecoverInit(s, NULL, 0) == CKR_OK)),
           adv ? "set TRUE, the operation starts (and a NULL mechanism ends it)"
               : "set TRUE, read back TRUE");
        CK_OBJECT_HANDLE c = 0;
        ok(C_CopyObject(s, priv0, &off, 1, &c) == CKR_OK && attr_bool(s, c, CKA_SIGN_RECOVER) == 0
           && attr_bool(s, priv0, CKA_SIGN_RECOVER) == 1,
           "a copy may turn it off, the source keeps it");
        ok(C_SetAttributeValue(s, pub0, &on, 1) == 0x12UL /* CKR_ATTRIBUTE_TYPE_INVALID */,
           "CKA_SIGN_RECOVER on a public key: CKR_ATTRIBUTE_TYPE_INVALID");
    }
    printf("\n");

    if (!adv) {
        printf("CKM_RSA_PKCS, not advertised by this build\n");
        ok(C_SignRecoverInit(s, &pk, priv) == CKR_MECHANISM_INVALID
           && C_VerifyRecoverInit(s, &pk, pub) == CKR_MECHANISM_INVALID,
           "both Inits refuse it: CKR_MECHANISM_INVALID");
        C_Finalize(NULL);
        printf("\n%s\n", fails ? "FAILURES" : "all good");
        return fails ? 1 : 0;
    }

    printf("CKM_RSA_PKCS\n");
    ok((mi.flags & (CKF_SIGN_RECOVER | CKF_VERIFY_RECOVER)) == (CKF_SIGN_RECOVER | CKF_VERIFY_RECOVER),
       "advertises CKF_SIGN_RECOVER and CKF_VERIFY_RECOVER");
    {
        CK_BYTE sig[256], ref[256], out[256];
        CK_ULONG sl = 0, rl = sizeof ref, ol = 0, small = 8;
        ok(C_SignInit(s, &pk, priv) == CKR_OK && C_Sign(s, g_data, DL, ref, &rl) == CKR_OK,
           "C_Sign, for reference");
        ok(C_SignRecover(s, g_data, DL, sig, &sl) == CKR_OPERATION_NOT_INITIALIZED,
           "C_SignRecover before its Init: CKR_OPERATION_NOT_INITIALIZED");
        ok(C_SignRecoverInit(s, &pk, priv) == CKR_OK
           && C_SignRecover(s, g_data, DL, NULL, &sl) == CKR_OK && sl == 256,
           "the size query: 256");
        ok(C_SignRecover(s, g_data, DL, sig, &small) == CKR_BUFFER_TOO_SMALL && small == 256,
           "  an 8-byte buffer: CKR_BUFFER_TOO_SMALL");
        sl = sizeof sig;
        ok(C_SignRecover(s, g_data, DL, sig, &sl) == CKR_OK && sl == 256 && memcmp(sig, ref, 256) == 0,
           "  C_SignRecover gives C_Sign's block type 1 signature");
        ok(C_VerifyRecoverInit(s, &pk, pub) == CKR_OK
           && C_VerifyRecover(s, sig, sl, NULL, &ol) == CKR_OK && ol == DL,
           "C_VerifyRecover's size query: the data's length");
        small = 4;
        ok(C_VerifyRecover(s, sig, sl, out, &small) == CKR_BUFFER_TOO_SMALL,
           "  a 4-byte buffer: CKR_BUFFER_TOO_SMALL");
        ol = sizeof out;
        ok(C_VerifyRecover(s, sig, sl, out, &ol) == CKR_OK && ol == DL && memcmp(out, g_data, DL) == 0,
           "  the data, recovered");
        sig[100] ^= 1; ol = sizeof out;
        ok(C_VerifyRecoverInit(s, &pk, pub) == CKR_OK
           && C_VerifyRecover(s, sig, sl, out, &ol) == CKR_SIGNATURE_INVALID,
           "a changed signature: CKR_SIGNATURE_INVALID");
        ol = sizeof out;
        ok(C_VerifyRecoverInit(s, &pk, pub) == CKR_OK
           && C_VerifyRecover(s, sig, sl - 1, out, &ol) == CKR_SIGNATURE_LEN_RANGE,
           "a short one: CKR_SIGNATURE_LEN_RANGE");
        CK_BYTE big[246]; memset(big, 0x5A, sizeof big); sl = sizeof sig;
        ok(C_SignRecoverInit(s, &pk, priv) == CKR_OK
           && C_SignRecover(s, big, sizeof big, sig, &sl) == CKR_DATA_LEN_RANGE,
           "246 bytes, over k - 11: CKR_DATA_LEN_RANGE");
    }
    printf("\n");

    printf("CKM_RSA_X_509\n");
    {
        CK_MECHANISM xm = { CKM_RSA_X_509, NULL, 0 };
        CK_RV rv = C_SignRecoverInit(s, &xm, priv);
        if (rv == CKR_MECHANISM_INVALID) {
            printf("  not in this build, skipped\n");
        } else {
            CK_BYTE blk[256], sig[256], out[256];
            blk[0] = 0; blk[1] = 1; memset(blk + 2, 0xFF, 237); blk[239] = 0;
            memcpy(blk + 240, "SignRecover data", 16);
            CK_ULONG sl = sizeof sig, ol = sizeof out;
            ok(rv == CKR_OK && C_SignRecover(s, blk, 256, sig, &sl) == CKR_OK && sl == 256,
               "C_SignRecover over pkcs11-check's 256-byte block");
            ok(C_VerifyRecoverInit(s, &xm, pub) == CKR_OK
               && C_VerifyRecover(s, sig, sl, out, &ol) == CKR_OK && ol == 256
               && memcmp(out, blk, 256) == 0,
               "  C_VerifyRecover gives the whole block back");
            CK_BYTE over[257]; memset(over, 0, sizeof over); sl = sizeof sig;
            ok(C_SignRecoverInit(s, &xm, priv) == CKR_OK
               && C_SignRecover(s, over, sizeof over, sig, &sl) == CKR_DATA_LEN_RANGE,
               "  k + 1 bytes: CKR_DATA_LEN_RANGE");
        }
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
