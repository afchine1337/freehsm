/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_message_sign.c --- message-based signing and verification
 * (PKCS#11 v3.0 §5.14, §5.16): C_MessageSignInit, C_SignMessage,
 * C_SignMessageBegin, C_SignMessageNext, C_MessageSignFinal and the five
 * verification counterparts.
 *
 * HMAC-SHA256 and HMAC-SHA256-GENERAL against C_Sign, which they must match
 * byte for byte; RSA-PSS and ECDSA, randomized, checked by C_Verify and by
 * the message verification; multipart messages, whose last part is the one
 * with a pulSignatureLen (signing) or a pSignature (verification), with the
 * size query and a retry after CKR_BUFFER_TOO_SMALL; the parameters that
 * cannot be kept for later messages refused; the flags; slots 82 to 91.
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
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
typedef struct { CK_ULONG hashAlg, mgf, sLen; } PSS_PARAMS;
struct fl30 { CK_VERSION version; void *pfn[92]; };

#define CKR_OK                        0UL
#define CKR_KEY_FUNCTION_NOT_PERMITTED 0x68UL
#define CKR_MECHANISM_INVALID         0x70UL
#define CKR_MECHANISM_PARAM_INVALID   0x71UL
#define CKR_OPERATION_ACTIVE          0x90UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_SIGNATURE_INVALID         0xC0UL
#define CKR_SIGNATURE_LEN_RANGE       0xC1UL
#define CKR_BUFFER_TOO_SMALL          0x150UL
#define CKF_RW                        6UL
#define CKF_MESSAGE_SIGN              0x08UL
#define CKF_MESSAGE_VERIFY            0x10UL
#define CKF_MULTI_MESSAGE             0x20UL
#define CKA_CLASS                     0UL
#define CKA_TOKEN                     1UL
#define CKA_VALUE                     0x11UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_SIGN                      0x108UL
#define CKA_VERIFY                    0x10AUL
#define CKA_MODULUS_BITS              0x121UL
#define CKA_PUBLIC_EXPONENT           0x122UL
#define CKA_EC_PARAMS                 0x180UL
#define CKO_SECRET_KEY                4UL
#define CKK_GENERIC_SECRET            0x10UL
#define CKM_RSA_PKCS_KEY_PAIR_GEN     0x0UL
#define CKM_SHA256_RSA_PKCS_PSS       0x43UL
#define CKM_SHA256                    0x250UL
#define CKM_SHA256_HMAC               0x251UL
#define CKM_SHA256_HMAC_GENERAL       0x252UL
#define CKM_EC_KEY_PAIR_GEN           0x1040UL
#define CKM_ECDSA_SHA256              0x1044UL
#define CKM_EDDSA                     0x1057UL
#define CKM_AES_GMAC                  0x108EUL
#define CKG_MGF1_SHA256               2UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

typedef CK_RV (*minit_t)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
typedef CK_RV (*sone_t)(CK_SESSION_HANDLE,void*,CK_ULONG,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
typedef CK_RV (*vone_t)(CK_SESSION_HANDLE,void*,CK_ULONG,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
typedef CK_RV (*mbegin_t)(CK_SESSION_HANDLE,void*,CK_ULONG);
typedef CK_RV (*mfinal_t)(CK_SESSION_HANDLE);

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
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_MECHANISM_INFO*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_GetInterface)(CK_BYTE*,CK_VERSION*,CK_INTERFACE**,CK_FLAGS);
static minit_t  C_MessageSignInit, C_MessageVerifyInit;
static sone_t   C_SignMessage, C_SignMessageNext;
static vone_t   C_VerifyMessage, C_VerifyMessageNext;
static mbegin_t C_SignMessageBegin, C_VerifyMessageBegin;
static mfinal_t C_MessageSignFinal, C_MessageVerifyFinal;

static CK_BYTE g_yes = 1, g_no = 0;
static CK_BYTE g_data[] = "a message signed in one part, then in three";
#define DL ((CK_ULONG)(sizeof g_data - 1))

/* Sign g_data in three parts as a message; the last part is sized first. */
static CK_RV sign_parts(CK_SESSION_HANDLE s, CK_BYTE *sig, CK_ULONG *sl)
{
    CK_ULONG a = DL / 3, b = DL / 3;
    CK_RV rv = C_SignMessageBegin(s, NULL, 0);
    if (!rv) rv = C_SignMessageNext(s, NULL, 0, g_data, a, NULL, NULL);
    if (!rv) rv = C_SignMessageNext(s, NULL, 0, g_data + a, b, NULL, NULL);
    CK_ULONG need = 0;
    if (!rv) rv = C_SignMessageNext(s, NULL, 0, g_data + a + b, DL - a - b, NULL, &need);
    if (!rv && need > *sl) return 0xFFFFUL;
    if (!rv) rv = C_SignMessageNext(s, NULL, 0, g_data + a + b, DL - a - b, sig, sl);
    return rv;
}

static CK_RV verify_parts(CK_SESSION_HANDLE s, CK_BYTE *sig, CK_ULONG sl)
{
    CK_ULONG a = DL / 2;
    CK_RV rv = C_VerifyMessageBegin(s, NULL, 0);
    if (!rv) rv = C_VerifyMessageNext(s, NULL, 0, g_data, a, NULL, 0);
    if (!rv) rv = C_VerifyMessageNext(s, NULL, 0, g_data + a, DL - a, sig, sl);
    return rv;
}

/* The checks every mechanism gets. `deterministic`: the message signature
 * must equal C_Sign's; otherwise each must verify. */
static void exercise(CK_SESSION_HANDLE s, const char *name, CK_MECHANISM *m,
                     CK_OBJECT_HANDLE sk, CK_OBJECT_HANDLE vk, int deterministic)
{
    CK_BYTE ref[512], sig[512], sig2[512];
    CK_ULONG rl = sizeof ref, sl = sizeof sig, sl2 = sizeof sig2;
    printf("%s\n", name);
    ok(C_SignInit(s, m, sk) == CKR_OK && C_Sign(s, g_data, DL, ref, &rl) == CKR_OK,
       "C_Sign, for reference");
    ok(C_MessageSignInit(s, m, sk) == CKR_OK, "C_MessageSignInit");
    ok(C_MessageSignInit(s, m, sk) == CKR_OPERATION_ACTIVE, "  a second one: CKR_OPERATION_ACTIVE");
    {
        /* None of these mechanisms has a per-message parameter: one given,
         * whatever its claimed length, is refused, not ignored. */
        CK_BYTE junk[8] = {0};
        CK_ULONG jl = sizeof sig;
        ok(C_SignMessageBegin(s, junk, (CK_ULONG)1 << 62) == CKR_MECHANISM_PARAM_INVALID
           && C_SignMessage(s, junk, sizeof junk, g_data, DL, sig, &jl) == CKR_MECHANISM_PARAM_INVALID
           && C_SignMessageNext(s, NULL, 0, g_data, 1, NULL, NULL) == CKR_OPERATION_NOT_INITIALIZED,
           "a per-message parameter: CKR_MECHANISM_PARAM_INVALID, no message opened");
    }

    CK_ULONG need = 0, small = 1;
    ok(C_SignMessage(s, NULL, 0, g_data, DL, NULL, &need) == CKR_OK && need >= (deterministic ? rl : 1),
       "the size query");
    ok(C_SignMessage(s, NULL, 0, g_data, DL, sig, &small) == CKR_BUFFER_TOO_SMALL,
       "  a one-byte buffer: CKR_BUFFER_TOO_SMALL");
    ok(C_SignMessage(s, NULL, 0, g_data, DL, sig, &sl) == CKR_OK
       && (deterministic ? (sl == rl && memcmp(sig, ref, rl) == 0) : 1),
       deterministic ? "C_SignMessage gives C_Sign's signature" : "C_SignMessage");
    ok(C_VerifyInit(s, m, vk) == CKR_OK && C_Verify(s, g_data, DL, sig, sl) == CKR_OK,
       "  which C_Verify accepts");

    ok(sign_parts(s, sig2, &sl2) == CKR_OK
       && (deterministic ? (sl2 == rl && memcmp(sig2, ref, rl) == 0) : 1),
       deterministic ? "a message in three parts: the same signature" : "a message in three parts");
    ok(C_SignMessage(s, NULL, 0, g_data, DL, sig, &sl) == CKR_OK,
       "  the message is closed, the process is not");
    ok(C_SignMessageBegin(s, NULL, 0) == CKR_OK
       && C_SignMessage(s, NULL, 0, g_data, DL, sig, &sl) == CKR_OPERATION_ACTIVE,
       "C_SignMessage while a message is open: CKR_OPERATION_ACTIVE");
    ok(C_MessageSignFinal(s) == CKR_OK
       && C_SignMessage(s, NULL, 0, g_data, DL, sig, &sl) == CKR_OPERATION_NOT_INITIALIZED,
       "C_MessageSignFinal ends the process, its open message with it");

    ok(C_MessageVerifyInit(s, m, vk) == CKR_OK, "C_MessageVerifyInit");
    ok(C_VerifyMessage(s, NULL, 0, g_data, DL, ref, (CK_ULONG)1 << 63) == CKR_SIGNATURE_LEN_RANGE,
       "a signature length of 2^63: CKR_SIGNATURE_LEN_RANGE");
    ok(C_VerifyInit(s, m, vk) == CKR_OK
       && C_Verify(s, g_data, DL, ref, (CK_ULONG)1 << 63) == CKR_SIGNATURE_LEN_RANGE,
       "  and through C_Verify");
    ok(C_VerifyMessage(s, NULL, 0, g_data, DL, ref, rl) == CKR_OK,
       "C_VerifyMessage accepts C_Sign's signature");
    ok(verify_parts(s, sig2, sl2) == CKR_OK, "  and the three-part one, in two parts");
    CK_BYTE bad[512]; memcpy(bad, ref, rl); bad[rl / 2] ^= 0x01;
    ok(C_VerifyMessage(s, NULL, 0, g_data, DL, bad, rl) == CKR_SIGNATURE_INVALID,
       "a changed signature: CKR_SIGNATURE_INVALID");
    ok(verify_parts(s, bad, rl) == CKR_SIGNATURE_INVALID, "  in parts too");
    ok(C_VerifyMessageNext(s, NULL, 0, g_data, 1, NULL, 0) == CKR_OPERATION_NOT_INITIALIZED,
       "  and the last part closed the message");
    ok(C_MessageVerifyFinal(s) == CKR_OK, "C_MessageVerifyFinal");
    printf("\n");
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_GenerateKeyPair);
    SYM(C_GetMechanismInfo); SYM(C_SignInit); SYM(C_Sign); SYM(C_VerifyInit); SYM(C_Verify);
    SYM(C_GetInterface);
    SYM(C_MessageSignInit); SYM(C_SignMessage); SYM(C_SignMessageBegin);
    SYM(C_SignMessageNext); SYM(C_MessageSignFinal);
    SYM(C_MessageVerifyInit); SYM(C_VerifyMessage); SYM(C_VerifyMessageBegin);
    SYM(C_VerifyMessageNext); SYM(C_MessageVerifyFinal);
    if (!C_MessageSignInit || !C_MessageVerifyFinal || !C_SignMessageNext
        || !C_VerifyMessageNext || !C_GetInterface)
        { fprintf(stderr,"missing symbols\n"); return 2; }

    printf("Message-based signing and verification\n\n");
    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"msgsign ",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }

    {
        static const char *names[10] = {
            "C_MessageSignInit", "C_SignMessage", "C_SignMessageBegin", "C_SignMessageNext",
            "C_MessageSignFinal", "C_MessageVerifyInit", "C_VerifyMessage",
            "C_VerifyMessageBegin", "C_VerifyMessageNext", "C_MessageVerifyFinal" };
        CK_INTERFACE *ifc = NULL;
        CK_VERSION v30 = { 3, 0 };
        struct fl30 *fl = NULL;
        int good = C_GetInterface((CK_BYTE*)"PKCS 11", &v30, &ifc, 0) == CKR_OK && ifc
                   && (fl = ifc->pFunctionList) != NULL;
        for (int i = 0; good && i < 10; ++i)
            if (fl->pfn[82 + i] != dlsym(lib, names[i])) good = 0;
        ok(good, "slots 82-91 of the v3.0 list are the ten functions");

        CK_MECHANISM_INFO mi; memset(&mi, 0, sizeof mi);
        const CK_FLAGS want = CKF_MESSAGE_SIGN | CKF_MESSAGE_VERIFY | CKF_MULTI_MESSAGE;
        ok(C_GetMechanismInfo(0, CKM_SHA256_HMAC, &mi) == CKR_OK && (mi.flags & want) == want,
           "CKM_SHA256_HMAC advertises the message flags");
        memset(&mi, 0, sizeof mi);
        ok(C_GetMechanismInfo(0, CKM_AES_GMAC, &mi) != CKR_OK
           || (mi.flags & (CKF_MESSAGE_SIGN | CKF_MESSAGE_VERIFY)) == 0,
           "CKM_AES_GMAC does not");
        printf("\n");
    }

    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    /* A 32-byte generic secret for HMAC, and one that may not sign. */
    CK_OBJECT_HANDLE hk = 0, hk_nosign = 0;
    {
        CK_ULONG kl = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET;
        CK_BYTE kv[32]; for (int i = 0; i < 32; ++i) kv[i] = (CK_BYTE)(0x60 + i);
        CK_ATTRIBUTE t[] = {
            { CKA_CLASS, &kl, sizeof kl }, { CKA_KEY_TYPE, &kt, sizeof kt },
            { CKA_VALUE, kv, sizeof kv }, { CKA_TOKEN, &g_no, 1 },
            { CKA_SIGN, &g_yes, 1 }, { CKA_VERIFY, &g_yes, 1 },
        };
        if (C_CreateObject(s, t, 6, &hk)) { fprintf(stderr,"HMAC key\n"); return 2; }
        t[4].pValue = &g_no;
        if (C_CreateObject(s, t, 6, &hk_nosign)) { fprintf(stderr,"HMAC key 2\n"); return 2; }
    }

    printf("What the Init refuses\n");
    {
        CK_MECHANISM hm = { CKM_SHA256_HMAC, NULL, 0 };
        ok(C_MessageSignInit(s, &hm, hk_nosign) == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "a key without CKA_SIGN");
        CK_ULONG ctx[3] = { 0, 4, 0 };
        CK_MECHANISM ed = { CKM_EDDSA, ctx, sizeof ctx };
        ok(C_MessageSignInit(s, &ed, hk) == CKR_MECHANISM_PARAM_INVALID,
           "a parameter that holds a pointer (CK_EDDSA_PARAMS)");
        CK_BYTE iv[12] = {0};
        CK_MECHANISM gm = { CKM_AES_GMAC, iv, sizeof iv };
        ok(C_MessageSignInit(s, &gm, hk) == CKR_MECHANISM_INVALID, "CKM_AES_GMAC");
        CK_MECHANISM tm = { 0x3E4UL /* CKM_TLS_MAC */, NULL, 0 };
        ok(C_MessageSignInit(s, &tm, hk) == CKR_MECHANISM_INVALID, "CKM_TLS_MAC");
        ok(C_SignMessage(s, NULL, 0, g_data, DL, NULL, &hm.ulParameterLen) == CKR_OPERATION_NOT_INITIALIZED,
           "  and nothing was started");
        printf("\n");
    }

    {
        CK_MECHANISM m = { CKM_SHA256_HMAC, NULL, 0 };
        exercise(s, "HMAC-SHA256", &m, hk, hk, 1);
    }
    {
        CK_ULONG mac_len = 16;
        CK_MECHANISM m = { CKM_SHA256_HMAC_GENERAL, &mac_len, sizeof mac_len };
        exercise(s, "HMAC-SHA256-GENERAL, 16 bytes", &m, hk, hk, 1);
    }
    {
        CK_ULONG bits = 2048; CK_BYTE e[3] = { 1, 0, 1 };
        CK_ATTRIBUTE pub[] = {
            { CKA_MODULUS_BITS, &bits, sizeof bits }, { CKA_PUBLIC_EXPONENT, e, 3 },
            { CKA_TOKEN, &g_no, 1 }, { CKA_VERIFY, &g_yes, 1 },
        };
        CK_ATTRIBUTE prv[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_SIGN, &g_yes, 1 } };
        CK_MECHANISM kg = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
        CK_OBJECT_HANDLE p = 0, k = 0;
        if (C_GenerateKeyPair(s, &kg, pub, 4, prv, 2, &p, &k)) { fprintf(stderr,"RSA pair\n"); return 2; }
        PSS_PARAMS pss = { CKM_SHA256, CKG_MGF1_SHA256, 32 };
        CK_MECHANISM m = { CKM_SHA256_RSA_PKCS_PSS, &pss, sizeof pss };
        exercise(s, "RSA-PSS-SHA256, 2048 bits", &m, k, p, 0);
    }
    {
        static CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };
        CK_ATTRIBUTE pub[] = {
            { CKA_EC_PARAMS, p256, sizeof p256 }, { CKA_TOKEN, &g_no, 1 },
            { CKA_VERIFY, &g_yes, 1 },
        };
        CK_ATTRIBUTE prv[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_SIGN, &g_yes, 1 } };
        CK_MECHANISM kg = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
        CK_OBJECT_HANDLE p = 0, k = 0;
        if (C_GenerateKeyPair(s, &kg, pub, 3, prv, 2, &p, &k)) { fprintf(stderr,"EC pair\n"); return 2; }
        CK_MECHANISM m = { CKM_ECDSA_SHA256, NULL, 0 };
        exercise(s, "ECDSA-SHA256, P-256", &m, k, p, 0);
    }

    C_Finalize(NULL);
    printf("%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
