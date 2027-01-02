/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_message_crypt.c --- message-based encryption and decryption
 * (PKCS#11 v3.0 §5.9, §5.11): C_MessageEncryptInit, C_EncryptMessage,
 * C_EncryptMessageBegin, C_EncryptMessageNext, C_MessageEncryptFinal and the
 * five decryption counterparts.
 *
 * AES-GCM carries most of it: a message's ciphertext and tag against the
 * single-part C_Encrypt with the same IV, AAD and key; the IV generators
 * (CKG_GENERATE, CKG_GENERATE_COUNTER with fixed bits, CKG_GENERATE_COUNTER_XOR)
 * and the IV written back; multipart messages, with the size query and a
 * retry after CKR_BUFFER_TOO_SMALL; a changed tag refused; the process
 * states. AES-CCM and, where the build has it, ChaCha20-Poly1305 round-trip.
 *
 * The counter generators: PKCS#11 v3.2 §6.13.7 wants each IV unique for a
 * session, and a counter that starts again at each C_MessageEncryptInit gives
 * two messages one key and one IV. The counter is the key's: it goes on in a
 * new operation, a new session, the other mechanism, after a logout, and when
 * the store is read again because another process changed it -- which a child,
 * this program run with the argument "child", does.
 * The ten functions are checked in slots 72 to 81 of the v3.0 list.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG ulMinKeySize, ulMaxKeySize; CK_FLAGS flags; } CK_MECHANISM_INFO;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct { char *pInterfaceName; void *pFunctionList; CK_FLAGS flags; } CK_INTERFACE;
struct fl30 { CK_VERSION version; void *pfn[92]; };

typedef struct { CK_BYTE *pIv; CK_ULONG ulIvLen, ulIvFixedBits, ivGenerator;
                 CK_BYTE *pTag; CK_ULONG ulTagBits; } GCM_MSG;
typedef struct { CK_BYTE *pIv; CK_ULONG ulIvLen, ulIvBits; CK_BYTE *pAAD;
                 CK_ULONG ulAADLen, ulTagBits; } GCM_PARAMS;
typedef struct { CK_ULONG ulDataLen; CK_BYTE *pNonce; CK_ULONG ulNonceLen, ulNonceFixedBits,
                 nonceGenerator; CK_BYTE *pMAC; CK_ULONG ulMACLen; } CCM_MSG;
typedef struct { CK_BYTE *pNonce; CK_ULONG ulNonceLen; CK_BYTE *pTag; } CHACHA_MSG;

#define CKR_OK                        0UL
#define CKR_KEY_FUNCTION_NOT_PERMITTED 0x68UL
#define CKR_MECHANISM_INVALID         0x70UL
#define CKR_MECHANISM_PARAM_INVALID   0x71UL
#define CKR_OPERATION_ACTIVE          0x90UL
#define CKR_OPERATION_NOT_INITIALIZED 0x91UL
#define CKR_BUFFER_TOO_SMALL          0x150UL
#define CKF_RW                        6UL
#define CKF_END_OF_MESSAGE            1UL
#define CKF_MESSAGE_ENCRYPT           0x02UL
#define CKF_MESSAGE_DECRYPT           0x04UL
#define CKF_MULTI_MESSAGE             0x20UL
#define CKA_CLASS                     0UL
#define CKA_TOKEN                     1UL
#define CKA_LABEL                     3UL
#define CKA_VALUE                     0x11UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_ENCRYPT                   0x104UL
#define CKA_DECRYPT                   0x105UL
#define CKO_SECRET_KEY                4UL
#define CKK_AES                       0x1FUL
#define CKK_CHACHA20                  0x33UL
#define CKM_AES_GCM                   0x1087UL
#define CKM_AES_CCM                   0x1088UL
#define CKM_CHACHA20_POLY1305         0x4021UL
#define CKG_NO_GENERATE               0UL
#define CKG_GENERATE                  1UL
#define CKG_GENERATE_COUNTER          2UL
#define CKG_GENERATE_COUNTER_XOR      4UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

typedef CK_RV (*minit_t)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
typedef CK_RV (*mone_t)(CK_SESSION_HANDLE,void*,CK_ULONG,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG,
                        CK_BYTE*,CK_ULONG*);
typedef CK_RV (*mbegin_t)(CK_SESSION_HANDLE,void*,CK_ULONG,CK_BYTE*,CK_ULONG);
typedef CK_RV (*mnext_t)(CK_SESSION_HANDLE,void*,CK_ULONG,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*,
                         CK_FLAGS);
typedef CK_RV (*mfinal_t)(CK_SESSION_HANDLE);

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_CloseSession)(CK_SESSION_HANDLE);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_MECHANISM_INFO*);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Encrypt)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_GetInterface)(CK_BYTE*,CK_VERSION*,CK_INTERFACE**,CK_FLAGS);
static minit_t  C_MessageEncryptInit, C_MessageDecryptInit;
static mone_t   C_EncryptMessage, C_DecryptMessage;
static mbegin_t C_EncryptMessageBegin, C_DecryptMessageBegin;
static mnext_t  C_EncryptMessageNext, C_DecryptMessageNext;
static mfinal_t C_MessageEncryptFinal, C_MessageDecryptFinal;

static CK_BYTE g_yes = 1, g_no = 0;
static CK_BYTE g_pt[] = "forty-four bytes of plaintext for the tests!";
static CK_BYTE g_aad[] = "associated data";
#define PTL ((CK_ULONG)(sizeof g_pt - 1))
#define AADL ((CK_ULONG)(sizeof g_aad - 1))

static CK_OBJECT_HANDLE make_key(CK_SESSION_HANDLE s, CK_ULONG kt, CK_ULONG len, int enc)
{
    CK_ULONG kl = CKO_SECRET_KEY;
    CK_BYTE v[32]; for (int i = 0; i < 32; ++i) v[i] = (CK_BYTE)(0x40 + i);
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &kl, sizeof kl }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE, v, len }, { CKA_TOKEN, &g_no, 1 },
        { CKA_ENCRYPT, enc ? &g_yes : &g_no, 1 }, { CKA_DECRYPT, &g_yes, 1 },
    };
    CK_OBJECT_HANDLE h = 0;
    return C_CreateObject(s, t, 6, &h) == CKR_OK ? h : 0;
}

static void gcm_msg(GCM_MSG *p, CK_BYTE *iv, CK_ULONG fixed, CK_ULONG gen, CK_BYTE *tag)
{
    p->pIv = iv; p->ulIvLen = 12; p->ulIvFixedBits = fixed; p->ivGenerator = gen;
    p->pTag = tag; p->ulTagBits = 128;
}

static void test_gcm(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_OBJECT_HANDLE k_noenc)
{
    printf("AES-GCM\n");
    CK_BYTE iv[12], tag[16], ct[64], pt[64];
    CK_ULONG cl, pl;
    GCM_MSG p;
    CK_MECHANISM m = { CKM_AES_GCM, &p, sizeof p };
    memset(iv, 0, sizeof iv);
    gcm_msg(&p, iv, 0, CKG_NO_GENERATE, tag);

    {
        CK_MECHANISM_INFO mi; memset(&mi, 0, sizeof mi);
        const CK_FLAGS want = CKF_MESSAGE_ENCRYPT | CKF_MESSAGE_DECRYPT | CKF_MULTI_MESSAGE;
        ok(C_GetMechanismInfo(0, CKM_AES_GCM, &mi) == CKR_OK && (mi.flags & want) == want,
           "CKM_AES_GCM advertises the message flags");
    }
    {
        CK_MECHANISM bare = { CKM_AES_GCM, NULL, 0 };
        CK_BYTE one = 0;
        CK_MECHANISM bad = { CKM_AES_GCM, &one, 1 };
        ok(C_MessageEncryptInit(s, &bare, k) == CKR_MECHANISM_PARAM_INVALID,
           "an Init without its message parameter is refused");
        ok(C_MessageEncryptInit(s, &bad, k) == CKR_MECHANISM_PARAM_INVALID,
           "  and with a malformed one");
        ok(C_MessageEncryptInit(s, &m, k_noenc) == CKR_KEY_FUNCTION_NOT_PERMITTED,
           "a key without CKA_ENCRYPT is refused at Init");
    }
    ok(C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OPERATION_NOT_INITIALIZED,
       "C_EncryptMessage before an Init: CKR_OPERATION_NOT_INITIALIZED");
    ok(C_MessageEncryptInit(s, &m, k) == CKR_OK, "C_MessageEncryptInit");
    ok(C_MessageEncryptInit(s, &m, k) == CKR_OPERATION_ACTIVE, "  a second one: CKR_OPERATION_ACTIVE");

    /* One message, the caller's IV, against C_Encrypt. */
    memset(iv, 0x11, sizeof iv);
    cl = 0;
    ok(C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, NULL, &cl) == CKR_OK && cl == PTL,
       "the size query gives the plaintext length");
    cl = sizeof ct;
    ok(C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OK && cl == PTL,
       "C_EncryptMessage, CKG_NO_GENERATE");
    {
        GCM_PARAMS gp = { iv, 12, 96, g_aad, AADL, 128 };
        CK_MECHANISM sm = { CKM_AES_GCM, &gp, sizeof gp };
        CK_BYTE ref[80]; CK_ULONG rl = sizeof ref;
        ok(C_EncryptInit(s, &sm, k) == CKR_OK && C_Encrypt(s, g_pt, PTL, ref, &rl) == CKR_OK
           && rl == PTL + 16 && memcmp(ref, ct, PTL) == 0 && memcmp(ref + PTL, tag, 16) == 0,
           "  ciphertext and tag are C_Encrypt's, with the same IV and AAD");
    }

    /* Decrypt it. */
    {
        CK_MECHANISM dm = { CKM_AES_GCM, &p, sizeof p };
        ok(C_MessageDecryptInit(s, &dm, k) == CKR_OK, "C_MessageDecryptInit");
        pl = sizeof pt;
        ok(C_DecryptMessage(s, &p, sizeof p, g_aad, AADL, ct, cl, pt, &pl) == CKR_OK
           && pl == PTL && memcmp(pt, g_pt, PTL) == 0,
           "C_DecryptMessage recovers the plaintext");
        tag[0] ^= 1;
        pl = sizeof pt;
        ok(C_DecryptMessage(s, &p, sizeof p, g_aad, AADL, ct, cl, pt, &pl) != CKR_OK,
           "  a changed tag is refused");
        tag[0] ^= 1;
        pl = sizeof pt;
        ok(C_DecryptMessage(s, &p, sizeof p, g_aad, AADL - 1, ct, cl, pt, &pl) != CKR_OK,
           "  so is other AAD");
    }

    /* CKG_GENERATE: an IV written back, different each time. */
    {
        CK_BYTE iv1[12], iv2[12];
        memset(iv, 0, sizeof iv);
        p.ivGenerator = CKG_GENERATE;
        cl = sizeof ct;
        int a = C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OK;
        memcpy(iv1, iv, 12);
        CK_BYTE ct2[64]; CK_ULONG cl2 = sizeof ct2;
        CK_BYTE tag1[16]; memcpy(tag1, tag, 16);
        int b = C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct2, &cl2) == CKR_OK;
        memcpy(iv2, iv, 12);
        CK_BYTE zero[12] = {0};
        ok(a && b && memcmp(iv1, zero, 12) != 0 && memcmp(iv1, iv2, 12) != 0,
           "CKG_GENERATE writes a fresh IV back to pIv");
        GCM_MSG dp; gcm_msg(&dp, iv1, 0, CKG_NO_GENERATE, tag1);
        pl = sizeof pt;
        ok(C_DecryptMessage(s, &dp, sizeof dp, g_aad, AADL, ct, cl, pt, &pl) == CKR_OK
           && memcmp(pt, g_pt, PTL) == 0,
           "  and the message decrypts with it");
    }

    /* CKG_GENERATE_COUNTER: 32 fixed bits, then a counter from zero. */
    {
        static const CK_BYTE fixed[4] = { 0xA1, 0xB2, 0xC3, 0xD4 };
        CK_BYTE w0[12] = { 0xA1,0xB2,0xC3,0xD4, 0,0,0,0, 0,0,0,0 };
        CK_BYTE w1[12] = { 0xA1,0xB2,0xC3,0xD4, 0,0,0,0, 0,0,0,1 };
        CK_MECHANISM em = { CKM_AES_GCM, &p, sizeof p };
        ok(C_MessageEncryptFinal(s) == CKR_OK && C_MessageEncryptInit(s, &em, k) == CKR_OK,
           "a new process, for the counters");
        memset(iv, 0xEE, sizeof iv); memcpy(iv, fixed, 4);
        p.ivGenerator = CKG_GENERATE_COUNTER; p.ulIvFixedBits = 32;
        cl = sizeof ct;
        int a = C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_OK
                && memcmp(iv, w0, 12) == 0;
        memset(iv + 4, 0xEE, 8);
        cl = sizeof ct;
        int b = C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_OK
                && memcmp(iv, w1, 12) == 0;
        ok(a && b, "CKG_GENERATE_COUNTER: fixed bits kept, counter 0 then 1");

        CK_BYTE x2[12] = { 0xA1,0xB2,0xC3,0xD4, 0,0,0,0, 0xF0,0xF0,0xF0,0xF2 };
        memcpy(iv + 4, "\0\0\0\0\xF0\xF0\xF0\xF0", 8);
        p.ivGenerator = CKG_GENERATE_COUNTER_XOR;
        cl = sizeof ct;
        ok(C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_OK
           && memcmp(iv, x2, 12) == 0,
           "CKG_GENERATE_COUNTER_XOR: the counter, now 2, xored in");
        p.ulIvFixedBits = 97;
        cl = sizeof ct;
        ok(C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_MECHANISM_PARAM_INVALID,
           "  more fixed bits than the IV has: CKR_MECHANISM_PARAM_INVALID");
        p.ulIvFixedBits = 0; p.ivGenerator = CKG_NO_GENERATE;
    }

    /* Multipart, against the single-part result with the same IV. */
    {
        memset(iv, 0x22, sizeof iv);
        CK_BYTE one_ct[64], one_tag[16]; CK_ULONG one_l = sizeof one_ct;
        p.pTag = one_tag;
        int a = C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, one_ct, &one_l) == CKR_OK;
        p.pTag = tag;
        memset(iv, 0x22, sizeof iv);
        CK_ULONG h = PTL / 2, n0 = 99;
        ok(a && C_EncryptMessageBegin(s, &p, sizeof p, g_aad, AADL) == CKR_OK,
           "C_EncryptMessageBegin");
        ok(C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OPERATION_ACTIVE,
           "  C_EncryptMessage while a message is open: CKR_OPERATION_ACTIVE");
        ok(C_EncryptMessageNext(s, &p, sizeof p, g_pt, h, ct, &n0, 0) == CKR_OK && n0 == 0,
           "  a first part, no output yet");
        CK_ULONG need = 0, small = 4;
        ok(C_EncryptMessageNext(s, &p, sizeof p, g_pt + h, PTL - h, NULL, &need,
                                CKF_END_OF_MESSAGE) == CKR_OK && need == PTL,
           "  the size query for the last part gives the whole message");
        ok(C_EncryptMessageNext(s, &p, sizeof p, g_pt + h, PTL - h, ct, &small,
                                CKF_END_OF_MESSAGE) == CKR_BUFFER_TOO_SMALL && small == PTL,
           "  a small buffer: CKR_BUFFER_TOO_SMALL, the message kept");
        cl = sizeof ct;
        ok(C_EncryptMessageNext(s, &p, sizeof p, g_pt + h, PTL - h, ct, &cl,
                                CKF_END_OF_MESSAGE) == CKR_OK && cl == PTL
           && memcmp(ct, one_ct, PTL) == 0 && memcmp(tag, one_tag, 16) == 0,
           "  the last part gives the single-part ciphertext and tag");
        ok(C_EncryptMessageNext(s, &p, sizeof p, g_pt, 1, ct, &cl, 0) == CKR_OPERATION_NOT_INITIALIZED,
           "  and the message is closed");

        memset(iv, 0x22, sizeof iv);
        ok(C_DecryptMessageBegin(s, &p, sizeof p, g_aad, AADL) == CKR_OK
           && C_DecryptMessageNext(s, &p, sizeof p, ct, h, pt, &n0, 0) == CKR_OK && n0 == 0,
           "C_DecryptMessageBegin and a first part, no plaintext before the tag");
        pl = sizeof pt;
        ok(C_DecryptMessageNext(s, &p, sizeof p, ct + h, PTL - h, pt, &pl, CKF_END_OF_MESSAGE)
           == CKR_OK && pl == PTL && memcmp(pt, g_pt, PTL) == 0,
           "  the last part checks the tag and gives the plaintext");
    }

    ok(C_MessageEncryptFinal(s) == CKR_OK, "C_MessageEncryptFinal");
    cl = sizeof ct;
    ok(C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_OPERATION_NOT_INITIALIZED,
       "  after it, C_EncryptMessage: CKR_OPERATION_NOT_INITIALIZED");
    ok(C_MessageDecryptInit(s, NULL, 0) == CKR_OK
       && C_DecryptMessage(s, &p, sizeof p, NULL, 0, ct, 4, pt, &pl) == CKR_OPERATION_NOT_INITIALIZED,
       "a NULL mechanism ends the decryption process");
    printf("\n");
}

static void test_ccm(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k)
{
    printf("AES-CCM\n");
    CK_BYTE nonce[12], mac[16], ct[64], pt[64];
    CK_ULONG cl = sizeof ct, pl = sizeof pt;
    memset(nonce, 0, sizeof nonce);
    CCM_MSG p = { PTL, nonce, 12, 0, CKG_GENERATE, mac, 16 };
    CK_MECHANISM m = { CKM_AES_CCM, &p, sizeof p };
    CK_BYTE zero[12] = {0};
    ok(C_MessageEncryptInit(s, &m, k) == CKR_OK
       && C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OK
       && cl == PTL && memcmp(nonce, zero, 12) != 0,
       "C_EncryptMessage with a generated nonce");
    p.nonceGenerator = CKG_NO_GENERATE;
    ok(C_MessageDecryptInit(s, &m, k) == CKR_OK
       && C_DecryptMessage(s, &p, sizeof p, g_aad, AADL, ct, cl, pt, &pl) == CKR_OK
       && pl == PTL && memcmp(pt, g_pt, PTL) == 0,
       "C_DecryptMessage recovers the plaintext");
    mac[15] ^= 1;
    pl = sizeof pt;
    ok(C_DecryptMessage(s, &p, sizeof p, g_aad, AADL, ct, cl, pt, &pl) != CKR_OK,
       "  a changed MAC is refused");
    (void)C_MessageEncryptFinal(s); (void)C_MessageDecryptFinal(s);
    printf("\n");
}

static void test_chacha(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k)
{
    printf("ChaCha20-Poly1305\n");
    CK_BYTE nonce[12], tag[16], ct[64], pt[64];
    CK_ULONG cl = sizeof ct, pl = sizeof pt;
    memset(nonce, 0x33, sizeof nonce);
    CHACHA_MSG p = { nonce, 96, tag };
    CK_MECHANISM m = { CKM_CHACHA20_POLY1305, &p, sizeof p };
    CK_RV rv = C_MessageEncryptInit(s, &m, k);
    if (rv == CKR_MECHANISM_INVALID) { printf("  not in this build, skipped\n\n"); return; }
    ok(rv == CKR_OK && C_EncryptMessage(s, &p, sizeof p, g_aad, AADL, g_pt, PTL, ct, &cl) == CKR_OK,
       "C_EncryptMessage, ulNonceLen in bits");
    p.ulNonceLen = 12;
    ok(C_MessageDecryptInit(s, &m, k) == CKR_OK
       && C_DecryptMessage(s, &p, sizeof p, g_aad, AADL, ct, cl, pt, &pl) == CKR_OK
       && pl == PTL && memcmp(pt, g_pt, PTL) == 0,
       "C_DecryptMessage, ulNonceLen in bytes, recovers the plaintext");
    (void)C_MessageEncryptFinal(s); (void)C_MessageDecryptFinal(s);
    printf("\n");
}

/* An AES key kept in the token, with a label. */
static CK_OBJECT_HANDLE make_token_key(CK_SESSION_HANDLE s, const char *name)
{
    CK_ULONG kl = CKO_SECRET_KEY, kt = CKK_AES;
    CK_BYTE v[32]; memset(v, 0x5C, sizeof v);
    char lab[32]; snprintf(lab, sizeof lab, "%s", name);
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &kl, sizeof kl }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE, v, sizeof v }, { CKA_TOKEN, &g_yes, 1 },
        { CKA_ENCRYPT, &g_yes, 1 }, { CKA_DECRYPT, &g_yes, 1 },
        { CKA_LABEL, lab, (CK_ULONG)strlen(lab) },
    };
    CK_OBJECT_HANDLE h = 0;
    return C_CreateObject(s, t, 7, &h) == CKR_OK ? h : 0;
}

/* The object with this label, or 0 when there is not exactly one. */
static CK_OBJECT_HANDLE find_label(CK_SESSION_HANDLE s, const char *name)
{
    char lab[32]; snprintf(lab, sizeof lab, "%s", name);
    CK_ATTRIBUTE t = { CKA_LABEL, lab, (CK_ULONG)strlen(lab) };
    CK_OBJECT_HANDLE h[4]; CK_ULONG n = 0;
    if (C_FindObjectsInit(s, &t, 1) != CKR_OK) return 0;
    CK_RV rv = C_FindObjects(s, h, 4, &n);
    (void)C_FindObjectsFinal(s);
    return rv == CKR_OK && n == 1 ? h[0] : 0;
}

/* One AES-GCM message with a counter generator, in an operation of its own
 * when `own` is set. `fixed` bits of 0xA5 bytes, zeros below them on input.
 * The low 8 bytes of the IV come back in *low. */
static CK_RV count_msg(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG gen, CK_ULONG fixed,
                       int own, unsigned long long *low, CK_BYTE *ct)
{
    CK_BYTE iv[12], tag[16], out[64];
    CK_ULONG cl = sizeof out;
    GCM_MSG p;
    CK_MECHANISM m = { CKM_AES_GCM, &p, sizeof p };
    memset(iv, 0, sizeof iv); memset(iv, 0xA5, 4);
    gcm_msg(&p, iv, fixed, gen, tag);
    CK_RV rv = own ? C_MessageEncryptInit(s, &m, k) : CKR_OK;
    if (rv != CKR_OK) return rv;
    rv = C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, out, &cl);
    if (own) (void)C_MessageEncryptFinal(s);
    *low = 0;
    for (int i = 4; i < 12; ++i) *low = (*low << 8) | iv[i];
    if (ct) memcpy(ct, out, PTL);
    return rv;
}

/* The same, in an operation of its own, is counter value `want`. */
static int counts(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG gen, unsigned long long want)
{
    unsigned long long low = 99;
    CK_RV rv = count_msg(s, k, gen, 32, 1, &low, NULL);
    if (rv == CKR_OK && low == want) return 1;
    printf("    rv 0x%lx, counter %llu, expected %llu\n", rv, low, want);
    return 0;
}

/* Another process, which adds a key to the token. */
static int run_child(void)
{
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (pid == 0) {
        char self[] = "test_message_crypt", arg[] = "child";
        char *av[] = { self, arg, NULL };
        execv("/proc/self/exe", av);
        _exit(127);
    }
    int st = 0;
    return waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

static int child_main(void)
{
    CK_SESSION_HANDLE s = 0;
    if (C_Initialize(NULL) || C_OpenSession(0,CKF_RW,NULL,NULL,&s)
        || C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) return 1;
    const int good = make_token_key(s, "from-child") != 0;
    C_Finalize(NULL);
    return good ? 0 : 1;
}

static void test_counter(CK_SESSION_HANDLE s)
{
    printf("The counter of a key\n");
    CK_OBJECT_HANDLE k = make_key(s, CKK_AES, 32, 1), k2 = make_key(s, CKK_AES, 32, 1);
    CK_OBJECT_HANDLE k3 = make_key(s, CKK_AES, 32, 1);
    unsigned long long a = 99, b = 99, c = 99;
    CK_BYTE ca[64], cb[64];

    ok(k && k2 && k3 && count_msg(s, k, CKG_GENERATE_COUNTER, 32, 1, &a, ca) == CKR_OK && a == 0,
       "the first IV of a key is zero");
    ok(count_msg(s, k, CKG_GENERATE_COUNTER, 32, 1, &b, cb) == CKR_OK && b == 1
       && memcmp(ca, cb, PTL) != 0,
       "a new C_MessageEncryptInit goes on, and the ciphertext differs");
    ok(counts(s, k, CKG_GENERATE_COUNTER_XOR, 2), "CKG_GENERATE_COUNTER_XOR goes on too");

    {
        CK_BYTE iv[12], tag[16];
        GCM_MSG p; CK_MECHANISM m = { CKM_AES_GCM, &p, sizeof p };
        memset(iv, 0, sizeof iv);
        gcm_msg(&p, iv, 32, CKG_GENERATE_COUNTER, tag);
        ok(C_MessageEncryptInit(s, &m, k) == CKR_OK
           && C_EncryptMessageBegin(s, &p, sizeof p, NULL, 0) == CKR_OK && iv[11] == 3,
           "  and C_EncryptMessageBegin");
        ok(C_MessageEncryptInit(s, NULL, 0) == CKR_OK && counts(s, k, CKG_GENERATE_COUNTER, 4),
           "  whose value is not given again when the message is dropped");
    }
    {
        CK_SESSION_HANDLE s2 = 0;
        ok(C_OpenSession(0, CKF_RW, NULL, NULL, &s2) == CKR_OK
           && counts(s2, k, CKG_GENERATE_COUNTER, 5),
           "a second session goes on");
        if (s2) (void)C_CloseSession(s2);
        ok(counts(s, k, CKG_GENERATE_COUNTER, 6), "  and the first one after it");
    }
    {
        CK_BYTE nonce[12], mac[16], ct[64]; CK_ULONG cl = sizeof ct;
        CCM_MSG p = { PTL, nonce, 12, 32, CKG_GENERATE_COUNTER, mac, 16 };
        CK_MECHANISM m = { CKM_AES_CCM, &p, sizeof p };
        memset(nonce, 0, sizeof nonce);
        ok(C_MessageEncryptInit(s, &m, k) == CKR_OK
           && C_EncryptMessage(s, &p, sizeof p, NULL, 0, g_pt, PTL, ct, &cl) == CKR_OK
           && nonce[11] == 7,
           "AES-CCM takes the next value");
        (void)C_MessageEncryptFinal(s);
    }
    ok(counts(s, k2, CKG_GENERATE_COUNTER, 0), "another key starts at zero");

    /* 95 fixed bits leave one: two values, in all operations together. */
    ok(count_msg(s, k3, CKG_GENERATE_COUNTER, 95, 1, &a, NULL) == CKR_OK && a == 0
       && count_msg(s, k3, CKG_GENERATE_COUNTER, 95, 1, &b, NULL) == CKR_OK && b == 1,
       "one bit for the counter: 0, then 1");
    ok(count_msg(s, k3, CKG_GENERATE_COUNTER, 95, 1, &c, NULL) == CKR_MECHANISM_PARAM_INVALID,
       "  then CKR_MECHANISM_PARAM_INVALID, also in a new operation");
    ok(counts(s, k3, CKG_GENERATE_COUNTER, 2), "  which uses no value");

    CK_OBJECT_HANDLE tk = make_token_key(s, "counter");
    ok(tk && counts(s, tk, CKG_GENERATE_COUNTER, 0), "a key of the token starts at zero");
    /* The logout ends the handle of a private key (§5.6.8), not its counter. */
    ok(C_Logout(s) == CKR_OK && C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN)) == CKR_OK
       && (tk = find_label(s, "counter")) != 0
       && counts(s, tk, CKG_GENERATE_COUNTER, 1),
       "  and goes on after a logout and a login");
    ok(run_child(), "  another process adds a key to the token");
    ok(make_token_key(s, "after-child") && find_label(s, "from-child") != 0,
       "  which this one sees, having read the store again");
    ok(counts(s, tk, CKG_GENERATE_COUNTER, 2), "  and the counter goes on");
    printf("\n");
}

int main(int argc, char **argv)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject);
    SYM(C_GetMechanismInfo); SYM(C_EncryptInit); SYM(C_Encrypt); SYM(C_GetInterface);
    SYM(C_CloseSession); SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    SYM(C_MessageEncryptInit); SYM(C_EncryptMessage); SYM(C_EncryptMessageBegin);
    SYM(C_EncryptMessageNext); SYM(C_MessageEncryptFinal);
    SYM(C_MessageDecryptInit); SYM(C_DecryptMessage); SYM(C_DecryptMessageBegin);
    SYM(C_DecryptMessageNext); SYM(C_MessageDecryptFinal);
    if (!C_MessageEncryptInit || !C_MessageDecryptFinal || !C_EncryptMessageNext
        || !C_DecryptMessageNext || !C_GetInterface)
        { fprintf(stderr,"missing symbols\n"); return 2; }

    if (argc > 1 && strcmp(argv[1], "child") == 0) return child_main();

    printf("Message-based encryption and decryption\n\n");
    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"msgcrypt",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }

    {
        static const char *names[10] = {
            "C_MessageEncryptInit", "C_EncryptMessage", "C_EncryptMessageBegin",
            "C_EncryptMessageNext", "C_MessageEncryptFinal", "C_MessageDecryptInit",
            "C_DecryptMessage", "C_DecryptMessageBegin", "C_DecryptMessageNext",
            "C_MessageDecryptFinal" };
        CK_INTERFACE *ifc = NULL;
        CK_VERSION v30 = { 3, 0 };
        struct fl30 *fl = NULL;
        int good = C_GetInterface((CK_BYTE*)"PKCS 11", &v30, &ifc, 0) == CKR_OK && ifc
                   && (fl = ifc->pFunctionList) != NULL;
        for (int i = 0; good && i < 10; ++i)
            if (fl->pfn[72 + i] != dlsym(lib, names[i])) good = 0;
        ok(good, "slots 72-81 of the v3.0 list are the ten functions");
        printf("\n");
    }

    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    CK_OBJECT_HANDLE aes = make_key(s, CKK_AES, 32, 1), aes_noenc = make_key(s, CKK_AES, 32, 0);
    CK_OBJECT_HANDLE cc = make_key(s, CKK_CHACHA20, 32, 1);
    if (!aes || !aes_noenc) { fprintf(stderr,"AES keys\n"); return 2; }
    test_gcm(s, aes, aes_noenc);
    test_ccm(s, aes);
    if (cc) test_chacha(s, cc);
    else printf("ChaCha20-Poly1305\n  no ChaCha20 key in this build, skipped\n\n");

    test_counter(s);

    C_Finalize(NULL);
    printf("%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
