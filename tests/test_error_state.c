/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_error_state.c --- once the module has latched its error state, it
 * performs no operation and outputs no data.
 *
 * A DRBG alarm, a failed pairwise test or a failed audit write latches the
 * error state (fhsm_state_latch_error). FHSM_REQUIRE_INITIALIZED, at the top
 * of every entry point, tested only for "not initialised", and 24 entry
 * points added their own check for the error state. The other 53 did not:
 * C_SignInit, C_Sign, C_Encrypt*, C_Decrypt*, C_Verify*, C_Digest,
 * C_GetAttributeValue, C_FindObjects* and the message functions went on
 * working, so a module that had stopped its random generator still served
 * an HMAC.
 *
 * The error is latched here directly. What latches it is tested elsewhere
 * (test_drbg_health, test_audit_failure_op, test_audit_backpressure); this
 * test is about what the entry points do afterwards. Linked against the
 * module objects, like test_audit_failure_op.
 *
 * Without the fix, the "refused" cases below get CKR_OK.
 * ========================================================================= */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_ULONG, CK_RV, CK_SLOT_ID, CK_FLAGS,
                      CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_USER_TYPE;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_BYTE major, minor; } CK_VERSION;
typedef struct {
    CK_VERSION cryptokiVersion; CK_BYTE manufacturerID[32]; CK_FLAGS flags;
    CK_BYTE libraryDescription[32]; CK_VERSION libraryVersion;
} CK_INFO;

extern CK_RV C_Initialize(void *);
extern CK_RV C_Finalize(void *);
extern CK_RV C_GetInfo(CK_INFO *);
extern CK_RV C_GetSlotList(CK_BYTE, CK_SLOT_ID *, CK_ULONG *);
extern CK_RV C_InitToken(CK_SLOT_ID, CK_BYTE *, CK_ULONG, CK_BYTE *);
extern CK_RV C_OpenSession(CK_SLOT_ID, CK_FLAGS, void *, void *, CK_SESSION_HANDLE *);
extern CK_RV C_Login(CK_SESSION_HANDLE, CK_USER_TYPE, CK_BYTE *, CK_ULONG);
extern CK_RV C_Logout(CK_SESSION_HANDLE);
extern CK_RV C_InitPIN(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_GenerateKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_ATTRIBUTE *,
                           CK_ULONG, CK_OBJECT_HANDLE *);
extern CK_RV C_SignInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Sign(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_SignUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_EncryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Encrypt(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_DecryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_VerifyInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_DigestInit(CK_SESSION_HANDLE, CK_MECHANISM *);
extern CK_RV C_Digest(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_GetAttributeValue(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
extern CK_RV C_FindObjectsInit(CK_SESSION_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
extern CK_RV C_GenerateRandom(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);

/* From fhsm_state.c (include/fhsm_common.h). */
extern void fhsm_state_latch_error(const char *reason);

#define CKR_OK                 0x0UL
#define CKR_FUNCTION_FAILED    0x6UL
#define CKU_SO                 0UL
#define CKU_USER               1UL
#define CKF_RW_SESSION         0x2UL
#define CKF_SERIAL_SESSION     0x4UL
#define CKA_CLASS              0x000UL
#define CKA_ENCRYPT            0x104UL
#define CKA_DECRYPT            0x105UL
#define CKA_SIGN               0x108UL
#define CKA_VERIFY             0x10aUL
#define CKA_KEY_TYPE           0x100UL
#define CKA_VALUE_LEN          0x161UL
#define CKO_SECRET_KEY         0x4UL
#define CKK_AES                0x1fUL
#define CKK_GENERIC_SECRET     0x10UL
#define CKM_SHA256             0x250UL
#define CKM_GENERIC_SECRET_KEY_GEN 0x350UL
#define CKM_SHA256_HMAC        0x251UL
#define CKM_AES_KEY_GEN        0x1080UL
#define CKM_AES_CBC_PAD        0x1085UL

static int fails = 0;
static void ck(const char *what, int ok) {
    printf("  %-62s %s\n", what, ok ? "OK" : "<<< FAIL");
    if (!ok) fails++;
}

static int all_zero(const CK_BYTE *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static CK_BYTE g_true = 1;
static CK_BYTE g_iv[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static CK_BYTE g_msg[] = "nothing after an error";

int main(void) {
    printf("test_error_state : no operation once the error state is latched\n");
    if (!getenv("FHSM_TOKENS_DIR")) { printf("FHSM_TOKENS_DIR not set\n"); return 2; }

    CK_BYTE so[] = "00000000", user[] = "11111111", label[32];
    memset(label, ' ', sizeof label); memcpy(label, "error-state", 11);
    CK_SESSION_HANDLE s = 0;
    if (C_Initialize(NULL) != CKR_OK
        || C_InitToken(0, so, 8, label) != CKR_OK
        || C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &s) != CKR_OK
        || C_Login(s, CKU_SO, so, 8) != CKR_OK
        || C_InitPIN(s, user, 8) != CKR_OK
        || C_Logout(s) != CKR_OK
        || C_Login(s, CKU_USER, user, 8) != CKR_OK) {
        printf("  setup failed\n");
        return 2;
    }

    CK_ULONG cls = CKO_SECRET_KEY, gkt = CKK_GENERIC_SECRET, akt = CKK_AES, len = 32;
    CK_ATTRIBUTE ht[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &gkt, sizeof gkt },
        { CKA_VALUE_LEN, &len, sizeof len },
        { CKA_SIGN, &g_true, 1 }, { CKA_VERIFY, &g_true, 1 },
    };
    CK_ATTRIBUTE at[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &akt, sizeof akt },
        { CKA_VALUE_LEN, &len, sizeof len },
        { CKA_ENCRYPT, &g_true, 1 }, { CKA_DECRYPT, &g_true, 1 },
    };
    CK_MECHANISM hg = { CKM_GENERIC_SECRET_KEY_GEN, NULL, 0 };
    CK_MECHANISM ag = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE hk = 0, ak = 0;
    if (C_GenerateKey(s, &hg, ht, 5, &hk) != CKR_OK
        || C_GenerateKey(s, &ag, at, 5, &ak) != CKR_OK) {
        printf("  keygen failed\n");
        return 2;
    }

    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    CK_MECHANISM cbc  = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_MECHANISM sha  = { CKM_SHA256, NULL, 0 };

    /* Control: the same calls work before the error. */
    CK_BYTE out[64]; CK_ULONG ol = sizeof out;
    ck("before: C_SignInit + C_Sign succeed",
       C_SignInit(s, &hmac, hk) == CKR_OK
       && C_Sign(s, g_msg, sizeof g_msg - 1, out, &ol) == CKR_OK && ol == 32);

    /* Operations started before the error, to be finished after it. */
    ck("before: C_SignInit for a signature finished after the error",
       C_SignInit(s, &hmac, hk) == CKR_OK);
    ck("before: C_EncryptInit for an encryption finished after the error",
       C_EncryptInit(s, &cbc, ak) == CKR_OK);

    fhsm_state_latch_error("test_error_state");

    /* An operation in flight does not complete. */
    memset(out, 0, sizeof out); ol = sizeof out;
    ck("C_Sign of an operation started before: refused",
       C_Sign(s, g_msg, sizeof g_msg - 1, out, &ol) == CKR_FUNCTION_FAILED
       && all_zero(out, sizeof out));
    memset(out, 0, sizeof out); ol = sizeof out;
    ck("C_Encrypt of an operation started before: refused",
       C_Encrypt(s, g_msg, sizeof g_msg - 1, out, &ol) == CKR_FUNCTION_FAILED
       && all_zero(out, sizeof out));
    ck("C_SignUpdate: refused",
       C_SignUpdate(s, g_msg, sizeof g_msg - 1) == CKR_FUNCTION_FAILED);

    /* No new operation starts. */
    ck("C_SignInit: refused",    C_SignInit(s, &hmac, hk)    == CKR_FUNCTION_FAILED);
    ck("C_VerifyInit: refused",  C_VerifyInit(s, &hmac, hk)  == CKR_FUNCTION_FAILED);
    ck("C_EncryptInit: refused", C_EncryptInit(s, &cbc, ak)  == CKR_FUNCTION_FAILED);
    ck("C_DecryptInit: refused", C_DecryptInit(s, &cbc, ak)  == CKR_FUNCTION_FAILED);
    ck("C_DigestInit: refused",  C_DigestInit(s, &sha)       == CKR_FUNCTION_FAILED);
    ol = sizeof out;
    ck("C_Digest: refused",
       C_Digest(s, g_msg, sizeof g_msg - 1, out, &ol) == CKR_FUNCTION_FAILED);
    ck("C_GenerateRandom: refused",
       C_GenerateRandom(s, out, 16) == CKR_FUNCTION_FAILED);

    /* No data leaves. */
    CK_ULONG got = 0;
    CK_ATTRIBUTE q[] = { { CKA_KEY_TYPE, &got, sizeof got } };
    ck("C_GetAttributeValue: refused",
       C_GetAttributeValue(s, hk, q, 1) == CKR_FUNCTION_FAILED && got == 0);
    ck("C_FindObjectsInit: refused",
       C_FindObjectsInit(s, NULL, 0) == CKR_FUNCTION_FAILED);

    /* What still answers: the module's status, and the way out. */
    CK_INFO info;
    ck("C_GetInfo still answers", C_GetInfo(&info) == CKR_OK);
    CK_ULONG n = 0;
    ck("C_GetSlotList still answers", C_GetSlotList(0, NULL, &n) == CKR_OK);
    ck("C_Finalize still answers", C_Finalize(NULL) == CKR_OK);

    printf("\n%s : %d failure(s)\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
