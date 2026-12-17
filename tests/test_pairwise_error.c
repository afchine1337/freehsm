/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_pairwise_error.c --- a failed pairwise consistency test latches the
 * error state the way every other failure does, and the log says why.
 *
 * C_GenerateKeyPair set the error state with fhsm_state_set(FHSM_STATE_ERROR)
 * when the pairwise test failed: a state_transition line with "to":"4" and no
 * reason, the only way into ERROR that did not go through
 * fhsm_state_latch_error. docs/AGD_OPE.md tells the operator to look for
 * "to":"ERROR" and its reason; this one would not have been found.
 *
 * Neither would any other: the first run of this test found no
 * state_transition line at all. The line is written after the state is set,
 * and its chain HMAC went through fhsm_hmac, which refuses in the error
 * state, so the line was dropped -- for every cause of the error state. The
 * audit chain now has its own HMAC entry point, fhsm_audit_hmac.
 *
 * The check is failed with fhsm_pairwise_test_fail_next()
 * (-DFHSM_PAIRWISE_TEST_HOOKS), since a correct key pair never fails it.
 * Checked: the key pair is refused and not stored, the module is in ERROR
 * (the next call is refused), and the log has a state_transition with
 * "to":"ERROR" and a reason naming the pairwise test, and none with "to":"4".
 * ========================================================================= */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long CK_ULONG, CK_RV, CK_SLOT_ID, CK_FLAGS,
                      CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_USER_TYPE;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

extern CK_RV C_Initialize(void *);
extern CK_RV C_Finalize(void *);
extern CK_RV C_InitToken(CK_SLOT_ID, CK_BYTE *, CK_ULONG, CK_BYTE *);
extern CK_RV C_OpenSession(CK_SLOT_ID, CK_FLAGS, void *, void *, CK_SESSION_HANDLE *);
extern CK_RV C_Login(CK_SESSION_HANDLE, CK_USER_TYPE, CK_BYTE *, CK_ULONG);
extern CK_RV C_Logout(CK_SESSION_HANDLE);
extern CK_RV C_InitPIN(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE, CK_MECHANISM *,
                               CK_ATTRIBUTE *, CK_ULONG, CK_ATTRIBUTE *, CK_ULONG,
                               CK_OBJECT_HANDLE *, CK_OBJECT_HANDLE *);
extern CK_RV C_GenerateRandom(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);

/* From fhsm_pairwise.c under -DFHSM_PAIRWISE_TEST_HOOKS, and fhsm_audit.c. */
extern void   fhsm_pairwise_test_fail_next(void);
extern size_t fhsm_audit_current_path(char *out, size_t cap);

#define CKR_OK                 0x0UL
#define CKR_FUNCTION_FAILED    0x6UL
#define CKU_SO                 0UL
#define CKU_USER               1UL
#define CKF_RW_SESSION         0x2UL
#define CKF_SERIAL_SESSION     0x4UL
#define CKA_SIGN               0x108UL
#define CKA_VERIFY             0x10aUL
#define CKA_EC_PARAMS          0x180UL
#define CKM_EC_KEY_PAIR_GEN    0x1040UL

static int fails = 0;
static void ck(const char *what, int ok) {
    printf("  %-60s %s\n", what, ok ? "OK" : "<<< FAIL");
    if (!ok) fails++;
}

/* Lines of the log holding all of `a` and `b` (b may be NULL). */
static int count(const char *path, const char *a, const char *b) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[8192];
    int n = 0;
    while (fgets(line, sizeof line, f))
        if (strstr(line, a) && (!b || strstr(line, b))) n++;
    fclose(f);
    return n;
}

int main(void) {
    if (!getenv("FHSM_TOKENS_DIR")) { printf("FHSM_TOKENS_DIR not set\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("test_pairwise_error : a failed pairwise test latches ERROR with its reason\n");

    CK_BYTE so[] = "00000000", user[] = "11111111", label[32];
    memset(label, ' ', sizeof label); memcpy(label, "pairwise", 8);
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
    char path[600] = {0};
    fhsm_audit_current_path(path, sizeof path);

    /* P-256, OID 1.2.840.10045.3.1.7 */
    CK_BYTE p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
    CK_BYTE yes = 1;
    CK_ATTRIBUTE pubt[]  = { { CKA_EC_PARAMS, p256, sizeof p256 }, { CKA_VERIFY, &yes, 1 } };
    CK_ATTRIBUTE privt[] = { { CKA_SIGN, &yes, 1 } };
    CK_MECHANISM m = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };

    CK_OBJECT_HANDLE pub = 0, priv = 0;
    ck("control: an EC key pair is generated",
       C_GenerateKeyPair(s, &m, pubt, 2, privt, 1, &pub, &priv) == CKR_OK && pub && priv);

    fhsm_pairwise_test_fail_next();
    pub = priv = 0;
    CK_RV rv = C_GenerateKeyPair(s, &m, pubt, 2, privt, 1, &pub, &priv);
    ck("a key pair whose pairwise test fails is refused",
       rv == CKR_FUNCTION_FAILED && pub == 0 && priv == 0);

    CK_BYTE rnd[16];
    ck("and the module is in its error state",
       C_GenerateRandom(s, rnd, sizeof rnd) == CKR_FUNCTION_FAILED);

    ck("the log has state_transition \"to\":\"ERROR\" with the reason",
       count(path, "\"event\":\"state_transition\"", "pairwise consistency test failed") == 1
       && count(path, "\"event\":\"state_transition\"", "\"to\":\"ERROR\"") == 1);
    ck("and no state_transition \"to\":\"4\"",
       count(path, "\"event\":\"state_transition\"", "\"to\":\"4\"") == 0);

    (void)C_Finalize(NULL);
    printf("\n%s : %d check(s) failed\n", fails ? "FAIL" : "PASS", fails);
    return fails ? 1 : 0;
}
