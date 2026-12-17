/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_audit_failure_op.c --- an operation whose record cannot be made
 * durable does not deliver its result.
 *
 * docs/AUDIT_DURABILITY.md: "A signature must not reach a client before the
 * record of it is durable." A failed write or fdatasync latched the module's
 * error state, but every fhsm_audit_event call in fhsm_pkcs11.c threw its
 * answer away, so the call that wrote the event returned its signature,
 * plaintext or new key anyway. One delivery with no record, before the
 * module stopped.
 *
 * Linked against fhsm_audit.c built with -DFHSM_AUDIT_TEST_HOOKS, whose
 * fhsm_audit_test_fail_next_sync() fails the next barrier -- the one taken
 * by the event of the call under test. Each case runs in its own child with
 * its own tokens directory, because a failed barrier latches the module's
 * error state for the rest of the process, which is the point.
 *
 * Without the fix, every "fails" case below gets CKR_OK and its output.
 * ========================================================================= */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long CK_ULONG, CK_RV, CK_SLOT_ID, CK_FLAGS,
                      CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_USER_TYPE;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

extern CK_RV C_Initialize(void *);
extern CK_RV C_InitToken(CK_SLOT_ID, CK_BYTE *, CK_ULONG, CK_BYTE *);
extern CK_RV C_OpenSession(CK_SLOT_ID, CK_FLAGS, void *, void *, CK_SESSION_HANDLE *);
extern CK_RV C_Login(CK_SESSION_HANDLE, CK_USER_TYPE, CK_BYTE *, CK_ULONG);
extern CK_RV C_Logout(CK_SESSION_HANDLE);
extern CK_RV C_InitPIN(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_GenerateKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_ATTRIBUTE *,
                           CK_ULONG, CK_OBJECT_HANDLE *);
extern CK_RV C_SignInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Sign(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_EncryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Encrypt(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_DecryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Decrypt(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_WrapKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE,
                       CK_OBJECT_HANDLE, CK_BYTE *, CK_ULONG *);
extern CK_RV C_UnwrapKey(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE,
                         CK_BYTE *, CK_ULONG, CK_ATTRIBUTE *, CK_ULONG,
                         CK_OBJECT_HANDLE *);

/* From fhsm_audit.c, present only under -DFHSM_AUDIT_TEST_HOOKS. */
extern void fhsm_audit_test_fail_next_sync(void);

#define CKR_OK                 0x0UL
#define CKR_FUNCTION_FAILED    0x6UL
#define CKU_SO                 0UL
#define CKU_USER               1UL
#define CKF_RW_SESSION         0x2UL
#define CKF_SERIAL_SESSION     0x4UL
#define CKA_CLASS              0x000UL
#define CKA_ENCRYPT            0x104UL
#define CKA_DECRYPT            0x105UL
#define CKA_WRAP               0x106UL
#define CKA_UNWRAP             0x107UL
#define CKA_SIGN               0x108UL
#define CKA_KEY_TYPE           0x100UL
#define CKA_VALUE_LEN          0x161UL
#define CKA_EXTRACTABLE        0x162UL
#define CKO_SECRET_KEY         0x4UL
#define CKK_AES                0x1fUL
#define CKK_GENERIC_SECRET     0x10UL
#define CKM_GENERIC_SECRET_KEY_GEN 0x350UL
#define CKM_SHA256_HMAC        0x251UL
#define CKM_AES_KEY_GEN        0x1080UL
#define CKM_AES_CBC_PAD        0x1085UL
#define CKM_AES_KEY_WRAP       0x2109UL

static int fails = 0;
static void ck(const char *what, int ok) {
    printf("  %-62s %s\n", what, ok ? "OK" : "<<< FAIL");
    fflush(stdout);
    if (!ok) fails++;
}

static int all_zero(const CK_BYTE *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

static CK_BYTE g_true = 1;
static CK_BYTE g_iv[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static CK_BYTE g_msg[] = "a record before a result";

/* Fresh module and token in base/name; returns a logged-in user session. */
static CK_SESSION_HANDLE open_user(const char *base, const char *name) {
    char dir[600];
    snprintf(dir, sizeof dir, "%s/%s", base, name);
    mkdir(dir, 0700);
    setenv("FHSM_TOKENS_DIR", dir, 1);
    CK_BYTE so[] = "00000000", user[] = "11111111", label[32];
    memset(label, ' ', sizeof label); memcpy(label, "audit-op", 8);
    CK_SESSION_HANDLE s = 0;
    if (C_Initialize(NULL) != CKR_OK
        || C_InitToken(0, so, 8, label) != CKR_OK
        || C_OpenSession(0, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &s) != CKR_OK
        || C_Login(s, CKU_SO, so, 8) != CKR_OK
        || C_InitPIN(s, user, 8) != CKR_OK
        || C_Logout(s) != CKR_OK
        || C_Login(s, CKU_USER, user, 8) != CKR_OK) {
        printf("  setup failed\n");
        exit(2);
    }
    return s;
}

static CK_OBJECT_HANDLE hmac_key(CK_SESSION_HANDLE s) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET, len = 32;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE_LEN, &len, sizeof len }, { CKA_SIGN, &g_true, 1 },
    };
    CK_MECHANISM m = { CKM_GENERIC_SECRET_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE h = 0;
    if (C_GenerateKey(s, &m, t, 4, &h) != CKR_OK) { printf("  keygen failed\n"); exit(2); }
    return h;
}

static CK_OBJECT_HANDLE aes_key(CK_SESSION_HANDLE s) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES, len = 32;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE_LEN, &len, sizeof len },
        { CKA_ENCRYPT, &g_true, 1 }, { CKA_DECRYPT, &g_true, 1 },
        { CKA_WRAP, &g_true, 1 }, { CKA_UNWRAP, &g_true, 1 },
        { CKA_EXTRACTABLE, &g_true, 1 },
    };
    CK_MECHANISM m = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE h = 0;
    if (C_GenerateKey(s, &m, t, 8, &h) != CKR_OK) { printf("  keygen failed\n"); exit(2); }
    return h;
}

/* ---- the cases, each in its own process -------------------------------- */

static void case_sign(const char *base, int fail) {
    CK_SESSION_HANDLE s = open_user(base, fail ? "sign-fail" : "sign-ok");
    CK_OBJECT_HANDLE k = hmac_key(s);
    CK_MECHANISM m = { CKM_SHA256_HMAC, NULL, 0 };
    CK_BYTE sig[64]; CK_ULONG sl = sizeof sig;
    memset(sig, 0, sizeof sig);
    ck("C_SignInit", C_SignInit(s, &m, k) == CKR_OK);
    if (fail) fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_Sign(s, g_msg, sizeof g_msg - 1, sig, &sl);
    if (!fail) {
        ck("control: C_Sign succeeds when its record is durable",
           rv == CKR_OK && sl == 32 && !all_zero(sig, 32));
        ck("control: and the module goes on", C_SignInit(s, &m, k) == CKR_OK);
        return;
    }
    ck("C_Sign fails when its record cannot be made durable", rv == CKR_FUNCTION_FAILED);
    ck("  no signature length is reported", sl == 0);
    ck("  and the buffer holds no signature", all_zero(sig, sizeof sig));
    /* The module latches its error state, but C_SignInit does not look at
     * it (most entry points do not; a separate fix). What holds is that a
     * failed barrier stays failed, so the next signature is not delivered
     * either. */
    CK_BYTE sig2[64]; CK_ULONG sl2 = sizeof sig2;
    memset(sig2, 0, sizeof sig2);
    CK_RV rv2 = C_SignInit(s, &m, k);
    if (rv2 == CKR_OK) rv2 = C_Sign(s, g_msg, sizeof g_msg - 1, sig2, &sl2);
    ck("  and the next signature is not delivered either",
       rv2 != CKR_OK && all_zero(sig2, sizeof sig2));
}

static void case_encrypt(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "encrypt");
    CK_OBJECT_HANDLE k = aes_key(s);
    CK_MECHANISM m = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_BYTE out[64]; CK_ULONG ol = sizeof out;
    memset(out, 0, sizeof out);
    ck("C_EncryptInit", C_EncryptInit(s, &m, k) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_Encrypt(s, g_msg, sizeof g_msg - 1, out, &ol);
    ck("C_Encrypt fails when its record cannot be made durable",
       rv == CKR_FUNCTION_FAILED && ol == 0 && all_zero(out, sizeof out));
}

static void case_decrypt(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "decrypt");
    CK_OBJECT_HANDLE k = aes_key(s);
    CK_MECHANISM m = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_BYTE ct[64], pt[64]; CK_ULONG cl = sizeof ct, pl = sizeof pt;
    ck("encrypt first, recorded",
       C_EncryptInit(s, &m, k) == CKR_OK
       && C_Encrypt(s, g_msg, sizeof g_msg - 1, ct, &cl) == CKR_OK);
    memset(pt, 0, sizeof pt);
    ck("C_DecryptInit", C_DecryptInit(s, &m, k) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_Decrypt(s, ct, cl, pt, &pl);
    ck("C_Decrypt fails when its record cannot be made durable", rv == CKR_FUNCTION_FAILED);
    ck("  and the plaintext is not left in the buffer", pl == 0 && all_zero(pt, sizeof pt));
}

static void case_wrap(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "wrap");
    CK_OBJECT_HANDLE kek = aes_key(s), k = aes_key(s);
    CK_MECHANISM m = { CKM_AES_KEY_WRAP, NULL, 0 };
    CK_BYTE w[64]; CK_ULONG wl = sizeof w;
    memset(w, 0, sizeof w);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_WrapKey(s, &m, kek, k, w, &wl);
    ck("C_WrapKey fails when its record cannot be made durable",
       rv == CKR_FUNCTION_FAILED && wl == 0 && all_zero(w, sizeof w));
}

static void case_unwrap(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "unwrap");
    CK_OBJECT_HANDLE kek = aes_key(s), k = aes_key(s);
    CK_MECHANISM m = { CKM_AES_KEY_WRAP, NULL, 0 };
    CK_BYTE w[64]; CK_ULONG wl = sizeof w;
    ck("wrap first, recorded", C_WrapKey(s, &m, kek, k, w, &wl) == CKR_OK);
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_ENCRYPT, &g_true, 1 },
    };
    CK_OBJECT_HANDLE nk = 0x5a5a;
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_UnwrapKey(s, &m, kek, w, wl, t, 3, &nk);
    ck("C_UnwrapKey fails when its record cannot be made durable", rv == CKR_FUNCTION_FAILED);
    ck("  no handle is returned", nk == 0);
}

static int run(void (*fn)(const char *), const char *base, const char *what) {
    printf("[%s]\n", what);
    fflush(stdout);
    pid_t p = fork();
    if (p == 0) { fails = 0; fn(base); _exit(fails ? 1 : 0); }
    int st = 0;
    waitpid(p, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}

static void sign_ok(const char *b)   { case_sign(b, 0); }
static void sign_fail(const char *b) { case_sign(b, 1); }

int main(void) {
    const char *base = getenv("FHSM_TOKENS_DIR");
    if (!base || !*base) { printf("FHSM_TOKENS_DIR not set\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("test_audit_failure_op : no result without a durable record\n");
    int bad = 0;
    bad += run(sign_ok,      base, "control: sign, barrier succeeds") != 0;
    bad += run(sign_fail,    base, "sign, barrier fails")             != 0;
    bad += run(case_encrypt, base, "encrypt, barrier fails")          != 0;
    bad += run(case_decrypt, base, "decrypt, barrier fails")          != 0;
    bad += run(case_wrap,    base, "wrap, barrier fails")             != 0;
    bad += run(case_unwrap,  base, "unwrap, barrier fails")           != 0;
    printf("\n%s : %d case(s) failed\n", bad ? "FAIL" : "PASS", bad);
    return bad ? 1 : 0;
}
