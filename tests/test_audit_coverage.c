/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_audit_coverage.c --- every call that hands over a result writes its
 * audit line, and does not hand it over when the line cannot be made durable.
 *
 * A review on 2026-12-17 found results leaving with no line at all:
 *   - C_EncryptUpdate / C_EncryptFinal and C_DecryptUpdate / C_DecryptFinal:
 *     a message decrypted in parts left no trace, where the same message
 *     decrypted by C_Decrypt did;
 *   - the MAC branches of C_SignFinal (HMAC, CMAC, BLAKE2b, CBC-MAC);
 *   - the MAC branches of C_Verify and C_VerifyFinal, so forged MACs could
 *     be tried without a line;
 *   - C_SignRecover and C_VerifyRecover;
 *   - C_GetAttributeValue handing over a key's value in clear.
 * A second review (2.11.0) found the rest:
 *   - C_GenerateKey and C_GenerateKeyPair: events generate_key and
 *     generate_keypair were in the list and nothing wrote them, a generated
 *     key left only the store's object_create line;
 *   - C_DigestFinal after C_DigestKey, which hands over a value computed
 *     from a key.
 *
 * Part 1 counts the lines each call adds to this process's log: one per
 * operation, however many parts it took. Part 2 fails the barrier of the
 * call under test (fhsm_audit_test_fail_next_sync, -DFHSM_AUDIT_TEST_HOOKS)
 * and checks that nothing is handed over; each case runs in its own process,
 * because a failed barrier latches the error state.
 *
 * Without the fix, every count in part 1 but the single-part controls is 0,
 * and every case in part 2 hands its result over (or keeps its key).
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
extern CK_RV C_GenerateKeyPair(CK_SESSION_HANDLE, CK_MECHANISM *,
                               CK_ATTRIBUTE *, CK_ULONG, CK_ATTRIBUTE *, CK_ULONG,
                               CK_OBJECT_HANDLE *, CK_OBJECT_HANDLE *);
extern CK_RV C_EncryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Encrypt(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_EncryptUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_EncryptFinal(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
extern CK_RV C_DecryptInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_DecryptUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_DecryptFinal(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
extern CK_RV C_SignInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Sign(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_SignUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_SignFinal(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);
extern CK_RV C_VerifyInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_Verify(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG);
extern CK_RV C_VerifyUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_VerifyFinal(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_SignRecoverInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_SignRecover(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_VerifyRecoverInit(CK_SESSION_HANDLE, CK_MECHANISM *, CK_OBJECT_HANDLE);
extern CK_RV C_VerifyRecover(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_GetAttributeValue(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE *, CK_ULONG);
extern CK_RV C_DigestInit(CK_SESSION_HANDLE, CK_MECHANISM *);
extern CK_RV C_Digest(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG, CK_BYTE *, CK_ULONG *);
extern CK_RV C_DigestUpdate(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG);
extern CK_RV C_DigestKey(CK_SESSION_HANDLE, CK_OBJECT_HANDLE);
extern CK_RV C_DigestFinal(CK_SESSION_HANDLE, CK_BYTE *, CK_ULONG *);

/* From fhsm_audit.c; the first only under -DFHSM_AUDIT_TEST_HOOKS. */
extern void   fhsm_audit_test_fail_next_sync(void);
extern size_t fhsm_audit_current_path(char *out, size_t cap);

#define CKR_OK                 0x0UL
#define CKR_FUNCTION_FAILED    0x6UL
#define CKR_SIGNATURE_INVALID  0xC0UL
#define CKU_SO                 0UL
#define CKU_USER               1UL
#define CKF_RW_SESSION         0x2UL
#define CKF_SERIAL_SESSION     0x4UL
#define CKA_CLASS              0x000UL
#define CKA_VALUE              0x011UL
#define CKA_KEY_TYPE           0x100UL
#define CKA_SENSITIVE          0x103UL
#define CKA_ENCRYPT            0x104UL
#define CKA_DECRYPT            0x105UL
#define CKA_SIGN               0x108UL
#define CKA_SIGN_RECOVER       0x109UL
#define CKA_VERIFY             0x10aUL
#define CKA_VERIFY_RECOVER     0x10bUL
#define CKA_MODULUS_BITS       0x121UL
#define CKA_PUBLIC_EXPONENT    0x122UL
#define CKA_VALUE_LEN          0x161UL
#define CKA_EXTRACTABLE        0x162UL
#define CKA_EC_PARAMS          0x180UL
#define CKO_SECRET_KEY         0x4UL
#define CKK_AES                0x1fUL
#define CKK_GENERIC_SECRET     0x10UL
#define CKM_RSA_PKCS_KEY_PAIR_GEN 0x0UL
#define CKM_RSA_PKCS           0x1UL
#define CKM_GENERIC_SECRET_KEY_GEN 0x350UL
#define CKM_SHA256             0x250UL
#define CKM_SHA256_HMAC        0x251UL
#define CKM_EC_KEY_PAIR_GEN    0x1040UL
#define CKM_AES_KEY_GEN        0x1080UL
#define CKM_AES_CBC_PAD        0x1085UL

static int fails = 0;
static void ck(const char *what, int ok) {
    printf("  %-64s %s\n", what, ok ? "OK" : "<<< FAIL");
    fflush(stdout);
    if (!ok) fails++;
}

static int all_zero(const CK_BYTE *p, size_t n) {
    for (size_t i = 0; i < n; i++) if (p[i]) return 0;
    return 1;
}

/* Lines for this event in this process's log. */
static int count(const char *event) {
    char path[600] = {0};
    fhsm_audit_current_path(path, sizeof path);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char pat[80];
    snprintf(pat, sizeof pat, "\"event\":\"%s\"", event);
    char line[8192];
    int n = 0;
    while (fgets(line, sizeof line, f)) if (strstr(line, pat)) n++;
    fclose(f);
    return n;
}

static CK_BYTE g_true = 1, g_false = 0;
static CK_BYTE g_iv[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
static CK_BYTE g_msg[48] = "forty-eight bytes of message, three AES blocks.";

static CK_SESSION_HANDLE open_user(const char *base, const char *name) {
    char dir[600];
    snprintf(dir, sizeof dir, "%s/%s", base, name);
    mkdir(dir, 0700);
    setenv("FHSM_TOKENS_DIR", dir, 1);
    CK_BYTE so[] = "00000000", user[] = "11111111", label[32];
    memset(label, ' ', sizeof label); memcpy(label, "coverage", 8);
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

static CK_OBJECT_HANDLE aes_key(CK_SESSION_HANDLE s) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES, len = 32;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE_LEN, &len, sizeof len },
        { CKA_ENCRYPT, &g_true, 1 }, { CKA_DECRYPT, &g_true, 1 },
        { CKA_SENSITIVE, &g_false, 1 }, { CKA_EXTRACTABLE, &g_true, 1 },
    };
    CK_MECHANISM m = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE h = 0;
    if (C_GenerateKey(s, &m, t, 7, &h) != CKR_OK) { printf("  AES keygen failed\n"); exit(2); }
    return h;
}

static CK_OBJECT_HANDLE hmac_key(CK_SESSION_HANDLE s) {
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_GENERIC_SECRET, len = 32;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE_LEN, &len, sizeof len },
        { CKA_SIGN, &g_true, 1 }, { CKA_VERIFY, &g_true, 1 },
    };
    CK_MECHANISM m = { CKM_GENERIC_SECRET_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE h = 0;
    if (C_GenerateKey(s, &m, t, 5, &h) != CKR_OK) { printf("  HMAC keygen failed\n"); exit(2); }
    return h;
}

static CK_BYTE g_p256[] = { 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };

static CK_RV ec_pair(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE *pub, CK_OBJECT_HANDLE *priv) {
    CK_ATTRIBUTE pt[] = { { CKA_EC_PARAMS, g_p256, sizeof g_p256 },
                          { CKA_VERIFY, &g_true, 1 } };
    CK_ATTRIBUTE vt[] = { { CKA_SIGN, &g_true, 1 } };
    CK_MECHANISM m = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    return C_GenerateKeyPair(s, &m, pt, 2, vt, 1, pub, priv);
}

/* Multi-part encryption of g_msg into ct; returns its length. */
static CK_ULONG enc_parts(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_BYTE *ct) {
    CK_MECHANISM m = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_ULONG tot = 0, l;
    if (C_EncryptInit(s, &m, k) != CKR_OK) return 0;
    l = 64; if (C_EncryptUpdate(s, g_msg, 20, ct + tot, &l) != CKR_OK) return 0; tot += l;
    l = 64; if (C_EncryptUpdate(s, g_msg + 20, 28, ct + tot, &l) != CKR_OK) return 0; tot += l;
    l = 64; if (C_EncryptFinal(s, ct + tot, &l) != CKR_OK) return 0; tot += l;
    return tot;
}

/* ---- part 1: one line per operation ------------------------------------- */

static void part1(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "counts");
    int g0 = count("generate_key");
    CK_OBJECT_HANDLE ak = aes_key(s), hk = hmac_key(s);
    ck("two C_GenerateKey calls write two generate_key lines",
       count("generate_key") == g0 + 2);
    int p0 = count("generate_keypair");
    CK_OBJECT_HANDLE epub = 0, epriv = 0;
    ck("C_GenerateKeyPair (P-256) writes a generate_keypair line",
       ec_pair(s, &epub, &epriv) == CKR_OK && epub && epriv
       && count("generate_keypair") == p0 + 1);
    {
        CK_MECHANISM sha = { CKM_SHA256, NULL, 0 };
        CK_BYTE dg[32]; CK_ULONG dl = sizeof dg;
        int h0 = count("digest");
        int ok1 = C_DigestInit(s, &sha) == CKR_OK
               && C_Digest(s, g_msg, sizeof g_msg, dg, &dl) == CKR_OK;
        ck("a digest of data alone writes no digest line",
           ok1 && count("digest") == h0);
        dl = sizeof dg;
        int ok2 = C_DigestInit(s, &sha) == CKR_OK
               && C_DigestUpdate(s, g_msg, 10) == CKR_OK
               && C_DigestKey(s, ak) == CKR_OK
               && C_DigestFinal(s, dg, &dl) == CKR_OK && dl == 32;
        ck("C_DigestKey then C_DigestFinal works", ok2);
        ck("  and writes one digest line", count("digest") == h0 + 1);
    }
    CK_MECHANISM cbc  = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    CK_BYTE ct[128], pt[128], mac[64];
    CK_ULONG l;

    int e0 = count("encrypt");
    CK_ULONG cl = enc_parts(s, ak, ct);
    ck("multi-part encryption works", cl == 64);
    ck("  and writes one encrypt line for three calls", count("encrypt") == e0 + 1);

    int d0 = count("decrypt");
    CK_ULONG pl = 0;
    int ok = C_DecryptInit(s, &cbc, ak) == CKR_OK;
    l = 128; ok = ok && C_DecryptUpdate(s, ct, 32, pt, &l) == CKR_OK; pl += l;
    l = 128; ok = ok && C_DecryptUpdate(s, ct + 32, cl - 32, pt + pl, &l) == CKR_OK; pl += l;
    l = 128; ok = ok && C_DecryptFinal(s, pt + pl, &l) == CKR_OK; pl += l;
    ck("multi-part decryption works", ok && pl == 48 && memcmp(pt, g_msg, 48) == 0);
    ck("  and writes one decrypt line for three calls", count("decrypt") == d0 + 1);

    /* Init then Final, no Update: the record comes from the Final. */
    d0 = count("decrypt");
    ok = C_EncryptInit(s, &cbc, ak) == CKR_OK;
    CK_BYTE one[16]; l = sizeof one;
    ok = ok && C_EncryptFinal(s, one, &l) == CKR_OK && l == 16;
    pl = sizeof pt;
    ok = ok && C_DecryptInit(s, &cbc, ak) == CKR_OK
            && C_DecryptUpdate(s, one, 16, pt, &pl) == CKR_OK && pl == 0;
    l = sizeof pt;
    ok = ok && C_DecryptFinal(s, pt, &l) == CKR_OK && l == 0;
    ck("a decryption with no output before its Final",
       ok && count("decrypt") == d0 + 1);

    int s0 = count("sign");
    ok = C_SignInit(s, &hmac, hk) == CKR_OK
      && C_SignUpdate(s, g_msg, 20) == CKR_OK
      && C_SignUpdate(s, g_msg + 20, 28) == CKR_OK;
    l = sizeof mac; ok = ok && C_SignFinal(s, mac, &l) == CKR_OK && l == 32;
    ck("multi-part HMAC works", ok);
    ck("  and writes one sign line", count("sign") == s0 + 1);

    int v0 = count("verify");
    ok = C_VerifyInit(s, &hmac, hk) == CKR_OK
      && C_Verify(s, g_msg, sizeof g_msg, mac, 32) == CKR_OK;
    ck("single-part HMAC verification: one verify line",
       ok && count("verify") == v0 + 1);
    v0 = count("verify");
    CK_BYTE bad[32]; memcpy(bad, mac, 32); bad[0] ^= 1;
    ok = C_VerifyInit(s, &hmac, hk) == CKR_OK
      && C_Verify(s, g_msg, sizeof g_msg, bad, 32) == CKR_SIGNATURE_INVALID;
    ck("a forged MAC is refused and leaves a verify line",
       ok && count("verify") == v0 + 1);
    v0 = count("verify");
    ok = C_VerifyInit(s, &hmac, hk) == CKR_OK
      && C_VerifyUpdate(s, g_msg, 20) == CKR_OK
      && C_VerifyUpdate(s, g_msg + 20, 28) == CKR_OK
      && C_VerifyFinal(s, mac, 32) == CKR_OK;
    ck("multi-part HMAC verification: one verify line",
       ok && count("verify") == v0 + 1);

    int r0 = count("key_value_read");
    CK_BYTE kv[32]; memset(kv, 0, sizeof kv);
    CK_ATTRIBUTE q[] = { { CKA_VALUE, kv, sizeof kv } };
    ok = C_GetAttributeValue(s, ak, q, 1) == CKR_OK && q[0].ulValueLen == 32
      && !all_zero(kv, sizeof kv);
    ck("reading a non-sensitive key's value works", ok);
    ck("  and writes a key_value_read line", count("key_value_read") == r0 + 1);
    r0 = count("key_value_read");
    CK_ULONG kt = 0;
    CK_ATTRIBUTE q2[] = { { CKA_KEY_TYPE, &kt, sizeof kt } };
    ck("reading a key's type writes no such line",
       C_GetAttributeValue(s, ak, q2, 1) == CKR_OK && count("key_value_read") == r0);

    /* RSA sign/verify with recovery, where the build offers it. */
    CK_ULONG bits = 2048;
    CK_BYTE e65537[] = { 1, 0, 1 };
    CK_ATTRIBUTE pubt[] = {
        { CKA_MODULUS_BITS, &bits, sizeof bits },
        { CKA_PUBLIC_EXPONENT, e65537, sizeof e65537 },
        { CKA_VERIFY, &g_true, 1 }, { CKA_VERIFY_RECOVER, &g_true, 1 },
    };
    CK_ATTRIBUTE privt[] = { { CKA_SIGN, &g_true, 1 }, { CKA_SIGN_RECOVER, &g_true, 1 } };
    CK_MECHANISM kg = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };
    CK_MECHANISM rsa = { CKM_RSA_PKCS, NULL, 0 };
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    if (C_GenerateKeyPair(s, &kg, pubt, 4, privt, 2, &pub, &priv) != CKR_OK
        || C_SignRecoverInit(s, &rsa, priv) != CKR_OK) {
        printf("  CKM_RSA_PKCS sign-recover not offered by this build -- recover cases skipped\n");
        return;
    }
    s0 = count("sign");
    CK_BYTE sig[256]; l = sizeof sig;
    ok = C_SignRecover(s, g_msg, 32, sig, &l) == CKR_OK && l == 256;
    ck("C_SignRecover writes a sign line", ok && count("sign") == s0 + 1);
    v0 = count("verify");
    CK_BYTE rec[256]; CK_ULONG rl = sizeof rec;
    ok = C_VerifyRecoverInit(s, &rsa, pub) == CKR_OK
      && C_VerifyRecover(s, sig, 256, rec, &rl) == CKR_OK && rl == 32;
    ck("C_VerifyRecover writes a verify line", ok && count("verify") == v0 + 1);
}

/* ---- part 2: no result without its line --------------------------------- */

static void fail_decrypt_update(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-dec-update");
    CK_OBJECT_HANDLE ak = aes_key(s);
    CK_BYTE ct[128], pt[128];
    CK_ULONG cl = enc_parts(s, ak, ct);
    CK_MECHANISM cbc = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    memset(pt, 0, sizeof pt);
    CK_ULONG l = sizeof pt;
    ck("C_DecryptInit", cl == 64 && C_DecryptInit(s, &cbc, ak) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_DecryptUpdate(s, ct, cl, pt, &l);
    ck("C_DecryptUpdate fails when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && l == 0 && all_zero(pt, sizeof pt));
}

static void fail_encrypt_final(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-enc-final");
    CK_OBJECT_HANDLE ak = aes_key(s);
    CK_MECHANISM cbc = { CKM_AES_CBC_PAD, g_iv, sizeof g_iv };
    CK_BYTE out[64];
    memset(out, 0, sizeof out);
    CK_ULONG l = sizeof out;
    /* Fewer than one block: nothing comes out before the Final. */
    ck("C_EncryptInit + a part with no output",
       C_EncryptInit(s, &cbc, ak) == CKR_OK
       && C_EncryptUpdate(s, g_msg, 10, out, &l) == CKR_OK && l == 0);
    fhsm_audit_test_fail_next_sync();
    l = sizeof out;
    CK_RV rv = C_EncryptFinal(s, out, &l);
    ck("C_EncryptFinal fails when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && l == 0 && all_zero(out, sizeof out));
}

static void fail_sign_final(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-sign-final");
    CK_OBJECT_HANDLE hk = hmac_key(s);
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    CK_BYTE mac[64];
    memset(mac, 0, sizeof mac);
    CK_ULONG l = sizeof mac;
    ck("C_SignInit + C_SignUpdate",
       C_SignInit(s, &hmac, hk) == CKR_OK && C_SignUpdate(s, g_msg, 48) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_SignFinal(s, mac, &l);
    ck("C_SignFinal (HMAC) fails when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && l == 0 && all_zero(mac, sizeof mac));
}

static void fail_verify(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-verify");
    CK_OBJECT_HANDLE hk = hmac_key(s);
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    CK_BYTE mac[64]; CK_ULONG l = sizeof mac;
    ck("an HMAC to verify",
       C_SignInit(s, &hmac, hk) == CKR_OK
       && C_Sign(s, g_msg, sizeof g_msg, mac, &l) == CKR_OK);
    ck("C_VerifyInit", C_VerifyInit(s, &hmac, hk) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    ck("a valid MAC is not reported valid when its line cannot be written",
       C_Verify(s, g_msg, sizeof g_msg, mac, 32) == CKR_FUNCTION_FAILED);
}

static void fail_key_read(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-key-read");
    CK_OBJECT_HANDLE ak = aes_key(s);
    CK_BYTE kv[32]; memset(kv, 0, sizeof kv);
    CK_ATTRIBUTE q[] = { { CKA_VALUE, kv, sizeof kv } };
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_GetAttributeValue(s, ak, q, 1);
    ck("a key's value is withheld when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && q[0].ulValueLen == (CK_ULONG)-1
       && all_zero(kv, sizeof kv));
}

static void fail_generate_key(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-keygen");
    CK_ULONG cls = CKO_SECRET_KEY, kt = CKK_AES, len = 32;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_VALUE_LEN, &len, sizeof len }, { CKA_ENCRYPT, &g_true, 1 },
    };
    CK_MECHANISM m = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE h = 0;
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_GenerateKey(s, &m, t, 4, &h);
    ck("C_GenerateKey fails and returns no key when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && h == 0);
}

static void fail_generate_keypair(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-keypair");
    CK_OBJECT_HANDLE pub = 0, priv = 0;
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = ec_pair(s, &pub, &priv);
    ck("C_GenerateKeyPair fails and returns neither half when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && pub == 0 && priv == 0);
}

static void fail_digest_key(const char *base) {
    CK_SESSION_HANDLE s = open_user(base, "fail-digest-key");
    CK_OBJECT_HANDLE ak = aes_key(s);
    CK_MECHANISM sha = { CKM_SHA256, NULL, 0 };
    CK_BYTE dg[32]; memset(dg, 0, sizeof dg);
    CK_ULONG dl = sizeof dg;
    ck("C_DigestInit + C_DigestKey",
       C_DigestInit(s, &sha) == CKR_OK && C_DigestKey(s, ak) == CKR_OK);
    fhsm_audit_test_fail_next_sync();
    CK_RV rv = C_DigestFinal(s, dg, &dl);
    ck("the digest of a key is withheld when its line cannot be made durable",
       rv == CKR_FUNCTION_FAILED && dl == 0 && all_zero(dg, sizeof dg));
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

int main(void) {
    const char *base = getenv("FHSM_TOKENS_DIR");
    if (!base || !*base) { printf("FHSM_TOKENS_DIR not set\n"); return 2; }
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("test_audit_coverage : every result has its line\n");
    int bad = 0;
    bad += run(part1,              base, "one line per operation")        != 0;
    bad += run(fail_decrypt_update, base, "decrypt part, barrier fails")  != 0;
    bad += run(fail_encrypt_final,  base, "encrypt final, barrier fails") != 0;
    bad += run(fail_sign_final,     base, "HMAC final, barrier fails")    != 0;
    bad += run(fail_verify,         base, "HMAC verify, barrier fails")   != 0;
    bad += run(fail_key_read,       base, "key value read, barrier fails") != 0;
    bad += run(fail_generate_key,   base, "key generation, barrier fails") != 0;
    bad += run(fail_generate_keypair, base, "key pair generation, barrier fails") != 0;
    bad += run(fail_digest_key,     base, "digest of a key, barrier fails") != 0;
    printf("\n%s : %d case(s) failed\n", bad ? "FAIL" : "PASS", bad);
    return bad ? 1 : 0;
}
