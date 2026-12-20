/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_hss_kat.c --- HSS/LMS verification (PKCS#11 v3.2 CKM_HSS) against
 * RFC 8554's test cases and the SP 800-208 parameter sets.
 *
 * tests/vectors/hss_kat.txt, from scripts/gen_hss_vectors.py:
 *
 *   V <name> <msg> <pk> <sig> <1|0> <kind>
 *
 * What is asserted:
 *   (1) each vector: the public key imports as CKO_PUBLIC_KEY / CKK_HSS and
 *       C_Verify answers as the vector says -- CKR_OK for a valid
 *       signature, CKR_SIGNATURE_INVALID for an altered one, and for one a
 *       byte short or long CKR_SIGNATURE_LEN_RANGE or CKR_SIGNATURE_INVALID
 *   (2) each valid vector: the same signature verifies in parts,
 *       C_VerifyUpdate twice and C_VerifyFinal
 *   (3) C_GetMechanismInfo(CKM_HSS) gives CKF_VERIFY and not CKF_SIGN;
 *       CKM_HSS_KEY_PAIR_GEN is not offered, and C_SignInit refuses CKM_HSS
 *   (4) RFC 8554 test case 1's key reads back: CKA_VALUE as imported,
 *       CKA_HSS_LEVELS 2, CKA_HSS_LMS_TYPE 5, CKA_HSS_LMOTS_TYPE 4
 *   (5) refused at import: an HSS private key, a public key one byte short,
 *       one with L = 9, one whose LM-OTS type uses another hash
 *   (6) the file held 7 valid signatures and 66 altered ones
 *   (7) strict mode, this program again on the same token: where the
 *       provider has LMS, CKM_HSS is offered and (1) to (6) hold again, now
 *       verified by the provider; where it has not, C_GetMechanismInfo and
 *       C_VerifyInit refuse CKM_HSS, and FHSM_TEST_HSS_STRICT=1 makes that a
 *       failure (CI's OpenSSL 4 jobs, built with enable-lms)
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;
typedef struct { CK_ULONG ulMinKeySize, ulMaxKeySize; CK_FLAGS flags; } CK_MECHANISM_INFO;

#define CKR_OK                     0UL
#define CKR_MECHANISM_INVALID      0x70UL
#define CKR_SIGNATURE_INVALID      0xC0UL
#define CKR_SIGNATURE_LEN_RANGE    0xC1UL
#define CKF_RW                     6UL
#define CKF_SIGN                   0x800UL
#define CKF_VERIFY                 0x2000UL
#define CKA_CLASS                  0x000UL
#define CKA_TOKEN                  0x001UL
#define CKA_VALUE                  0x011UL
#define CKA_KEY_TYPE               0x100UL
#define CKA_SIGN                   0x108UL
#define CKA_VERIFY                 0x10AUL
#define CKA_HSS_LEVELS             0x617UL
#define CKA_HSS_LMS_TYPE           0x618UL
#define CKA_HSS_LMOTS_TYPE         0x619UL
#define CKO_PUBLIC_KEY             2UL
#define CKO_PRIVATE_KEY            3UL
#define CKK_HSS                    0x46UL
#define CKM_HSS_KEY_PAIR_GEN       0x4032UL
#define CKM_HSS                    0x4033UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"
#define KAT_FILE "tests/vectors/hss_kat.txt"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-70s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_BYTE *pad_label(CK_BYTE buf[32], const char *s) {
    size_t n = strlen(s); if (n > 32) n = 32;
    memset(buf, ' ', 32); memcpy(buf, s, n);
    return buf;
}

static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_DestroyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_MECHANISM_INFO*);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_VerifyInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Verify)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_VerifyUpdate)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_VerifyFinal)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);

/* Hex to a fresh buffer; "-" is empty. NULL on a malformed field. */
static CK_BYTE *unhex(const char *h, CK_ULONG *len) {
    if (!strcmp(h, "-")) { *len = 0; return calloc(1, 1); }
    size_t n = strlen(h);
    if (n % 2) return NULL;
    CK_BYTE *b = malloc(n / 2 + 1);
    if (!b) return NULL;
    for (size_t i = 0; i < n / 2; ++i) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) { free(b); return NULL; }
        b[i] = (CK_BYTE)v;
    }
    *len = (CK_ULONG)(n / 2);
    return b;
}

static CK_OBJECT_HANDLE import_key(CK_SESSION_HANDLE s, CK_ULONG cls,
                                   CK_BYTE *v, CK_ULONG vlen, CK_RV *rv_out) {
    CK_ULONG kt = CKK_HSS;
    CK_BYTE yes = 1, no = 0;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &cls, sizeof cls }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_TOKEN, &no, 1 },
        { cls == CKO_PRIVATE_KEY ? CKA_SIGN : CKA_VERIFY, &yes, 1 },
        { CKA_VALUE, v, vlen },
    };
    CK_OBJECT_HANDLE h = 0;
    *rv_out = C_CreateObject(s, t, sizeof t / sizeof t[0], &h);
    return *rv_out == CKR_OK ? h : 0;
}

static CK_RV verify(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k,
                    CK_BYTE *msg, CK_ULONG ml, CK_BYTE *sig, CK_ULONG sl) {
    CK_MECHANISM m = { CKM_HSS, NULL, 0 };
    CK_RV rv = C_VerifyInit(s, &m, k);
    return rv != CKR_OK ? rv : C_Verify(s, ml ? msg : NULL, ml, sig, sl);
}

static CK_RV verify_parts(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k,
                          CK_BYTE *msg, CK_ULONG ml, CK_BYTE *sig, CK_ULONG sl) {
    CK_MECHANISM m = { CKM_HSS, NULL, 0 };
    CK_RV rv = C_VerifyInit(s, &m, k);
    const CK_ULONG half = ml / 2;
    if (rv == CKR_OK) rv = C_VerifyUpdate(s, half ? msg : NULL, half);
    if (rv == CKR_OK) rv = C_VerifyUpdate(s, ml - half ? msg + half : NULL, ml - half);
    if (rv == CKR_OK) rv = C_VerifyFinal(s, sig, sl);
    return rv;
}

static CK_ULONG read_ulong(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k, CK_ULONG type) {
    CK_ULONG v = (CK_ULONG)-1;
    CK_ATTRIBUTE a = { type, &v, sizeof v };
    return C_GetAttributeValue(s, k, &a, 1) == CKR_OK ? v : (CK_ULONG)-1;
}

/* Section (4) and (5), on RFC 8554 test case 1's public key. */
static void key_checks(CK_SESSION_HANDLE s, CK_BYTE *pk, CK_ULONG pl) {
    char what[160];
    CK_RV rv;
    CK_OBJECT_HANDLE k = import_key(s, CKO_PUBLIC_KEY, pk, pl, &rv);
    ok(k != 0, "(4) RFC 8554 test case 1 public key imports");
    if (k) {
        CK_BYTE back[128];
        CK_ATTRIBUTE a = { CKA_VALUE, back, sizeof back };
        rv = C_GetAttributeValue(s, k, &a, 1);
        ok(rv == CKR_OK && a.ulValueLen == pl && !memcmp(back, pk, pl),
           "(4) CKA_VALUE reads back as imported");
        ok(read_ulong(s, k, CKA_HSS_LEVELS) == 2, "(4) CKA_HSS_LEVELS is 2");
        ok(read_ulong(s, k, CKA_HSS_LMS_TYPE) == 5, "(4) CKA_HSS_LMS_TYPE is 5 (LMS_SHA256_M32_H5)");
        ok(read_ulong(s, k, CKA_HSS_LMOTS_TYPE) == 4, "(4) CKA_HSS_LMOTS_TYPE is 4 (LMOTS_SHA256_N32_W8)");
        CK_MECHANISM m = { CKM_HSS, NULL, 0 };
        rv = C_SignInit(s, &m, k);
        snprintf(what, sizeof what, "(3) C_SignInit refuses CKM_HSS (rv 0x%lx)", rv);
        ok(rv != CKR_OK, what);
        (void)C_DestroyObject(s, k);
    }

    CK_OBJECT_HANDLE bad = import_key(s, CKO_PRIVATE_KEY, pk, pl, &rv);
    snprintf(what, sizeof what, "(5) an HSS private key is refused (rv 0x%lx)", rv);
    ok(bad == 0, what);
    if (bad) (void)C_DestroyObject(s, bad);

    bad = import_key(s, CKO_PUBLIC_KEY, pk, pl - 1, &rv);
    snprintf(what, sizeof what, "(5) a public key one byte short is refused (rv 0x%lx)", rv);
    ok(bad == 0, what);
    if (bad) (void)C_DestroyObject(s, bad);

    CK_BYTE alt[128];
    memcpy(alt, pk, pl);
    alt[3] = 9;                                   /* L = 9 */
    bad = import_key(s, CKO_PUBLIC_KEY, alt, pl, &rv);
    snprintf(what, sizeof what, "(5) L = 9 is refused (rv 0x%lx)", rv);
    ok(bad == 0, what);
    if (bad) (void)C_DestroyObject(s, bad);

    memcpy(alt, pk, pl);
    alt[11] = 12;                                 /* LMOTS_SHAKE_N32_W8 under an SHA-256 tree */
    bad = import_key(s, CKO_PUBLIC_KEY, alt, pl, &rv);
    snprintf(what, sizeof what, "(5) an LM-OTS type of another hash is refused (rv 0x%lx)", rv);
    ok(bad == 0, what);
    if (bad) (void)C_DestroyObject(s, bad);
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);

/* A user session on slot 0; the token is initialised first when `init`. */
static int open_user(int init, CK_SESSION_HANDLE *s) {
    CK_BYTE label[32];
    if (C_Initialize(NULL) != CKR_OK) { fprintf(stderr, "C_Initialize\n"); return 0; }
    if (init && C_InitToken(0, (CK_BYTE*)SO_PIN, strlen(SO_PIN), pad_label(label, "hsskat")) != CKR_OK) {
        fprintf(stderr, "C_InitToken\n"); return 0;
    }
    if (C_OpenSession(0, CKF_RW, NULL, NULL, s) != CKR_OK) { fprintf(stderr, "C_OpenSession\n"); return 0; }
    if (init) {
        if (C_Login(*s, 0, (CK_BYTE*)SO_PIN, strlen(SO_PIN)) != CKR_OK) { fprintf(stderr, "C_Login SO\n"); return 0; }
        if (C_InitPIN(*s, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) != CKR_OK) { fprintf(stderr, "C_InitPIN\n"); return 0; }
        (void)C_Logout(*s);
    }
    if (C_Login(*s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN)) != CKR_OK) { fprintf(stderr, "C_Login USER\n"); return 0; }
    return 1;
}

/* (3): CKF_VERIFY and not CKF_SIGN; no key pair generation. */
static void mechanism_checks(void) {
    CK_MECHANISM_INFO mi = { 0, 0, 0 };
    CK_RV rv = C_GetMechanismInfo(0, CKM_HSS, &mi);
    char what[160];
    snprintf(what, sizeof what, "(3) CKM_HSS: CKF_VERIFY, not CKF_SIGN (rv 0x%lx, flags 0x%lx)",
             rv, mi.flags);
    ok(rv == CKR_OK && (mi.flags & CKF_VERIFY) && !(mi.flags & CKF_SIGN), what);
    rv = C_GetMechanismInfo(0, CKM_HSS_KEY_PAIR_GEN, &mi);
    snprintf(what, sizeof what, "(3) CKM_HSS_KEY_PAIR_GEN is not offered (rv 0x%lx)", rv);
    ok(rv == CKR_MECHANISM_INVALID, what);
}

/* (1), (2), (4), (5) and (6): every vector of the file. */
static void run_vectors(CK_SESSION_HANDLE s) {
    FILE *f = fopen(KAT_FILE, "r");
    if (!f) { ok(0, "the vector file opens (run from the tree's root)"); return; }
    char *line = NULL; size_t cap = 0;
    char what[160];
    int valid = 0, altered = 0, keyed = 0;

    while (getline(&line, &cap, f) > 0) {
        if (line[0] != 'V') continue;
        char *fld[8] = { 0 };
        int nf = 0;
        for (char *tok = strtok(line, " \r\n"); tok && nf < 8; tok = strtok(NULL, " \r\n"))
            fld[nf++] = tok;
        if (nf != 7) { ok(0, "a vector line with the expected fields"); continue; }

        CK_ULONG ml, pl, sl;
        CK_BYTE *msg = unhex(fld[2], &ml), *pk = unhex(fld[3], &pl), *sig = unhex(fld[4], &sl);
        if (!msg || !pk || !sig) {
            ok(0, "vector fields are hex");
            free(msg); free(pk); free(sig);
            continue;
        }
        const int accepted = !strcmp(fld[5], "1");
        const int length_case = !strcmp(fld[6], "too-small") || !strcmp(fld[6], "too-large");
        if (accepted) valid++; else altered++;

        if (!keyed && !strcmp(fld[1], "rfc8554-tc1")) { key_checks(s, pk, pl); keyed = 1; }

        CK_RV rv;
        CK_OBJECT_HANDLE k = import_key(s, CKO_PUBLIC_KEY, pk, pl, &rv);
        if (k) rv = verify(s, k, msg, ml, sig, sl);
        snprintf(what, sizeof what, "(1) %s %s: %s (rv 0x%lx)",
                 fld[1], fld[6], accepted ? "accepted" : "rejected", rv);
        ok(k && (accepted ? rv == CKR_OK
                 : length_case ? (rv == CKR_SIGNATURE_LEN_RANGE || rv == CKR_SIGNATURE_INVALID)
                 : rv == CKR_SIGNATURE_INVALID), what);
        if (k && accepted) {
            rv = verify_parts(s, k, msg, ml, sig, sl);
            snprintf(what, sizeof what, "(2) %s: accepted in parts (rv 0x%lx)", fld[1], rv);
            ok(rv == CKR_OK, what);
        }
        if (k) (void)C_DestroyObject(s, k);
        free(msg); free(pk); free(sig);
    }
    free(line);
    fclose(f);
    ok(keyed, "(4) RFC 8554 test case 1 was in the file");
    ok(valid == 7 && altered == 66, "(6) the vector file had 7 valid and 66 altered signatures");
}

/* (7), strict mode: the provider's LMS or nothing. Offered, the whole file
 * again, now verified by the provider. Not offered, the mechanism is refused
 * where a caller would meet it, and FHSM_TEST_HSS_STRICT=1 -- set where
 * OpenSSL is built with enable-lms -- makes that a failure. */
static void run_strict(CK_SESSION_HANDLE s) {
    CK_MECHANISM_INFO mi = { 0, 0, 0 };
    const int offered = C_GetMechanismInfo(0, CKM_HSS, &mi) == CKR_OK;
    const char *req = getenv("FHSM_TEST_HSS_STRICT");
    if (offered) {
        printf("  strict mode offers CKM_HSS: the provider has LMS\n");
        mechanism_checks();
        run_vectors(s);
        return;
    }
    printf("  strict mode does not offer CKM_HSS: the provider has no LMS\n");
    ok(!(req && !strcmp(req, "1")), "(7) CKM_HSS offered, as FHSM_TEST_HSS_STRICT=1 requires");
    /* RFC 8554 test case 1's public key, first line of the file. */
    FILE *f = fopen(KAT_FILE, "r");
    char *line = NULL; size_t cap = 0;
    CK_BYTE *pk = NULL; CK_ULONG pl = 0;
    while (f && getline(&line, &cap, f) > 0) {
        if (line[0] != 'V') continue;
        char *fld[8] = { 0 };
        int nf = 0;
        for (char *tok = strtok(line, " \r\n"); tok && nf < 8; tok = strtok(NULL, " \r\n"))
            fld[nf++] = tok;
        if (nf == 7) pk = unhex(fld[3], &pl);
        break;
    }
    free(line);
    if (f) fclose(f);
    CK_RV rv = CKR_OK;
    CK_OBJECT_HANDLE k = pk ? import_key(s, CKO_PUBLIC_KEY, pk, pl, &rv) : 0;
    ok(k != 0, "(7) the public key imports in strict mode");
    if (k) {
        CK_MECHANISM m = { CKM_HSS, NULL, 0 };
        rv = C_VerifyInit(s, &m, k);
        char what[160];
        snprintf(what, sizeof what, "(7) C_VerifyInit refuses CKM_HSS (rv 0x%lx)", rv);
        ok(rv == CKR_MECHANISM_INVALID, what);
        (void)C_DestroyObject(s, k);
    }
    free(pk);
}

int main(int argc, char **argv)
{
    void *h = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }

    #define SYM(n) *(void**)&n = dlsym(h,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN);
    SYM(C_CreateObject); SYM(C_DestroyObject); SYM(C_GetAttributeValue);
    SYM(C_GetMechanismInfo); SYM(C_SignInit);
    SYM(C_VerifyInit); SYM(C_Verify); SYM(C_VerifyUpdate); SYM(C_VerifyFinal);
    if (!C_Initialize || !C_Finalize || !C_InitToken || !C_OpenSession || !C_Login
        || !C_Logout || !C_InitPIN || !C_CreateObject || !C_DestroyObject
        || !C_GetAttributeValue || !C_GetMechanismInfo || !C_SignInit || !C_VerifyInit
        || !C_Verify || !C_VerifyUpdate || !C_VerifyFinal) {
        fprintf(stderr, "missing symbols\n"); return 2;
    }

    CK_SESSION_HANDLE s = 0;
    if (argc > 1 && strcmp(argv[1], "strict") == 0) {
        printf("\nStrict mode (FHSM_MODE=strict)\n");
        if (!open_user(0, &s)) return 2;
        run_strict(s);
        (void)C_Finalize(NULL);
        return fails ? 1 : 0;
    }

    printf("HSS/LMS verification against RFC 8554 and the SP 800-208 parameter sets\n\n");
    printf("Permissive mode\n");
    setenv("FHSM_MODE", "permissive", 1);
    if (!open_user(1, &s)) return 2;
    mechanism_checks();
    run_vectors(s);
    (void)C_Finalize(NULL);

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
        printf("  %-70s FAIL\n", "strict-mode run");
        fails++;
    }

    printf("\n%s: %d failure%s\n", fails ? "FAIL" : "PASS", fails, fails == 1 ? "" : "s");
    return fails ? 1 : 0;
}
