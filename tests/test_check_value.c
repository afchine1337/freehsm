/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_check_value.c --- CKA_CHECK_VALUE, the key check value.
 *
 * PKCS#11 v3.2 §4.11: three bytes that identify a secret key without
 * revealing it, to cross-check a key shared with another system or entered
 * by hand. AES, DES2 and DES3 take the first three bytes of the key's cipher
 * in ECB over one block of zeros; a generic secret and ChaCha20 the first
 * three bytes of SHA-1 over the value. A template may give it, and then it
 * must match (CKR_ATTRIBUTE_VALUE_INVALID); an empty one makes the key
 * without it; C_SetAttributeValue may destroy it and not set it.
 *
 * The expected values were computed outside the module, with the openssl
 * command line, for the key 01 02 .. 10:
 *   AES-128-ECB(00 * 16)[0..2] = db f1 84
 *   SHA-1(01 02 .. 10)[0..2]   = 2c c4 29
 * and the generated key's is checked against CKM_AES_ECB through the module.
 * ======================================================================== */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef unsigned long CK_RV, CK_ULONG, CK_SLOT_ID, CK_SESSION_HANDLE,
                      CK_OBJECT_HANDLE, CK_FLAGS;
typedef unsigned char CK_BYTE;
typedef struct { CK_ULONG type; void *pValue; CK_ULONG ulValueLen; } CK_ATTRIBUTE;
typedef struct { CK_ULONG mechanism; void *pParameter; CK_ULONG ulParameterLen; } CK_MECHANISM;

#define CKR_OK                       0UL
#define CKR_ATTRIBUTE_READ_ONLY      0x10UL
#define CKR_ATTRIBUTE_TYPE_INVALID   0x12UL
#define CKR_ATTRIBUTE_VALUE_INVALID  0x13UL
#define CKF_RW                       6UL
#define CKA_CLASS                    0UL
#define CKA_TOKEN                    1UL
#define CKA_LABEL                    3UL
#define CKA_VALUE                    0x11UL
#define CKA_CHECK_VALUE              0x90UL
#define CKA_KEY_TYPE                 0x100UL
#define CKA_SENSITIVE                0x103UL
#define CKA_ENCRYPT                  0x104UL
#define CKA_VALUE_LEN                0x161UL
#define CKA_EXTRACTABLE              0x162UL
#define CKO_DATA                     0UL
#define CKO_SECRET_KEY               4UL
#define CKK_AES                      0x1FUL
#define CKK_GENERIC_SECRET           0x10UL
#define CKM_AES_KEY_GEN              0x1080UL
#define CKM_AES_ECB                  0x1081UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"
#define PERSIST  "kcv-destroyed-token-key"

static int fails = 0;
static void ok(int cond, const char *what) {
    printf("  %-66s %s\n", what, cond ? "OK" : "FAIL");
    if (!cond) fails++;
}

static CK_RV (*C_Initialize)(void*);
static CK_RV (*C_Finalize)(void*);
static CK_RV (*C_InitToken)(CK_SLOT_ID,CK_BYTE*,CK_ULONG,CK_BYTE*);
static CK_RV (*C_OpenSession)(CK_SLOT_ID,CK_FLAGS,void*,void*,CK_SESSION_HANDLE*);
static CK_RV (*C_Login)(CK_SESSION_HANDLE,CK_ULONG,CK_BYTE*,CK_ULONG);
static CK_RV (*C_Logout)(CK_SESSION_HANDLE);
static CK_RV (*C_InitPIN)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG);
static CK_RV (*C_CreateObject)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*);
static CK_RV (*C_CopyObject)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG,
                             CK_OBJECT_HANDLE*);
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_SetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                              CK_OBJECT_HANDLE*);
static CK_RV (*C_EncryptInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Encrypt)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);

static CK_ULONG g_klass = CKO_SECRET_KEY, g_aes = CKK_AES, g_gen = CKK_GENERIC_SECRET;
static CK_BYTE  g_yes = 1, g_no = 0;
static const CK_BYTE g_val[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
static const CK_BYTE KCV_AES[3] = { 0xdb, 0xf1, 0x84 };
static const CK_BYTE KCV_GEN[3] = { 0x2c, 0xc4, 0x29 };

/* A session secret key of type kt over the first vlen bytes of g_val,
 * sensitive or not, with `extra` appended to the template when given. */
static CK_RV make_key(CK_SESSION_HANDLE s, CK_ULONG *kt, CK_ULONG vlen, int sensitive,
                      CK_ATTRIBUTE *extra, CK_OBJECT_HANDLE *out)
{
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS,       &g_klass, sizeof g_klass },
        { CKA_KEY_TYPE,    kt,       sizeof *kt },
        { CKA_VALUE,       (void*)g_val, vlen },
        { CKA_TOKEN,       &g_no,  1 },
        { CKA_SENSITIVE,   sensitive ? &g_yes : &g_no, 1 },
        { CKA_EXTRACTABLE, sensitive ? &g_no : &g_yes, 1 },
        { 0, NULL, 0 },
    };
    CK_ULONG n = 6;
    if (extra) t[n++] = *extra;
    *out = 0;
    return C_CreateObject(s, t, n, out);
}

/* The object's CKA_CHECK_VALUE: the return code, its length (or -1), and the
 * bytes in `kcv` when there are three. */
static CK_RV read_kcv(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG *len, CK_BYTE kcv[3])
{
    CK_ATTRIBUTE q = { CKA_CHECK_VALUE, NULL, 0 };
    CK_RV rv = C_GetAttributeValue(s, h, &q, 1);
    *len = q.ulValueLen;
    if (rv != CKR_OK || q.ulValueLen != 3) return rv;
    q.pValue = kcv;
    rv = C_GetAttributeValue(s, h, &q, 1);
    *len = q.ulValueLen;
    return rv;
}

static int has_kcv(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, const CK_BYTE want[3])
{
    CK_ULONG l = 0; CK_BYTE k[3] = {0};
    return read_kcv(s, h, &l, k) == CKR_OK && l == 3 && memcmp(k, want, 3) == 0;
}

static int empty_kcv(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h)
{
    CK_ULONG l = 99; CK_BYTE k[3];
    return read_kcv(s, h, &l, k) == CKR_OK && l == 0;
}

static CK_RV user_session(CK_SESSION_HANDLE *s)
{
    CK_RV rv = C_OpenSession(0, CKF_RW, NULL, NULL, s);
    if (rv) return rv;
    return C_Login(*s, 1, (CK_BYTE*)USER_PIN, strlen(USER_PIN));
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_CopyObject);
    SYM(C_GetAttributeValue); SYM(C_SetAttributeValue); SYM(C_GenerateKey);
    SYM(C_EncryptInit); SYM(C_Encrypt);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    if (!C_SetAttributeValue || !C_CopyObject || !C_FindObjectsFinal || !C_Encrypt)
        { fprintf(stderr,"missing symbols\n"); return 2; }

    printf("CKA_CHECK_VALUE\n\n");

    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"checkval",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }
    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    /* ---------------- computed, per key type ---------------- */
    CK_OBJECT_HANDLE kaes = 0, kgen = 0, kshort = 0, ksens = 0;
    ok(make_key(s, &g_aes, 16, 0, NULL, &kaes) == CKR_OK, "an AES key is created");
    ok(has_kcv(s, kaes, KCV_AES), "  its check value is AES-ECB of a zero block");
    ok(make_key(s, &g_gen, 16, 0, NULL, &kgen) == CKR_OK, "a 16-byte generic secret is created");
    ok(has_kcv(s, kgen, KCV_GEN), "  its check value is SHA-1 of the value");
    {
        ok(make_key(s, &g_gen, 8, 0, NULL, &kshort) == CKR_OK,
           "an 8-byte generic secret is created");
        CK_ULONG l = 0; CK_BYTE k[3];
        ok(read_kcv(s, kshort, &l, k) == CKR_ATTRIBUTE_TYPE_INVALID && l == (CK_ULONG)-1,
           "  and has none: three bytes of SHA-1 would expose it");
    }
    ok(make_key(s, &g_aes, 16, 1, NULL, &ksens) == CKR_OK,
       "a sensitive, unextractable AES key is created");
    ok(has_kcv(s, ksens, KCV_AES), "  its check value is readable all the same");

    /* ---------------- given in a template ---------------- */
    {
        CK_OBJECT_HANDLE h = 0;
        CK_BYTE good[3], bad[3] = { 0xdb, 0xf1, 0x85 }, four[4] = { 0xdb, 0xf1, 0x84, 0 };
        memcpy(good, KCV_AES, 3);
        CK_ATTRIBUTE a = { CKA_CHECK_VALUE, good, 3 };
        ok(make_key(s, &g_aes, 16, 0, &a, &h) == CKR_OK && has_kcv(s, h, KCV_AES),
           "a template giving the right check value is accepted");
        a.pValue = bad;
        ok(make_key(s, &g_aes, 16, 0, &a, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           "  a wrong one is CKR_ATTRIBUTE_VALUE_INVALID");
        a.pValue = four; a.ulValueLen = 4;
        ok(make_key(s, &g_aes, 16, 0, &a, &h) == CKR_ATTRIBUTE_VALUE_INVALID,
           "  so is one of four bytes");
        a.pValue = NULL; a.ulValueLen = 0;
        ok(make_key(s, &g_aes, 16, 0, &a, &h) == CKR_OK && empty_kcv(s, h),
           "  an empty one makes the key without it");
        a.pValue = bad; a.ulValueLen = 3;
        ok(make_key(s, &g_gen, 8, 0, &a, &h) == CKR_OK,
           "  on a key that has none, it is ignored");
    }

    /* ---------------- generated, checked against the cipher ---------------- */
    {
        CK_ULONG len16 = 16;
        CK_ATTRIBUTE t[] = {
            { CKA_VALUE_LEN, &len16, sizeof len16 },
            { CKA_TOKEN,     &g_no,  1 },
            { CKA_ENCRYPT,   &g_yes, 1 },
        };
        CK_MECHANISM gen = { CKM_AES_KEY_GEN, NULL, 0 }, ecb = { CKM_AES_ECB, NULL, 0 };
        CK_OBJECT_HANDLE kg = 0;
        CK_BYTE zero[16] = {0}, ct[16] = {0}, kcv[3] = {0};
        CK_ULONG ctl = sizeof ct, l = 0;
        ok(C_GenerateKey(s, &gen, t, 3, &kg) == CKR_OK, "an AES key is generated");
        ok(read_kcv(s, kg, &l, kcv) == CKR_OK && l == 3, "  it has a check value");
        ok(C_EncryptInit(s, &ecb, kg) == CKR_OK
           && C_Encrypt(s, zero, sizeof zero, ct, &ctl) == CKR_OK && ctl == 16
           && memcmp(ct, kcv, 3) == 0,
           "  the first three bytes of CKM_AES_ECB over a zero block");
    }

    /* ---------------- destroyed by C_SetAttributeValue ---------------- */
    {
        CK_ATTRIBUTE none = { CKA_CHECK_VALUE, NULL, 0 };
        CK_BYTE v[3] = { 1, 2, 3 };
        CK_ATTRIBUTE some = { CKA_CHECK_VALUE, v, 3 };
        CK_OBJECT_HANDLE h = 0;
        ok(make_key(s, &g_aes, 16, 0, NULL, &h) == CKR_OK, "another AES key is created");
        ok(C_SetAttributeValue(s, h, &some, 1) == CKR_ATTRIBUTE_READ_ONLY,
           "  C_SetAttributeValue cannot give it a check value");
        ok(has_kcv(s, h, KCV_AES), "  which is unchanged");
        ok(C_SetAttributeValue(s, h, &none, 1) == CKR_OK && empty_kcv(s, h),
           "  and can destroy it");

        CK_ULONG dk = CKO_DATA;
        CK_ATTRIBUTE dt[] = {
            { CKA_CLASS, &dk, sizeof dk }, { CKA_TOKEN, &g_no, 1 },
            { CKA_VALUE, (void*)g_val, sizeof g_val },
        };
        CK_OBJECT_HANDLE d = 0;
        ok(C_CreateObject(s, dt, 3, &d) == CKR_OK
           && C_SetAttributeValue(s, d, &none, 1) == CKR_ATTRIBUTE_TYPE_INVALID,
           "a data object has no check value to destroy");

        /* ---------------- copies ---------------- */
        CK_OBJECT_HANDLE c = 0;
        ok(C_CopyObject(s, h, NULL, 0, &c) == CKR_OK && empty_kcv(s, c),
           "a copy of a key whose check value was destroyed has none");
        CK_BYTE bad[3] = { 0, 0, 0 };
        CK_ATTRIBUTE wrong = { CKA_CHECK_VALUE, bad, 3 };
        ok(C_CopyObject(s, kaes, &wrong, 1, &c) == CKR_ATTRIBUTE_VALUE_INVALID,
           "a copy template with a wrong check value is refused");
        CK_BYTE good[3]; memcpy(good, KCV_AES, 3);
        CK_ATTRIBUTE right = { CKA_CHECK_VALUE, good, 3 };
        ok(C_CopyObject(s, kaes, &right, 1, &c) == CKR_OK && has_kcv(s, c, KCV_AES),
           "  one with the right value is accepted");
        ok(C_CopyObject(s, kaes, &none, 1, &c) == CKR_OK && empty_kcv(s, c)
           && has_kcv(s, kaes, KCV_AES),
           "  an empty one makes a copy without it, the source keeps its own");
    }

    /* ---------------- found by it ---------------- */
    {
        CK_BYTE want[3]; memcpy(want, KCV_GEN, 3);
        CK_ATTRIBUTE ft[] = {
            { CKA_CLASS, &g_klass, sizeof g_klass },
            { CKA_CHECK_VALUE, want, 3 },
        };
        CK_OBJECT_HANDLE got[8]; CK_ULONG n = 0;
        int found = C_FindObjectsInit(s, ft, 2) == CKR_OK
                 && C_FindObjects(s, got, 8, &n) == CKR_OK;
        (void)C_FindObjectsFinal(s);
        ok(found && n == 1 && got[0] == kgen, "C_FindObjects finds the generic secret by it");
    }

    /* ---------------- kept by a token object ---------------- */
    {
        CK_ATTRIBUTE t[] = {
            { CKA_CLASS,    &g_klass, sizeof g_klass },
            { CKA_KEY_TYPE, &g_aes, sizeof g_aes },
            { CKA_VALUE,    (void*)g_val, sizeof g_val },
            { CKA_TOKEN,    &g_yes, 1 },
            { CKA_LABEL,    (void*)PERSIST, (CK_ULONG)strlen(PERSIST) },
            { CKA_CHECK_VALUE, NULL, 0 },
        };
        CK_OBJECT_HANDLE h = 0;
        ok(C_CreateObject(s, t, 6, &h) == CKR_OK && empty_kcv(s, h),
           "a token key is made without a check value");
        C_Finalize(NULL);
        CK_SESSION_HANDLE s2 = 0;
        CK_OBJECT_HANDLE got[2]; CK_ULONG n = 0;
        CK_ATTRIBUTE ft[] = { { CKA_LABEL, (void*)PERSIST, (CK_ULONG)strlen(PERSIST) } };
        int found = C_Initialize(NULL) == CKR_OK && user_session(&s2) == CKR_OK
                 && C_FindObjectsInit(s2, ft, 1) == CKR_OK
                 && C_FindObjects(s2, got, 2, &n) == CKR_OK && n == 1;
        (void)C_FindObjectsFinal(s2);
        ok(found && empty_kcv(s2, got[0]), "  and is still without one after C_Initialize");
    }

    C_Finalize(NULL);
    printf("\n%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
