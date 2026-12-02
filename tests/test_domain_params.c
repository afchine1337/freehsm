/* ===========================================================================
 * Copyright 2026 Afchine Madjlessi <afchine.mad@gmail.com>
 * SPDX-License-Identifier: Apache-2.0
 * ===========================================================================
 * test_domain_params.c --- CKO_DOMAIN_PARAMETERS objects (PKCS#11 v3.2
 * §4.12) and the three generation mechanisms.
 *
 * Both builds: DSA, DH and EC domain parameters made by C_CreateObject, read
 * back attribute by attribute, CKA_VALUE withheld, the template rules of
 * Table 13 (footnotes 1 and 2), values that are not FFC parameters refused,
 * the objects public and found by class.
 *
 * The DSA set imported is structural, not cryptographic: q = 2^160 - 1 and
 * p = q * 2^352 + 1, so that q divides p - 1, which is what the import
 * checks; it is not meant to be used. The DH prime is the 1024-bit MODP
 * group of RFC 2409 (Oakley group 2).
 *
 * All-mechanisms build: CKM_DSA_PARAMETER_GEN, CKM_DH_PKCS_PARAMETER_GEN and
 * CKM_X9_42_DH_PARAMETER_GEN, their CKA_PRIME_BITS and CKA_SUBPRIME_BITS,
 * CKA_LOCAL, the generated values imported again, and a DSA and a DH key
 * pair generated on them -- the use §4.12 describes, through a template.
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

#define CKR_OK                        0UL
#define CKR_ATTRIBUTE_TYPE_INVALID    0x12UL
#define CKR_ATTRIBUTE_VALUE_INVALID   0x13UL
#define CKR_MECHANISM_INVALID         0x70UL
#define CKR_TEMPLATE_INCOMPLETE       0xD0UL
#define CKR_TEMPLATE_INCONSISTENT     0xD1UL
#define CKF_RW                        6UL
#define CKF_GENERATE                  0x8000UL
#define CKA_CLASS                     0UL
#define CKA_TOKEN                     1UL
#define CKA_PRIVATE                   2UL
#define CKA_VALUE                     0x11UL
#define CKA_KEY_TYPE                  0x100UL
#define CKA_SIGN                      0x108UL
#define CKA_VERIFY                    0x10AUL
#define CKA_DERIVE                    0x10CUL
#define CKA_PRIME                     0x130UL
#define CKA_SUBPRIME                  0x131UL
#define CKA_BASE                      0x132UL
#define CKA_PRIME_BITS                0x133UL
#define CKA_SUBPRIME_BITS             0x134UL
#define CKA_LOCAL                     0x163UL
#define CKA_EC_PARAMS                 0x180UL
#define CKO_DOMAIN_PARAMETERS         6UL
#define CKK_DSA                       1UL
#define CKK_DH                        2UL
#define CKK_EC                        3UL
#define CKK_X9_42_DH                  4UL
#define CKM_DSA_KEY_PAIR_GEN          0x10UL
#define CKM_DH_PKCS_KEY_PAIR_GEN      0x20UL
#define CKM_DSA_PARAMETER_GEN         0x2000UL
#define CKM_DH_PKCS_PARAMETER_GEN     0x2001UL
#define CKM_X9_42_DH_PARAMETER_GEN    0x2002UL

#define SO_PIN   "sopin1234"
#define USER_PIN "userpin1234"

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
static CK_RV (*C_GetAttributeValue)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_GetMechanismInfo)(CK_SLOT_ID,CK_ULONG,CK_MECHANISM_INFO*);
static CK_RV (*C_GenerateKey)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                              CK_OBJECT_HANDLE*);
static CK_RV (*C_GenerateKeyPair)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_ATTRIBUTE*,CK_ULONG,
                                  CK_ATTRIBUTE*,CK_ULONG,CK_OBJECT_HANDLE*,CK_OBJECT_HANDLE*);
static CK_RV (*C_FindObjectsInit)(CK_SESSION_HANDLE,CK_ATTRIBUTE*,CK_ULONG);
static CK_RV (*C_FindObjects)(CK_SESSION_HANDLE,CK_OBJECT_HANDLE*,CK_ULONG,CK_ULONG*);
static CK_RV (*C_FindObjectsFinal)(CK_SESSION_HANDLE);
static CK_RV (*C_SignInit)(CK_SESSION_HANDLE,CK_MECHANISM*,CK_OBJECT_HANDLE);
static CK_RV (*C_Sign)(CK_SESSION_HANDLE,CK_BYTE*,CK_ULONG,CK_BYTE*,CK_ULONG*);

static CK_ULONG g_dp = CKO_DOMAIN_PARAMETERS;
static CK_BYTE g_no = 0, g_yes = 1;

/* RFC 2409 Oakley group 2, 1024 bits. */
static const CK_BYTE MODP1024[128] = {
    0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xC9,0x0F,0xDA,0xA2,0x21,0x68,0xC2,0x34,
    0xC4,0xC6,0x62,0x8B,0x80,0xDC,0x1C,0xD1,0x29,0x02,0x4E,0x08,0x8A,0x67,0xCC,0x74,
    0x02,0x0B,0xBE,0xA6,0x3B,0x13,0x9B,0x22,0x51,0x4A,0x08,0x79,0x8E,0x34,0x04,0xDD,
    0xEF,0x95,0x19,0xB3,0xCD,0x3A,0x43,0x1B,0x30,0x2B,0x0A,0x6D,0xF2,0x5F,0x14,0x37,
    0x4F,0xE1,0x35,0x6D,0x6D,0x51,0xC2,0x45,0xE4,0x85,0xB5,0x76,0x62,0x5E,0x7E,0xC6,
    0xF4,0x4C,0x42,0xE9,0xA6,0x37,0xED,0x6B,0x0B,0xFF,0x5C,0xB6,0xF4,0x06,0xB7,0xED,
    0xEE,0x38,0x6B,0xFB,0x5A,0x89,0x9F,0xA5,0xAE,0x9F,0x24,0x11,0x7C,0x4B,0x1F,0xE6,
    0x49,0x28,0x66,0x51,0xEC,0xE6,0x53,0x81,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
};

static CK_RV get_len(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG a, CK_ULONG *l)
{
    CK_ATTRIBUTE q = { a, NULL, 0 };
    CK_RV rv = C_GetAttributeValue(s, h, &q, 1);
    *l = q.ulValueLen;
    return rv;
}

static int get_bytes(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG a, CK_BYTE *buf,
                     CK_ULONG cap, CK_ULONG *l)
{
    CK_ATTRIBUTE q = { a, buf, cap };
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK) return 0;
    *l = q.ulValueLen;
    return 1;
}

static CK_ULONG get_ulong(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG a)
{
    CK_ULONG v = (CK_ULONG)-2;
    CK_ATTRIBUTE q = { a, &v, sizeof v };
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK || q.ulValueLen != sizeof v) return (CK_ULONG)-3;
    return v;
}

static int get_bool(CK_SESSION_HANDLE s, CK_OBJECT_HANDLE h, CK_ULONG a)
{
    CK_BYTE v = 0xEE;
    CK_ATTRIBUTE q = { a, &v, 1 };
    if (C_GetAttributeValue(s, h, &q, 1) != CKR_OK || q.ulValueLen != 1) return -1;
    return v;
}

static void test_import(CK_SESSION_HANDLE s)
{
    printf("Import, both builds\n");
    /* q = 2^160 - 1, p = q * 2^352 + 1: 64 bytes, q divides p - 1. */
    CK_BYTE q[20], p[64], g[1] = { 2 };
    memset(q, 0xFF, sizeof q);
    memset(p, 0, sizeof p); memset(p, 0xFF, 20); p[63] = 0x01;
    CK_ULONG kt = CKK_DSA;
    CK_ATTRIBUTE t[] = {
        { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &kt, sizeof kt },
        { CKA_TOKEN, &g_no, 1 },
        { CKA_PRIME, p, sizeof p }, { CKA_SUBPRIME, q, sizeof q }, { CKA_BASE, g, 1 },
        { 0, NULL, 0 },
    };
    CK_OBJECT_HANDLE h = 0, x = 0;
    ok(C_CreateObject(s, t, 6, &h) == CKR_OK, "DSA domain parameters are created");
    CK_BYTE buf[256]; CK_ULONG l = 0;
    ok(get_bytes(s, h, CKA_PRIME, buf, sizeof buf, &l) && l == 64 && memcmp(buf, p, 64) == 0
       && get_bytes(s, h, CKA_SUBPRIME, buf, sizeof buf, &l) && l == 20 && memcmp(buf, q, 20) == 0
       && get_bytes(s, h, CKA_BASE, buf, sizeof buf, &l) && l == 1 && buf[0] == 2,
       "  CKA_PRIME, CKA_SUBPRIME, CKA_BASE read back");
    ok(get_ulong(s, h, CKA_PRIME_BITS) == 512 && get_ulong(s, h, CKA_SUBPRIME_BITS) == 160,
       "  CKA_PRIME_BITS 512, CKA_SUBPRIME_BITS 160");
    ok(get_ulong(s, h, CKA_KEY_TYPE) == CKK_DSA && get_bool(s, h, CKA_LOCAL) == 0
       && get_bool(s, h, CKA_PRIVATE) == 0,
       "  CKK_DSA, not local, public");
    ok(get_len(s, h, CKA_VALUE, &l) == CKR_ATTRIBUTE_TYPE_INVALID && get_len(s, h, CKA_EC_PARAMS, &l) == CKR_ATTRIBUTE_TYPE_INVALID,
       "  no CKA_VALUE, no CKA_EC_PARAMS");
    {
        CK_ULONG bits = 512;
        t[6].type = CKA_PRIME_BITS; t[6].pValue = &bits; t[6].ulValueLen = sizeof bits;
        ok(C_CreateObject(s, t, 7, &x) == CKR_TEMPLATE_INCONSISTENT,
           "CKA_PRIME_BITS in the template: CKR_TEMPLATE_INCONSISTENT");
        ok(C_CreateObject(s, t, 5, &x) == CKR_TEMPLATE_INCOMPLETE,
           "no CKA_BASE: CKR_TEMPLATE_INCOMPLETE");
        p[63] = 0x03;
        ok(C_CreateObject(s, t, 6, &x) == CKR_ATTRIBUTE_VALUE_INVALID,
           "q not dividing p - 1: CKR_ATTRIBUTE_VALUE_INVALID");
        p[63] = 0x01;
    }
    {
        CK_ULONG dkt = CKK_DH;
        CK_ATTRIBUTE d[] = {
            { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &dkt, sizeof dkt },
            { CKA_TOKEN, &g_no, 1 },
            { CKA_PRIME, (void*)MODP1024, sizeof MODP1024 }, { CKA_BASE, g, 1 },
            { CKA_SUBPRIME, q, sizeof q },
        };
        CK_OBJECT_HANDLE dh = 0;
        ok(C_CreateObject(s, d, 5, &dh) == CKR_OK && get_ulong(s, dh, CKA_PRIME_BITS) == 1024,
           "DH domain parameters (Oakley group 2): CKA_PRIME_BITS 1024");
        ok(get_len(s, dh, CKA_SUBPRIME, &l) == CKR_ATTRIBUTE_TYPE_INVALID,
           "  no CKA_SUBPRIME");
        ok(C_CreateObject(s, d, 6, &x) == CKR_ATTRIBUTE_TYPE_INVALID,
           "  and one given: CKR_ATTRIBUTE_TYPE_INVALID");
    }
    {
        static CK_BYTE p256[] = { 0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07 };
        static CK_BYTE bogus[] = { 0x06,0x03,0x2a,0x03,0x04 };
        CK_ULONG ekt = CKK_EC;
        CK_ATTRIBUTE e[] = {
            { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &ekt, sizeof ekt },
            { CKA_TOKEN, &g_no, 1 }, { CKA_EC_PARAMS, p256, sizeof p256 },
        };
        CK_OBJECT_HANDLE eh = 0;
        ok(C_CreateObject(s, e, 4, &eh) == CKR_OK
           && get_bytes(s, eh, CKA_EC_PARAMS, buf, sizeof buf, &l) && l == sizeof p256
           && memcmp(buf, p256, l) == 0,
           "EC domain parameters (P-256) read back");
        ok(get_len(s, eh, CKA_PRIME, &l) == CKR_ATTRIBUTE_TYPE_INVALID, "  no CKA_PRIME");
        e[3].pValue = bogus; e[3].ulValueLen = sizeof bogus;
        ok(C_CreateObject(s, e, 4, &x) != CKR_OK, "  a curve the module does not take is refused");
    }
    {
        CK_ULONG dsa = CKK_DSA;
        CK_ATTRIBUTE f[] = { { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &dsa, sizeof dsa } };
        CK_OBJECT_HANDLE got[8]; CK_ULONG n = 0;
        int found = C_FindObjectsInit(s, f, 2) == CKR_OK && C_FindObjects(s, got, 8, &n) == CKR_OK;
        (void)C_FindObjectsFinal(s);
        ok(found && n == 1 && got[0] == h, "C_FindObjects finds them by class and key type");
    }
    printf("\n");
}

/* Generate, check the sizes, import the values again, and return them. */
static CK_OBJECT_HANDLE gen(CK_SESSION_HANDLE s, CK_ULONG mech, CK_ULONG pbits, CK_ULONG qbits,
                            const char *what)
{
    CK_MECHANISM m = { mech, NULL, 0 };
    CK_ATTRIBUTE t[] = {
        { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME_BITS, &pbits, sizeof pbits },
        { CKA_SUBPRIME_BITS, &qbits, sizeof qbits },
    };
    CK_OBJECT_HANDLE h = 0;
    CK_RV rv = C_GenerateKey(s, &m, t, qbits ? 3 : 2, &h);
    ok(rv == CKR_OK && get_ulong(s, h, CKA_PRIME_BITS) == pbits
       && (!qbits || get_ulong(s, h, CKA_SUBPRIME_BITS) == qbits)
       && get_bool(s, h, CKA_LOCAL) == 1 && get_ulong(s, h, CKA_CLASS) == CKO_DOMAIN_PARAMETERS,
       what);
    return rv == CKR_OK ? h : 0;
}

static void test_generate(CK_SESSION_HANDLE s)
{
    printf("Generation, all-mechanisms build\n");
    CK_BYTE p[512], q[64], g[512];
    CK_ULONG pl = 0, ql = 0, gl = 0;

    CK_OBJECT_HANDLE d = gen(s, CKM_DSA_PARAMETER_GEN, 2048, 224, "CKM_DSA_PARAMETER_GEN, 2048/224, local");
    int have = d && get_bytes(s, d, CKA_PRIME, p, sizeof p, &pl)
                 && get_bytes(s, d, CKA_SUBPRIME, q, sizeof q, &ql)
                 && get_bytes(s, d, CKA_BASE, g, sizeof g, &gl);
    {
        CK_ULONG kt = CKK_DSA;
        CK_ATTRIBUTE t[] = {
            { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &kt, sizeof kt },
            { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME, p, pl }, { CKA_SUBPRIME, q, ql }, { CKA_BASE, g, gl },
        };
        CK_OBJECT_HANDLE x = 0;
        ok(have && C_CreateObject(s, t, 6, &x) == CKR_OK, "  the generated values import again");
        CK_ATTRIBUTE pub[] = {
            { CKA_TOKEN, &g_no, 1 }, { CKA_VERIFY, &g_yes, 1 },
            { CKA_PRIME, p, pl }, { CKA_SUBPRIME, q, ql }, { CKA_BASE, g, gl },
        };
        CK_ATTRIBUTE prv[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_SIGN, &g_yes, 1 } };
        CK_MECHANISM kg = { CKM_DSA_KEY_PAIR_GEN, NULL, 0 };
        CK_OBJECT_HANDLE hp = 0, hk = 0;
        ok(have && C_GenerateKeyPair(s, &kg, pub, 5, prv, 2, &hp, &hk) == CKR_OK,
           "  and a DSA key pair is generated on them");
        /* CKM_DSA takes a digest of 20, 28, 32, 48 or 64 bytes (Table 59). */
        CK_MECHANISM dm = { 0x11UL /* CKM_DSA */, NULL, 0 };
        CK_BYTE dg[32] = {0}, sig[128]; CK_ULONG sl = sizeof sig;
        ok(C_SignInit(s, &dm, hk) == CKR_OK && C_Sign(s, dg, 7, sig, &sl) == 0x21UL /* CKR_DATA_LEN_RANGE */,
           "  CKM_DSA over 7 bytes: CKR_DATA_LEN_RANGE");
        sl = sizeof sig;
        ok(C_SignInit(s, &dm, hk) == CKR_OK && C_Sign(s, dg, 32, sig, &sl) == CKR_OK && sl == 56,
           "  over 32 bytes: a 56-byte signature (q of 224 bits)");
    }
    (void)gen(s, CKM_DSA_PARAMETER_GEN, 1024, 0, "CKM_DSA_PARAMETER_GEN, 1024: CKA_SUBPRIME_BITS 160 by default");

    CK_OBJECT_HANDLE h = gen(s, CKM_DH_PKCS_PARAMETER_GEN, 1024, 0, "CKM_DH_PKCS_PARAMETER_GEN, 1024");
    if (h) {
        have = get_bytes(s, h, CKA_PRIME, p, sizeof p, &pl) && get_bytes(s, h, CKA_BASE, g, sizeof g, &gl);
        CK_ATTRIBUTE pub[] = {
            { CKA_TOKEN, &g_no, 1 }, { CKA_DERIVE, &g_yes, 1 },
            { CKA_PRIME, p, pl }, { CKA_BASE, g, gl },
        };
        CK_ATTRIBUTE prv[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_DERIVE, &g_yes, 1 } };
        CK_MECHANISM kg = { CKM_DH_PKCS_KEY_PAIR_GEN, NULL, 0 };
        CK_OBJECT_HANDLE hp = 0, hk = 0;
        ok(have && C_GenerateKeyPair(s, &kg, pub, 4, prv, 2, &hp, &hk) == CKR_OK,
           "  and a DH key pair is generated on them");
    }

    CK_OBJECT_HANDLE x9 = gen(s, CKM_X9_42_DH_PARAMETER_GEN, 1024, 160, "CKM_X9_42_DH_PARAMETER_GEN, 1024/160");
    if (x9) {
        have = get_bytes(s, x9, CKA_PRIME, p, sizeof p, &pl) && get_bytes(s, x9, CKA_SUBPRIME, q, sizeof q, &ql)
            && get_bytes(s, x9, CKA_BASE, g, sizeof g, &gl);
        CK_ULONG kt = CKK_X9_42_DH;
        CK_ATTRIBUTE t[] = {
            { CKA_CLASS, &g_dp, sizeof g_dp }, { CKA_KEY_TYPE, &kt, sizeof kt },
            { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME, p, pl }, { CKA_SUBPRIME, q, ql }, { CKA_BASE, g, gl },
        };
        CK_OBJECT_HANDLE y = 0;
        ok(have && C_CreateObject(s, t, 6, &y) == CKR_OK, "  the generated values import again");
    }

    {
        CK_MECHANISM x = { CKM_X9_42_DH_PARAMETER_GEN, NULL, 0 };
        CK_ULONG pb = 1024;
        CK_ATTRIBUTE t[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME_BITS, &pb, sizeof pb } };
        CK_OBJECT_HANDLE y = 0;
        ok(C_GenerateKey(s, &x, t, 2, &y) == CKR_TEMPLATE_INCOMPLETE,
           "X9.42 without CKA_SUBPRIME_BITS: CKR_TEMPLATE_INCOMPLETE, no default");
    }
    {
        CK_MECHANISM m = { CKM_DSA_PARAMETER_GEN, NULL, 0 };
        CK_ULONG bits = 1000, two = 2048;
        CK_BYTE one[1] = { 5 };
        CK_ATTRIBUTE bad[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME_BITS, &bits, sizeof bits } };
        CK_ATTRIBUTE none[] = { { CKA_TOKEN, &g_no, 1 } };
        CK_ATTRIBUTE val[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME_BITS, &two, sizeof two },
                               { CKA_PRIME, one, 1 } };
        CK_OBJECT_HANDLE x = 0;
        ok(C_GenerateKey(s, &m, bad, 2, &x) == CKR_ATTRIBUTE_VALUE_INVALID,
           "1000 bits: CKR_ATTRIBUTE_VALUE_INVALID");
        ok(C_GenerateKey(s, &m, none, 1, &x) == CKR_TEMPLATE_INCOMPLETE,
           "no CKA_PRIME_BITS: CKR_TEMPLATE_INCOMPLETE");
        ok(C_GenerateKey(s, &m, val, 3, &x) == CKR_TEMPLATE_INCONSISTENT,
           "a CKA_PRIME given: CKR_TEMPLATE_INCONSISTENT");
    }
    printf("\n");
}

int main(void)
{
    void *lib = dlopen("./libfreehsm.so", RTLD_NOW);
    if (!lib) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    #define SYM(n) *(void**)&n = dlsym(lib,#n)
    SYM(C_Initialize); SYM(C_Finalize); SYM(C_InitToken); SYM(C_OpenSession);
    SYM(C_Login); SYM(C_Logout); SYM(C_InitPIN); SYM(C_CreateObject); SYM(C_GetAttributeValue);
    SYM(C_GetMechanismInfo); SYM(C_GenerateKey); SYM(C_GenerateKeyPair);
    SYM(C_FindObjectsInit); SYM(C_FindObjects); SYM(C_FindObjectsFinal);
    SYM(C_SignInit); SYM(C_Sign);
    if (!C_FindObjectsFinal || !C_GenerateKeyPair) { fprintf(stderr,"missing symbols\n"); return 2; }

    printf("Domain parameter objects\n\n");
    CK_BYTE label[32]; memset(label,' ',32); memcpy(label,"domparam",8);
    if (C_Initialize(NULL)) { fprintf(stderr,"C_Initialize\n"); return 2; }
    if (C_InitToken(0,(CK_BYTE*)SO_PIN,strlen(SO_PIN),label)) { fprintf(stderr,"C_InitToken\n"); return 2; }
    CK_SESSION_HANDLE s = 0;
    if (C_OpenSession(0,CKF_RW,NULL,NULL,&s)) { fprintf(stderr,"C_OpenSession\n"); return 2; }
    if (C_Login(s,0,(CK_BYTE*)SO_PIN,strlen(SO_PIN))) { fprintf(stderr,"SO\n"); return 2; }
    if (C_InitPIN(s,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"C_InitPIN\n"); return 2; }
    (void)C_Logout(s);
    if (C_Login(s,1,(CK_BYTE*)USER_PIN,strlen(USER_PIN))) { fprintf(stderr,"USER\n"); return 2; }

    test_import(s);

    CK_MECHANISM_INFO mi; memset(&mi, 0, sizeof mi);
    if (C_GetMechanismInfo(0, CKM_DSA_PARAMETER_GEN, &mi) == CKR_OK) {
        ok((mi.flags & CKF_GENERATE) && mi.ulMinKeySize == 1024 && mi.ulMaxKeySize == 3072,
           "CKM_DSA_PARAMETER_GEN: CKF_GENERATE, 1024 to 3072 bits");
        test_generate(s);
    } else {
        printf("Generation\n");
        CK_MECHANISM m = { CKM_DSA_PARAMETER_GEN, NULL, 0 };
        CK_ULONG bits = 2048;
        CK_ATTRIBUTE t[] = { { CKA_TOKEN, &g_no, 1 }, { CKA_PRIME_BITS, &bits, sizeof bits } };
        CK_OBJECT_HANDLE x = 0;
        ok(C_GenerateKey(s, &m, t, 2, &x) == CKR_MECHANISM_INVALID,
           "not in this build: CKR_MECHANISM_INVALID");
        printf("\n");
    }

    C_Finalize(NULL);
    printf("%s\n", fails ? "FAILURES" : "all good");
    return fails ? 1 : 0;
}
